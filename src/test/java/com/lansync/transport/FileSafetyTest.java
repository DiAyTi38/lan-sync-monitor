package com.lansync.transport;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.util.EnumSet;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class FileSafetyTest {

    @Test
    void sanitizesPosixAndWindowsPathTraversalPayloads() {
        assertEquals("authorized_keys", FileSafety.sanitizeFileName("../../.ssh/authorized_keys"));
        assertEquals("cmd.exe", FileSafety.sanitizeFileName("C:\\Windows\\System32\\cmd.exe"));
        assertEquals("secret.txt", FileSafety.sanitizeFileName("D:secret.txt"));
        assertEquals("notes.txt", FileSafety.sanitizeFileName("/etc/passwd/../notes.txt"));
        assertEquals("unnamed-file.bin", FileSafety.sanitizeFileName(".."));
        assertEquals("unnamed-file.bin", FileSafety.sanitizeFileName("."));
        assertEquals("unnamed-file.bin", FileSafety.sanitizeFileName("   "));
        assertEquals("unnamed-file.bin", FileSafety.sanitizeFileName(null));
        assertEquals("bad_name.txt", FileSafety.sanitizeFileName("bad\u0000name.txt"));
        assertEquals("reportfdp.exe", FileSafety.sanitizeFileName("report\u202Efdp.exe"));
        assertEquals("malware.exe", FileSafety.sanitizeFileName("malware.exe..."));
    }

    @Test
    void detectsBidiSpoofingDoubleExtensionsWhitespaceTricksAndPolicies() {
        String rloName = "invoice\u202Efdp.exe";
        FileRiskAssessment rloRisk = FileSafety.assessFileNameRisk(rloName, FileSafety.sanitizeFileName(rloName));
        assertTrue(rloRisk.bidiSpoofDetected());
        assertTrue(rloRisk.isHighRisk());
        assertTrue(rloRisk.isSpoofingAttempt());

        FileRiskAssessment doubleExtRisk = FileSafety.assessFileNameRisk("invoice.pdf.exe", "invoice.pdf.exe");
        assertTrue(doubleExtRisk.doubleExtension());
        assertTrue(doubleExtRisk.isHighRisk());

        FileRiskAssessment wsRisk = FileSafety.assessFileNameRisk("report.pdf       .exe", "report.pdf       .exe");
        assertTrue(wsRisk.hiddenWhitespaceTrick());
        assertTrue(wsRisk.isHighRisk());

        FileRiskAssessment pdfRisk = FileSafety.assessFileNameRisk("slides.pdf", "slides.pdf");
        assertEquals(FileRiskAssessment.RiskLevel.LOW, pdfRisk.riskLevel());
        assertTrue(pdfRisk.inSafeAllowlist());

        FileRiskAssessment zipRisk = FileSafety.assessFileNameRisk("archive.zip", "archive.zip");
        assertEquals(FileRiskAssessment.RiskLevel.MEDIUM, zipRisk.riskLevel());
        assertFalse(zipRisk.inSafeAllowlist());

        // Policy enforcement checks
        assertNull(FileSafety.evaluatePolicyBeforeApproval(FileReceivePolicy.WARN_AND_QUARANTINE, doubleExtRisk));
        assertNotNull(FileSafety.evaluatePolicyBeforeApproval(FileReceivePolicy.BLOCK_EXECUTABLES, doubleExtRisk));
        assertNull(FileSafety.evaluatePolicyBeforeApproval(FileReceivePolicy.BLOCK_EXECUTABLES, zipRisk));
        assertNotNull(FileSafety.evaluatePolicyBeforeApproval(FileReceivePolicy.SAFE_ALLOWLIST_ONLY, zipRisk));
        assertNull(FileSafety.evaluatePolicyBeforeApproval(FileReceivePolicy.SAFE_ALLOWLIST_ONLY, pdfRisk));
    }

    @Test
    void detectsSpoofedExecutableMagicBytesAcrossPlatforms() {
        byte[] peBytes = new byte[]{0x4D, 0x5A, (byte) 0x90, 0x00, 0x03, 0x00, 0x00, 0x00};
        byte[] elfBytes = new byte[]{0x7F, 0x45, 0x4C, 0x46, 0x02, 0x01, 0x01, 0x00};
        byte[] shebangBytes = "#!/bin/sh\nrm -rf /".getBytes();
        byte[] pdfBytes = "%PDF-1.7\n1 0 obj".getBytes();

        // Spoofed PE disguised as PDF must abort in ALL policies
        var spoofedPe = FileSignatureInspector.inspect("report.pdf", peBytes, peBytes.length,
                FileReceivePolicy.WARN_AND_QUARANTINE);
        assertTrue(spoofedPe.spoofedExecutable());
        assertTrue(spoofedPe.shouldAbort());

        // Spoofed ELF disguised as PNG must abort
        var spoofedElf = FileSignatureInspector.inspect("photo.png", elfBytes, elfBytes.length,
                FileReceivePolicy.WARN_AND_QUARANTINE);
        assertTrue(spoofedElf.spoofedExecutable());
        assertTrue(spoofedElf.shouldAbort());

        // Spoofed shebang script disguised as .txt must abort
        var spoofedScript = FileSignatureInspector.inspect("readme.txt", shebangBytes, shebangBytes.length,
                FileReceivePolicy.WARN_AND_QUARANTINE);
        assertTrue(spoofedScript.spoofedExecutable());
        assertTrue(spoofedScript.shouldAbort());

        // Honest .exe under WARN_AND_QUARANTINE -> allowed but quarantined; under BLOCK_EXECUTABLES -> aborted
        var honestExeWarn = FileSignatureInspector.inspect("setup.exe", peBytes, peBytes.length,
                FileReceivePolicy.WARN_AND_QUARANTINE);
        assertFalse(honestExeWarn.shouldAbort());
        assertTrue(honestExeWarn.requiresQuarantine());

        var honestExeStrict = FileSignatureInspector.inspect("setup.exe", peBytes, peBytes.length,
                FileReceivePolicy.BLOCK_EXECUTABLES);
        assertTrue(honestExeStrict.shouldAbort());

        // Honest PDF -> clean
        var honestPdf = FileSignatureInspector.inspect("report.pdf", pdfBytes, pdfBytes.length,
                FileReceivePolicy.SAFE_ALLOWLIST_ONLY);
        assertFalse(honestPdf.shouldAbort());
        assertFalse(honestPdf.requiresQuarantine());
    }

    @Test
    void hardensReceivedFilePermissionsOnPosix(@TempDir Path tempDir) throws Exception {
        Path file = tempDir.resolve("payload.sh");
        Files.writeString(file, "#!/bin/sh\necho hi\n");
        if (FileSystems.getDefault().supportedFileAttributeViews().contains("posix")) {
            Files.setPosixFilePermissions(file, EnumSet.of(
                    PosixFilePermission.OWNER_READ,
                    PosixFilePermission.OWNER_WRITE,
                    PosixFilePermission.OWNER_EXECUTE
            ));
            var result = FileSafety.hardenReceivedFile(file);
            assertTrue(result.posixNonExecutableApplied());
            Set<PosixFilePermission> perms = Files.getPosixFilePermissions(file);
            assertFalse(perms.contains(PosixFilePermission.OWNER_EXECUTE));
            assertFalse(perms.contains(PosixFilePermission.GROUP_EXECUTE));
            assertFalse(perms.contains(PosixFilePermission.OTHERS_EXECUTE));
        }
    }

    @Test
    void resolvesUniqueTargetsAndBuildsInsideSaveDir(@TempDir Path saveDir) throws Exception {
        Path first = FileSafety.resolveUniqueTarget(saveDir, "report.pdf");
        assertEquals(saveDir.resolve("report.pdf").toAbsolutePath().normalize(), first);
        Files.writeString(first, "v1");

        Path second = FileSafety.resolveUniqueTarget(saveDir, "report.pdf");
        assertEquals(saveDir.resolve("report (1).pdf").toAbsolutePath().normalize(), second);
        Files.writeString(second, "v2");

        Path third = FileSafety.resolveUniqueTarget(saveDir, "report.pdf");
        assertEquals(saveDir.resolve("report (2).pdf").toAbsolutePath().normalize(), third);

        Path part = FileSafety.buildPartPath(saveDir, "../../evil.zip", "abc12345-deadbeef");
        assertTrue(part.startsWith(saveDir.toAbsolutePath().normalize()));
        assertTrue(part.getFileName().toString().endsWith(".part"));
        Files.writeString(part, "partial");
        FileSafety.deleteQuietly(part);
        assertFalse(Files.exists(part));
    }
}
