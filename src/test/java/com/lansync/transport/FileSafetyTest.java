package com.lansync.transport;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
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
