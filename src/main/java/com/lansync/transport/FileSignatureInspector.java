package com.lansync.transport;

import java.util.Locale;
import java.util.Set;

/**
 * Inspects initial file bytes (Magic Bytes) to detect executable binaries and scripts,
 * catching extension-spoofing attacks such as a Windows PE (.exe) disguised as a .pdf or .jpg.
 */
public final class FileSignatureInspector {

    public enum DetectedSignature {
        NONE("Unknown / Unclassified", false),
        WINDOWS_PE("Windows PE executable (MZ)", true),
        LINUX_ELF("Linux ELF executable", true),
        MACOS_MACHO("macOS Mach-O executable", true),
        JAVA_CLASS_OR_FAT_MACHO("Java class / Universal Mach-O binary", true),
        SHEBANG_SCRIPT("Unix shebang script (#!)", true),
        OLE2_COMPOUND("OLE2 compound document / MSI installer", false),
        ZIP_ARCHIVE("ZIP / JAR / OOXML archive", false),
        PDF_DOCUMENT("PDF document", false);

        private final String description;
        private final boolean executableBinaryOrScript;

        DetectedSignature(String description, boolean executableBinaryOrScript) {
            this.description = description;
            this.executableBinaryOrScript = executableBinaryOrScript;
        }

        public String getDescription() {
            return description;
        }

        public boolean isExecutableBinaryOrScript() {
            return executableBinaryOrScript;
        }
    }

    public record InspectionResult(
            DetectedSignature signature,
            boolean spoofedExecutable,
            boolean policyBlocked,
            boolean requiresQuarantine,
            String detailMessage
    ) {
        public boolean shouldAbort() {
            return spoofedExecutable || policyBlocked;
        }
    }

    private static final Set<String> PE_DECLARED_EXTENSIONS = Set.of(
            ".exe", ".dll", ".scr", ".sys", ".drv", ".ocx", ".cpl", ".com", ".efi", ".bin"
    );

    private static final Set<String> ELF_DECLARED_EXTENSIONS = Set.of(
            "", ".elf", ".so", ".out", ".run", ".appimage", ".bin"
    );

    private static final Set<String> MACHO_DECLARED_EXTENSIONS = Set.of(
            "", ".dylib", ".bundle", ".so", ".out", ".bin", ".class"
    );

    private static final Set<String> SHEBANG_DECLARED_EXTENSIONS = Set.of(
            "", ".sh", ".bash", ".zsh", ".csh", ".ksh", ".command", ".py", ".rb", ".pl", ".php", ".js", ".mjs", ".run"
    );

    private FileSignatureInspector() {
    }

    /**
     * Detects known executable or container magic signatures from the leading bytes of a file.
     */
    public static DetectedSignature detect(byte[] data, int length) {
        if (data == null || length < 2) {
            return DetectedSignature.NONE;
        }
        int len = Math.min(data.length, length);

        // Windows MZ / PE header: 4D 5A ("MZ")
        if (data[0] == 0x4D && data[1] == 0x5A) {
            return DetectedSignature.WINDOWS_PE;
        }

        // Unix shebang script: 23 21 ("#!")
        if (data[0] == 0x23 && data[1] == 0x21) {
            return DetectedSignature.SHEBANG_SCRIPT;
        }

        if (len >= 4) {
            int b0 = data[0] & 0xFF;
            int b1 = data[1] & 0xFF;
            int b2 = data[2] & 0xFF;
            int b3 = data[3] & 0xFF;

            // Linux ELF: 7F 45 4C 46
            if (b0 == 0x7F && b1 == 0x45 && b2 == 0x4C && b3 == 0x46) {
                return DetectedSignature.LINUX_ELF;
            }

            // macOS Mach-O (32/64-bit, big/little endian)
            if ((b0 == 0xFE && b1 == 0xED && b2 == 0xFA && (b3 == 0xCE || b3 == 0xCF))
                    || ((b0 == 0xCE || b0 == 0xCF) && b1 == 0xFA && b2 == 0xED && b3 == 0xFE)) {
                return DetectedSignature.MACOS_MACHO;
            }

            // Java .class / Universal Mach-O fat binary: CA FE BA BE
            if (b0 == 0xCA && b1 == 0xFE && b2 == 0xBA && b3 == 0xBE) {
                return DetectedSignature.JAVA_CLASS_OR_FAT_MACHO;
            }

            // ZIP / JAR / OOXML: 50 4B 03 04
            if (b0 == 0x50 && b1 == 0x4B && b2 == 0x03 && b3 == 0x04) {
                return DetectedSignature.ZIP_ARCHIVE;
            }

            // PDF: 25 50 44 46 ("%PDF")
            if (b0 == 0x25 && b1 == 0x50 && b2 == 0x44 && b3 == 0x46) {
                return DetectedSignature.PDF_DOCUMENT;
            }
        }

        // OLE2 Compound Binary (MSI / legacy Office): D0 CF 11 E0 A1 B1 1A E1
        if (len >= 8
                && (data[0] & 0xFF) == 0xD0 && (data[1] & 0xFF) == 0xCF
                && (data[2] & 0xFF) == 0x11 && (data[3] & 0xFF) == 0xE0
                && (data[4] & 0xFF) == 0xA1 && (data[5] & 0xFF) == 0xB1
                && (data[6] & 0xFF) == 0x1A && (data[7] & 0xFF) == 0xE1) {
            return DetectedSignature.OLE2_COMPOUND;
        }

        return DetectedSignature.NONE;
    }

    /**
     * Evaluates detected magic bytes against the declared filename extension and active receiver policy.
     */
    public static InspectionResult inspect(
            String sanitizedFileName,
            byte[] leadingBytes,
            int length,
            FileReceivePolicy policy
    ) {
        FileReceivePolicy effectivePolicy = policy == null ? FileReceivePolicy.WARN_AND_QUARANTINE : policy;
        DetectedSignature sig = detect(leadingBytes, length);
        String ext = FileSafety.extractLowercaseExtension(sanitizedFileName);

        if (sig.isExecutableBinaryOrScript()) {
            boolean matchesDeclared = isDeclaredExtensionCompatible(sig, ext);
            if (!matchesDeclared) {
                String declaredLabel = ext.isEmpty() ? "(no extension)" : "'" + ext + "'";
                return new InspectionResult(
                        sig,
                        true,
                        true,
                        true,
                        "Extension spoofing detected: file '" + sanitizedFileName + "' declares "
                                + declaredLabel + " but content matches " + sig.getDescription()
                );
            }
            if (effectivePolicy == FileReceivePolicy.BLOCK_EXECUTABLES
                    || effectivePolicy == FileReceivePolicy.SAFE_ALLOWLIST_ONLY) {
                return new InspectionResult(
                        sig,
                        false,
                        true,
                        true,
                        "Blocked by policy (" + effectivePolicy.getDisplayName()
                                + "): content matches " + sig.getDescription()
                );
            }
            return new InspectionResult(
                    sig,
                    false,
                    false,
                    true,
                    "Executable signature verified (" + sig.getDescription() + ") - routing to Quarantine"
            );
        }

        // Catch OLE2 MSI installer disguised as a benign non-Office extension (e.g. .jpg, .png, .txt, .pdf)
        if (sig == DetectedSignature.OLE2_COMPOUND && isClearlyNonOleExtension(ext)) {
            return new InspectionResult(
                    sig,
                    true,
                    true,
                    true,
                    "Suspicious format mismatch: file '" + sanitizedFileName
                            + "' declares '" + ext + "' but content matches " + sig.getDescription()
            );
        }

        return new InspectionResult(sig, false, false, false, sig.getDescription());
    }

    private static boolean isDeclaredExtensionCompatible(DetectedSignature sig, String ext) {
        String lower = ext == null ? "" : ext.toLowerCase(Locale.ROOT);
        return switch (sig) {
            case WINDOWS_PE -> PE_DECLARED_EXTENSIONS.contains(lower);
            case LINUX_ELF -> ELF_DECLARED_EXTENSIONS.contains(lower);
            case MACOS_MACHO, JAVA_CLASS_OR_FAT_MACHO -> MACHO_DECLARED_EXTENSIONS.contains(lower);
            case SHEBANG_SCRIPT -> SHEBANG_DECLARED_EXTENSIONS.contains(lower);
            default -> true;
        };
    }

    private static boolean isClearlyNonOleExtension(String ext) {
        return switch (ext) {
            case ".txt", ".md", ".csv", ".json", ".xml", ".pdf",
                    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp",
                    ".mp3", ".wav", ".mp4", ".mkv", ".mov" -> true;
            default -> false;
        };
    }
}
