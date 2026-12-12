package com.lansync.transport;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermission;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;

/**
 * Security and filesystem utilities for safe LAN file reception:
 * Path Traversal & Unicode BiDi/RLO sanitization, executable/spoofing risk assessment,
 * Quarantine directory routing, collision-safe filename resolution, .part staging cleanup,
 * and OS-level landing hardening (POSIX non-executable 0644 & Windows Mark-of-the-Web).
 */
public final class FileSafety {

    private static final String DEFAULT_FILENAME = "unnamed-file.bin";
    private static final int MAX_FILENAME_CHARS = 200;
    public static final String QUARANTINE_FOLDER_NAME = "Quarantine";

    private static final Set<String> HIGH_RISK_EXTENSIONS = Set.of(
            ".exe", ".msi", ".msp", ".mst", ".bat", ".cmd", ".ps1", ".psm1", ".psd1",
            ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".scr", ".com", ".pif",
            ".lnk", ".hta", ".cpl", ".msc", ".reg", ".dll", ".sys", ".drv", ".ocx",
            ".jar", ".jnlp", ".class", ".sh", ".bash", ".zsh", ".csh", ".ksh", ".command",
            ".app", ".dmg", ".pkg", ".deb", ".rpm", ".appimage", ".run", ".elf",
            ".py", ".pyc", ".rb", ".pl", ".php", ".apk", ".ipa", ".inf", ".scf", ".url"
    );

    private static final Set<String> MEDIUM_RISK_EXTENSIONS = Set.of(
            ".docm", ".xlsm", ".pptm", ".dotm", ".xltm", ".potm", ".xlam", ".ppam",
            ".zip", ".rar", ".7z", ".tar", ".gz", ".tgz", ".bz2", ".xz",
            ".iso", ".img", ".vhd", ".vhdx", ".cab",
            ".html", ".htm", ".xhtml", ".svg"
    );

    private static final Set<String> SAFE_ALLOWLIST_EXTENSIONS = Set.of(
            ".txt", ".md", ".csv", ".tsv", ".json", ".yaml", ".yml", ".xml", ".pdf",
            ".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".ico",
            ".mp3", ".wav", ".flac", ".ogg", ".mp4", ".mkv", ".mov", ".webm", ".avi",
            ".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp", ".rtf", ".log"
    );

    private static final Set<String> DECOY_DOCUMENT_EXTENSIONS = Set.of(
            ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
            ".txt", ".jpg", ".jpeg", ".png", ".gif", ".mp3", ".mp4", ".csv", ".rtf", ".zip"
    );

    private static final Set<PosixFilePermission> NON_EXECUTABLE_POSIX_PERMS = EnumSet.of(
            PosixFilePermission.OWNER_READ,
            PosixFilePermission.OWNER_WRITE,
            PosixFilePermission.GROUP_READ,
            PosixFilePermission.OTHERS_READ
    );

    public record HardeningResult(boolean posixNonExecutableApplied, boolean windowsMotwApplied, String summary) {
    }

    private FileSafety() {
    }

    /**
     * Checks whether a raw filename contains Unicode BiDi / Right-to-Left Override (RLO)
     * control characters commonly abused to disguise executable extensions (e.g. U+202E).
     */
    public static boolean containsBidiControl(String rawFileName) {
        if (rawFileName == null || rawFileName.isEmpty()) {
            return false;
        }
        for (int i = 0; i < rawFileName.length(); i++) {
            if (isBidiControlChar(rawFileName.charAt(i))) {
                return true;
            }
        }
        return false;
    }

    private static boolean isBidiControlChar(char c) {
        return (c >= '\u202A' && c <= '\u202E')
                || (c >= '\u2066' && c <= '\u2069')
                || c == '\u200E'
                || c == '\u200F'
                || c == '\u061C';
    }

    private static boolean isZeroWidthChar(char c) {
        return (c >= '\u200B' && c <= '\u200D') || c == '\uFEFF';
    }

    /**
     * Strips any directory components (both POSIX '/' and Windows '\'), traversal segments,
     * ASCII control characters, Unicode BiDi/RLO spoofing characters, and zero-width characters,
     * returning a safe single-segment filename.
     */
    public static String sanitizeFileName(String rawFileName) {
        if (rawFileName == null || rawFileName.isBlank()) {
            return DEFAULT_FILENAME;
        }
        // Normalize Windows backslashes, strip BiDi/zero-width spoof chars and control chars
        StringBuilder preCleaned = new StringBuilder(rawFileName.length());
        for (int i = 0; i < rawFileName.length(); i++) {
            char c = rawFileName.charAt(i);
            if (isBidiControlChar(c) || isZeroWidthChar(c)) {
                continue;
            }
            if (c == '\\') {
                preCleaned.append('/');
            } else if (c < 0x20 || c == 0x7F || c == '\0') {
                preCleaned.append('_');
            } else {
                preCleaned.append(c);
            }
        }
        String normalizedSlashes = preCleaned.toString();
        // Handle Windows drive letter prefix like "C:file.txt" if no slash was present
        if (normalizedSlashes.length() >= 2 && Character.isLetter(normalizedSlashes.charAt(0))
                && normalizedSlashes.charAt(1) == ':') {
            normalizedSlashes = normalizedSlashes.substring(2);
        }

        String candidate;
        try {
            Path leaf = Paths.get(normalizedSlashes).getFileName();
            candidate = leaf == null ? "" : leaf.toString();
        } catch (Exception invalidPath) {
            int lastSlash = normalizedSlashes.lastIndexOf('/');
            candidate = lastSlash >= 0 ? normalizedSlashes.substring(lastSlash + 1) : normalizedSlashes;
        }

        String result = candidate.replace('/', '_').replace('\\', '_').trim();
        // Trim trailing dots/spaces that Windows silently strips when resolving extensions
        while (result.endsWith(".") && result.length() > 1) {
            result = result.substring(0, result.length() - 1).trim();
        }
        if (result.isEmpty() || ".".equals(result) || "..".equals(result)) {
            return DEFAULT_FILENAME;
        }
        if (result.length() > MAX_FILENAME_CHARS) {
            int dot = result.lastIndexOf('.');
            if (dot > 0 && dot < result.length() - 1 && (result.length() - dot) <= 20) {
                String ext = result.substring(dot);
                result = result.substring(0, MAX_FILENAME_CHARS - ext.length()) + ext;
            } else {
                result = result.substring(0, MAX_FILENAME_CHARS);
            }
        }
        return result;
    }

    /**
     * Extracts the lowercase final extension (including leading dot), or empty string if none.
     */
    public static String extractLowercaseExtension(String fileName) {
        if (fileName == null || fileName.isBlank()) {
            return "";
        }
        int dot = fileName.lastIndexOf('.');
        if (dot <= 0 || dot >= fileName.length() - 1) {
            return "";
        }
        return fileName.substring(dot).toLowerCase(Locale.ROOT);
    }

    /**
     * Evaluates filename security risks including executable extensions, double extensions,
     * Unicode BiDi/RLO spoofing characters, and excessive whitespace padding before extensions.
     */
    public static FileRiskAssessment assessFileNameRisk(String rawFileName, String sanitizedFileName) {
        String safe = (sanitizedFileName == null || sanitizedFileName.isBlank())
                ? sanitizeFileName(rawFileName)
                : sanitizedFileName;
        String ext = extractLowercaseExtension(safe);

        boolean bidiSpoof = containsBidiControl(rawFileName);
        boolean hiddenSpaces = hasExcessiveWhitespacePadding(safe);
        boolean isHighExt = HIGH_RISK_EXTENSIONS.contains(ext);
        boolean isMedExt = MEDIUM_RISK_EXTENSIONS.contains(ext);
        boolean inSafeAllowlist = SAFE_ALLOWLIST_EXTENSIONS.contains(ext);
        boolean doubleExt = isSuspiciousDoubleExtension(safe, ext, isHighExt || isMedExt);

        List<String> warnings = new ArrayList<>();
        FileRiskAssessment.RiskLevel level = FileRiskAssessment.RiskLevel.LOW;

        if (bidiSpoof) {
            level = FileRiskAssessment.RiskLevel.HIGH;
            warnings.add("Unicode BiDi/RLO spoofing characters stripped from filename");
        }
        if (doubleExt) {
            level = FileRiskAssessment.RiskLevel.HIGH;
            warnings.add("Suspicious double extension detected ('" + safe + "')");
        }
        if (hiddenSpaces) {
            level = FileRiskAssessment.RiskLevel.HIGH;
            warnings.add("Excessive whitespace padding before extension (extension-hiding trick)");
        }
        if (isHighExt) {
            level = FileRiskAssessment.RiskLevel.HIGH;
            warnings.add("Executable or script file type ('" + ext + "') can run arbitrary code");
        } else if (isMedExt && level == FileRiskAssessment.RiskLevel.LOW) {
            level = FileRiskAssessment.RiskLevel.MEDIUM;
            warnings.add("Archive, macro-capable, or active web file ('" + ext + "') - inspect before opening");
        }

        return new FileRiskAssessment(
                level,
                ext,
                doubleExt,
                bidiSpoof,
                hiddenSpaces,
                inSafeAllowlist && !bidiSpoof && !doubleExt && !hiddenSpaces,
                warnings
        );
    }

    /**
     * Evaluates whether an incoming request should be auto-rejected before prompting the user.
     *
     * @return non-null rejection reason if blocked by receiver policy, or null if allowed to prompt
     */
    public static String evaluatePolicyBeforeApproval(FileReceivePolicy policy, FileRiskAssessment risk) {
        FileReceivePolicy effective = policy == null ? FileReceivePolicy.WARN_AND_QUARANTINE : policy;
        Objects.requireNonNull(risk, "risk must not be null");

        return switch (effective) {
            case WARN_AND_QUARANTINE -> null;
            case BLOCK_EXECUTABLES -> risk.isHighRisk()
                    ? "Blocked by receiver policy (Block Executables): " + risk.summaryText()
                    : null;
            case SAFE_ALLOWLIST_ONLY -> !risk.inSafeAllowlist()
                    ? "Blocked by receiver policy (Safe Documents/Media Only): file extension '"
                    + (risk.extension().isEmpty() ? "(none)" : risk.extension())
                    + "' is not in the safe allowlist"
                    : null;
        };
    }

    public static Path resolveQuarantineDir(Path saveDir) {
        Objects.requireNonNull(saveDir, "saveDir must not be null");
        return saveDir.toAbsolutePath().normalize().resolve(QUARANTINE_FOLDER_NAME);
    }

    /**
     * Applies best-effort OS-level execution protections to a newly committed file:
     * - POSIX (macOS/Linux): removes all execute bits (0644 rw-r--r--).
     * - Windows: writes NTFS Mark-of-the-Web (:Zone.Identifier ZoneId=3) so SmartScreen/Defender inspects it.
     */
    public static HardeningResult hardenReceivedFile(Path finalPath) {
        Objects.requireNonNull(finalPath, "finalPath must not be null");
        boolean posixApplied = false;
        boolean motwApplied = false;

        if (FileSystems.getDefault().supportedFileAttributeViews().contains("posix")) {
            try {
                Files.setPosixFilePermissions(finalPath, NON_EXECUTABLE_POSIX_PERMS);
                posixApplied = true;
            } catch (Exception ignored) {
                // Best-effort on non-POSIX filesystems mounted on POSIX OS
            }
        }

        String osName = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        if (osName.contains("win")) {
            motwApplied = applyWindowsMarkOfTheWeb(finalPath);
        }

        String summary;
        if (posixApplied && motwApplied) {
            summary = "POSIX 0644 + Windows MotW";
        } else if (posixApplied) {
            summary = "POSIX non-executable (0644)";
        } else if (motwApplied) {
            summary = "Windows Mark-of-the-Web (ZoneId=3)";
        } else {
            summary = "No OS-specific hardening available";
        }
        return new HardeningResult(posixApplied, motwApplied, summary);
    }

    private static boolean applyWindowsMarkOfTheWeb(Path finalPath) {
        try {
            Path adsPath = Paths.get(finalPath.toAbsolutePath() + ":Zone.Identifier");
            String content = "[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=about:internet\r\n";
            Files.writeString(adsPath, content, StandardCharsets.UTF_8);
            return true;
        } catch (Exception ignored) {
            // Non-NTFS volumes (FAT32/exFAT) do not support Alternate Data Streams
            return false;
        }
    }

    private static boolean isSuspiciousDoubleExtension(String safeName, String finalExt, boolean finalIsRisky) {
        if (!finalIsRisky || finalExt.isEmpty()) {
            return false;
        }
        String withoutFinal = safeName.substring(0, safeName.length() - finalExt.length()).trim();
        String prevExt = extractLowercaseExtension(withoutFinal);
        return !prevExt.isEmpty() && DECOY_DOCUMENT_EXTENSIONS.contains(prevExt);
    }

    private static boolean hasExcessiveWhitespacePadding(String safeName) {
        int dot = safeName.lastIndexOf('.');
        if (dot <= 0) {
            return false;
        }
        String stem = safeName.substring(0, dot);
        int maxRun = 0;
        int currentRun = 0;
        for (int i = 0; i < stem.length(); i++) {
            if (Character.isWhitespace(stem.charAt(i))) {
                currentRun++;
                if (currentRun > maxRun) {
                    maxRun = currentRun;
                }
            } else {
                currentRun = 0;
            }
        }
        return maxRun >= 5;
    }

    /**
     * Resolves a target path inside saveDir, guaranteeing it stays strictly inside saveDir
     * and appending " (1)", " (2)", ... if a file with the same name already exists.
     */
    public static Path resolveUniqueTarget(Path saveDir, String safeFileName) throws IOException {
        Objects.requireNonNull(saveDir, "saveDir must not be null");
        String sanitized = sanitizeFileName(safeFileName);
        Path baseDir = saveDir.toAbsolutePath().normalize();
        Files.createDirectories(baseDir);

        Path candidate = baseDir.resolve(sanitized).normalize();
        ensureInsideDirectory(baseDir, candidate);
        if (!Files.exists(candidate)) {
            return candidate;
        }

        int dot = sanitized.lastIndexOf('.');
        String stem = dot > 0 ? sanitized.substring(0, dot) : sanitized;
        String ext = dot > 0 ? sanitized.substring(dot) : "";

        for (int counter = 1; counter < 10_000; counter++) {
            Path next = baseDir.resolve(stem + " (" + counter + ")" + ext).normalize();
            ensureInsideDirectory(baseDir, next);
            if (!Files.exists(next)) {
                return next;
            }
        }
        throw new IOException("Could not find a unique filename for " + sanitized + " in " + baseDir);
    }

    /**
     * Builds a unique temporary .part path inside saveDir for an active transfer.
     */
    public static Path buildPartPath(Path saveDir, String safeFileName, String transferId) throws IOException {
        Objects.requireNonNull(saveDir, "saveDir must not be null");
        Objects.requireNonNull(transferId, "transferId must not be null");
        String sanitized = sanitizeFileName(safeFileName);
        String shortId = transferId.replaceAll("[^a-zA-Z0-9-]", "");
        if (shortId.length() > 12) {
            shortId = shortId.substring(0, 12);
        }
        Path baseDir = saveDir.toAbsolutePath().normalize();
        Files.createDirectories(baseDir);
        Path partPath = baseDir.resolve("." + sanitized + "." + shortId + ".part").normalize();
        ensureInsideDirectory(baseDir, partPath);
        return partPath;
    }

    public static void movePartToFinal(Path partPath, Path finalPath) throws IOException {
        try {
            Files.move(partPath, finalPath, StandardCopyOption.ATOMIC_MOVE);
        } catch (IOException atomicUnsupported) {
            Files.move(partPath, finalPath);
        }
    }

    public static void deleteQuietly(Path path) {
        if (path != null) {
            try {
                Files.deleteIfExists(path);
            } catch (IOException ignored) {
                // Best-effort cleanup
            }
        }
    }

    private static void ensureInsideDirectory(Path baseDir, Path target) throws IOException {
        if (!target.startsWith(baseDir) || target.equals(baseDir)) {
            throw new IOException("Path traversal blocked: " + target + " escapes " + baseDir);
        }
    }
}
