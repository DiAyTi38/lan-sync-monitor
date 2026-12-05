package com.lansync.transport;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.util.Objects;

/**
 * Security and filesystem utilities for safe LAN file reception:
 * Path Traversal sanitization, collision-safe filename resolution, and .part staging cleanup.
 */
public final class FileSafety {

    private static final String DEFAULT_FILENAME = "unnamed-file.bin";
    private static final int MAX_FILENAME_CHARS = 200;

    private FileSafety() {
    }

    /**
     * Strips any directory components (both POSIX '/' and Windows '\'), traversal segments,
     * and control characters, returning a safe single-segment filename.
     */
    public static String sanitizeFileName(String rawFileName) {
        if (rawFileName == null || rawFileName.isBlank()) {
            return DEFAULT_FILENAME;
        }
        // Normalize Windows backslashes and strip control characters before Path parsing
        StringBuilder preCleaned = new StringBuilder(rawFileName.length());
        for (int i = 0; i < rawFileName.length(); i++) {
            char c = rawFileName.charAt(i);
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
