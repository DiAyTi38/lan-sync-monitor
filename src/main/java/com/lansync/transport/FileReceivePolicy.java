package com.lansync.transport;

/**
 * Receiver-enforced security policy governing inbound file transfer requests and content inspection.
 */
public enum FileReceivePolicy {

    /**
     * Allows executables/scripts only after explicit high-risk user confirmation,
     * landing them in a dedicated Quarantine directory with OS-level execution protections.
     * Spoofed executables (extension vs Magic Bytes mismatch) are always blocked.
     */
    WARN_AND_QUARANTINE("Warn & Quarantine Executables"),

    /**
     * Strictly auto-rejects high-risk executables/scripts at FILE_REQ and aborts any
     * executable binary detected via Magic Bytes inspection.
     */
    BLOCK_EXECUTABLES("Block Executables (Strict)"),

    /**
     * Strictly accepts only known safe document, text, and media extensions, rejecting
     * executables, scripts, archives, macro-enabled files, and spoofed binaries.
     */
    SAFE_ALLOWLIST_ONLY("Safe Documents/Media Only");

    private final String displayName;

    FileReceivePolicy(String displayName) {
        this.displayName = displayName;
    }

    public String getDisplayName() {
        return displayName;
    }

    @Override
    public String toString() {
        return displayName;
    }
}
