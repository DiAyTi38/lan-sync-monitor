package com.lansync.transport;

import java.io.IOException;

/**
 * Thrown when local clipboard access or validation fails (e.g., non-text flavor or oversized payload).
 */
public class ClipboardAccessException extends IOException {

    public ClipboardAccessException(String message) {
        super(message);
    }

    public ClipboardAccessException(String message, Throwable cause) {
        super(message, cause);
    }
}
