package com.lansync.transport;

import java.util.Optional;

/**
 * Abstraction over the OS system clipboard for testability and headless safety.
 */
public interface ClipboardAccessor {

    /**
     * Reads UTF-8 text from the clipboard.
     *
     * @return Optional text if clipboard has text, empty if clipboard is empty
     * @throws ClipboardAccessException if clipboard holds non-text data (images/files) or is unavailable
     */
    Optional<String> readText() throws ClipboardAccessException;

    /**
     * Writes UTF-8 text to the clipboard.
     */
    void writeText(String text) throws ClipboardAccessException;
}
