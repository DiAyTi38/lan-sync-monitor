package com.lansync.transport;

import java.awt.GraphicsEnvironment;
import java.awt.Toolkit;
import java.awt.datatransfer.Clipboard;
import java.awt.datatransfer.DataFlavor;
import java.awt.datatransfer.StringSelection;
import java.awt.datatransfer.Transferable;
import java.awt.datatransfer.UnsupportedFlavorException;
import java.io.IOException;
import java.util.Optional;

/**
 * OS SystemClipboard implementation supporting UTF-8 text only.
 */
public final class SystemClipboardAccessor implements ClipboardAccessor {

    @Override
    public Optional<String> readText() throws ClipboardAccessException {
        if (GraphicsEnvironment.isHeadless()) {
            throw new ClipboardAccessException("System clipboard is unavailable in headless mode");
        }
        try {
            Clipboard clipboard = Toolkit.getDefaultToolkit().getSystemClipboard();
            Transferable contents = clipboard.getContents(null);
            if (contents == null || contents.getTransferDataFlavors().length == 0) {
                return Optional.empty();
            }
            if (!contents.isDataFlavorSupported(DataFlavor.stringFlavor)) {
                throw new ClipboardAccessException(
                        "System Clipboard only supports UTF-8 Text (images or files cannot be synced)"
                );
            }
            Object data = contents.getTransferData(DataFlavor.stringFlavor);
            if (data instanceof String s) {
                return s.isEmpty() ? Optional.empty() : Optional.of(s);
            }
            return Optional.empty();
        } catch (UnsupportedFlavorException e) {
            throw new ClipboardAccessException(
                    "System Clipboard only supports UTF-8 Text (images or files cannot be synced)", e
            );
        } catch (IllegalStateException | IOException e) {
            throw new ClipboardAccessException("Unable to read System Clipboard: " + e.getMessage(), e);
        }
    }

    @Override
    public void writeText(String text) throws ClipboardAccessException {
        if (GraphicsEnvironment.isHeadless()) {
            throw new ClipboardAccessException("System clipboard is unavailable in headless mode");
        }
        try {
            Clipboard clipboard = Toolkit.getDefaultToolkit().getSystemClipboard();
            StringSelection selection = new StringSelection(text);
            clipboard.setContents(selection, selection);
        } catch (IllegalStateException e) {
            throw new ClipboardAccessException("Unable to write System Clipboard: " + e.getMessage(), e);
        }
    }
}
