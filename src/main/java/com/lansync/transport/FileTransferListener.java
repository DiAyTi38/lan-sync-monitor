package com.lansync.transport;

/**
 * Observer notified on file transfer progress and state transitions.
 */
@FunctionalInterface
public interface FileTransferListener {

    void onTransferUpdated(FileTransferSnapshot snapshot);
}
