package com.lansync.transport;

/**
 * Callback invoked on a worker thread (never EDT directly) to ask the local user
 * whether to accept or reject an incoming file transfer request.
 */
@FunctionalInterface
public interface FileApprovalHandler {

    /**
     * @return true to accept and begin streaming chunks, false to reject
     */
    boolean requestApproval(IncomingFileRequest request);
}
