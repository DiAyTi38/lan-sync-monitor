package com.lansync.transport;

import java.nio.file.Path;
import java.util.Objects;

/**
 * Immutable progress and state snapshot for an outbound or inbound file transfer.
 */
public record FileTransferSnapshot(
        String transferId,
        Direction direction,
        String peerUuid,
        String peerName,
        String fileName,
        long totalBytes,
        long bytesTransferred,
        double speedBytesPerSec,
        TransferState state,
        String statusMessage,
        String sha256Hex,
        Path targetPath
) {

    public enum Direction {
        SEND,
        RECEIVE
    }

    public enum TransferState {
        REQUESTING,
        WAITING_APPROVAL,
        TRANSFERRING,
        VERIFYING,
        COMPLETED,
        REJECTED,
        CANCELLED,
        FAILED
    }

    public FileTransferSnapshot {
        Objects.requireNonNull(transferId, "transferId must not be null");
        Objects.requireNonNull(direction, "direction must not be null");
        Objects.requireNonNull(peerUuid, "peerUuid must not be null");
        Objects.requireNonNull(peerName, "peerName must not be null");
        Objects.requireNonNull(fileName, "fileName must not be null");
        Objects.requireNonNull(state, "state must not be null");
    }

    public double progressPercent() {
        if (totalBytes == 0) {
            return state == TransferState.COMPLETED ? 100.0 : 0.0;
        }
        return Math.min(100.0, (bytesTransferred * 100.0) / totalBytes);
    }

    public double speedMegaBytesPerSec() {
        return speedBytesPerSec / (1024.0 * 1024.0);
    }

    public boolean isTerminal() {
        return state == TransferState.COMPLETED
                || state == TransferState.REJECTED
                || state == TransferState.CANCELLED
                || state == TransferState.FAILED;
    }
}
