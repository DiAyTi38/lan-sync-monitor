package com.lansync.transport;

import com.lansync.monitor.PresenceManager;
import com.lansync.protocol.IdentityVerifier;
import com.lansync.protocol.NetworkEvent;
import com.lansync.protocol.NetworkEventListener;
import com.lansync.protocol.NetworkEventType;
import com.lansync.protocol.NodeIdentity;
import com.lansync.protocol.PacketFrame;
import com.lansync.protocol.PeerInfo;
import com.lansync.protocol.ProtocolConstants;
import com.lansync.protocol.ProtocolException;
import com.lansync.protocol.TcpFrameType;

import java.io.BufferedOutputStream;
import java.io.Closeable;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayDeque;
import java.util.Collection;
import java.util.Deque;
import java.util.HexFormat;
import java.util.Objects;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.IntSupplier;
import java.util.function.Supplier;

/**
 * Reliable dedicated-TCP file transfer service with 64 KB chunking, single-pass streaming SHA-256,
 * Path Traversal &amp; BiDi/RLO protection, receiver security policies, Magic Bytes spoofing detection,
 * Quarantine routing, OS-level file hardening, rate limiting, atomic .part staging/cleanup,
 * and bidirectional cancellation.
 */
public final class FileTransferService implements Closeable {

    private static final long PROGRESS_EMIT_INTERVAL_NANOS = 100_000_000L; // 100ms
    public static final long DEFAULT_MAX_RECEIVE_FILE_SIZE_BYTES = 2L * 1024 * 1024 * 1024; // 2 GiB
    public static final int DEFAULT_RATE_LIMIT_MAX_REQUESTS = 10;
    public static final long DEFAULT_RATE_LIMIT_WINDOW_MS = 30_000L;
    private static final int MAGIC_PROBE_BYTES = 64;
    private static final int MAGIC_MIN_READY_BYTES = 8;

    private static final class ActiveTransferControl {
        final String transferId;
        final TcpConnection connection;
        final AtomicBoolean localCancelled = new AtomicBoolean(false);
        final AtomicBoolean remoteCancelled = new AtomicBoolean(false);
        volatile String cancelReason = "Cancelled";

        ActiveTransferControl(String transferId, TcpConnection connection) {
            this.transferId = transferId;
            this.connection = connection;
        }

        boolean isCancelled() {
            return localCancelled.get() || remoteCancelled.get();
        }
    }

    private final NodeIdentity localIdentity;
    private final IntSupplier tcpPortSupplier;
    private final IntSupplier udpPortSupplier;
    private final Supplier<Collection<PeerInfo>> knownPeersSupplier;
    private final PresenceManager presenceManager;
    private final IdentityVerifier identityVerifier;
    private final NetworkEventListener eventListener;
    private final ExecutorService executor;
    private final boolean ownsExecutor;

    private final AtomicReference<Path> saveDirectory;
    private final AtomicReference<FileReceivePolicy> receivePolicy =
            new AtomicReference<>(FileReceivePolicy.WARN_AND_QUARANTINE);
    private final CopyOnWriteArrayList<FileTransferListener> transferListeners = new CopyOnWriteArrayList<>();
    private final ConcurrentHashMap<String, ActiveTransferControl> activeTransfers = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, FileTransferSnapshot> snapshots = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, Deque<Long>> inboundRequestWindows = new ConcurrentHashMap<>();
    private final ReentrantLock targetResolveLock = new ReentrantLock();

    private volatile FileApprovalHandler approvalHandler = request -> false;
    private volatile PeerLearnedCallback peerLearnedCallback;
    private volatile long maxReceiveFileSizeBytes = DEFAULT_MAX_RECEIVE_FILE_SIZE_BYTES;
    private volatile int rateLimitMaxRequests = DEFAULT_RATE_LIMIT_MAX_REQUESTS;
    private volatile long rateLimitWindowNanos = DEFAULT_RATE_LIMIT_WINDOW_MS * 1_000_000L;

    public FileTransferService(
            NodeIdentity localIdentity,
            IntSupplier tcpPortSupplier,
            IntSupplier udpPortSupplier,
            Supplier<Collection<PeerInfo>> knownPeersSupplier,
            PresenceManager presenceManager,
            IdentityVerifier identityVerifier,
            Path initialSaveDirectory,
            NetworkEventListener eventListener
    ) {
        this(
                localIdentity,
                tcpPortSupplier,
                udpPortSupplier,
                knownPeersSupplier,
                presenceManager,
                identityVerifier,
                initialSaveDirectory,
                eventListener,
                Executors.newCachedThreadPool(),
                true
        );
    }

    public FileTransferService(
            NodeIdentity localIdentity,
            IntSupplier tcpPortSupplier,
            IntSupplier udpPortSupplier,
            Supplier<Collection<PeerInfo>> knownPeersSupplier,
            PresenceManager presenceManager,
            IdentityVerifier identityVerifier,
            Path initialSaveDirectory,
            NetworkEventListener eventListener,
            ExecutorService executor
    ) {
        this(
                localIdentity,
                tcpPortSupplier,
                udpPortSupplier,
                knownPeersSupplier,
                presenceManager,
                identityVerifier,
                initialSaveDirectory,
                eventListener,
                executor,
                false
        );
    }

    private FileTransferService(
            NodeIdentity localIdentity,
            IntSupplier tcpPortSupplier,
            IntSupplier udpPortSupplier,
            Supplier<Collection<PeerInfo>> knownPeersSupplier,
            PresenceManager presenceManager,
            IdentityVerifier identityVerifier,
            Path initialSaveDirectory,
            NetworkEventListener eventListener,
            ExecutorService executor,
            boolean ownsExecutor
    ) {
        this.localIdentity = Objects.requireNonNull(localIdentity, "localIdentity must not be null");
        this.tcpPortSupplier = Objects.requireNonNull(tcpPortSupplier, "tcpPortSupplier must not be null");
        this.udpPortSupplier = Objects.requireNonNull(udpPortSupplier, "udpPortSupplier must not be null");
        this.knownPeersSupplier = Objects.requireNonNull(knownPeersSupplier, "knownPeersSupplier must not be null");
        this.presenceManager = Objects.requireNonNull(presenceManager, "presenceManager must not be null");
        this.identityVerifier = Objects.requireNonNull(identityVerifier, "identityVerifier must not be null");
        this.saveDirectory = new AtomicReference<>(
                Objects.requireNonNull(initialSaveDirectory, "initialSaveDirectory must not be null")
        );
        this.eventListener = eventListener;
        this.executor = Objects.requireNonNull(executor, "executor must not be null");
        this.ownsExecutor = ownsExecutor;
    }

    public void registerOn(PacketRouter router) {
        Objects.requireNonNull(router, "router must not be null");
        router.register(TcpFrameType.FILE_REQ, this::handleIncomingFileRequest);
    }

    public void setApprovalHandler(FileApprovalHandler handler) {
        this.approvalHandler = Objects.requireNonNull(handler, "handler must not be null");
    }

    public void setPeerLearnedCallback(PeerLearnedCallback callback) {
        this.peerLearnedCallback = callback;
    }

    public void setSaveDirectory(Path directory) {
        this.saveDirectory.set(Objects.requireNonNull(directory, "directory must not be null"));
    }

    public Path getSaveDirectory() {
        return saveDirectory.get();
    }

    public void setReceivePolicy(FileReceivePolicy policy) {
        FileReceivePolicy next = Objects.requireNonNull(policy, "policy must not be null");
        FileReceivePolicy prev = receivePolicy.getAndSet(next);
        if (prev != next) {
            emitEvent(NetworkEventType.NETWORK_CONFIG,
                    "Inbound file security policy set to: " + next.getDisplayName());
        }
    }

    public FileReceivePolicy getReceivePolicy() {
        return receivePolicy.get();
    }

    /**
     * Sets maximum inbound file size in bytes (0 or negative disables the limit).
     */
    public void setMaxReceiveFileSizeBytes(long maxBytes) {
        this.maxReceiveFileSizeBytes = Math.max(0L, maxBytes);
    }

    public long getMaxReceiveFileSizeBytes() {
        return maxReceiveFileSizeBytes;
    }

    /**
     * Configures per-sender sliding-window rate limit for inbound FILE_REQ frames.
     * Pass maxRequests <= 0 to disable rate limiting.
     */
    public void setInboundRateLimit(int maxRequests, long windowMs) {
        this.rateLimitMaxRequests = Math.max(0, maxRequests);
        this.rateLimitWindowNanos = Math.max(1_000L, windowMs) * 1_000_000L;
    }

    public void addListener(FileTransferListener listener) {
        Objects.requireNonNull(listener, "listener must not be null");
        transferListeners.addIfAbsent(listener);
    }

    public void removeListener(FileTransferListener listener) {
        transferListeners.remove(listener);
    }

    public FileTransferSnapshot getSnapshot(String transferId) {
        return snapshots.get(transferId);
    }

    /**
     * Requests cancellation of an active outbound or inbound transfer.
     */
    public boolean cancelTransfer(String transferId, String reason) {
        ActiveTransferControl control = activeTransfers.get(transferId);
        if (control == null) {
            return false;
        }
        control.cancelReason = (reason == null || reason.isBlank()) ? "Cancelled by user" : reason;
        if (control.localCancelled.compareAndSet(false, true)) {
            try {
                control.connection.writeFrame(
                        TcpFrameType.FILE_CANCEL,
                        FileTransferCodec.encodeFileCancel(transferId, control.cancelReason)
                );
            } catch (IOException ignored) {
                // Connection may already be closing; closing socket wakes reader immediately.
            }
            try {
                control.connection.close();
            } catch (IOException ignored) {
            }
        }
        return true;
    }

    public CompletableFuture<FileTransferSnapshot> sendFileAsync(PeerInfo targetPeer, Path sourceFile) {
        Objects.requireNonNull(targetPeer, "targetPeer must not be null");
        Objects.requireNonNull(sourceFile, "sourceFile must not be null");
        return CompletableFuture.supplyAsync(() -> sendFileBlocking(targetPeer, sourceFile), executor);
    }

    public FileTransferSnapshot sendFileBlocking(PeerInfo targetPeer, Path sourceFile) {
        Objects.requireNonNull(targetPeer, "targetPeer must not be null");
        Objects.requireNonNull(sourceFile, "sourceFile must not be null");

        if (!Files.isRegularFile(sourceFile) || !Files.isReadable(sourceFile)) {
            throw new IllegalArgumentException("Source file is missing or unreadable: " + sourceFile);
        }

        long fileSize;
        try {
            fileSize = Files.size(sourceFile);
        } catch (IOException e) {
            throw new IllegalArgumentException("Failed to read file size: " + sourceFile, e);
        }

        String transferId = UUID.randomUUID().toString();
        String fileName = sourceFile.getFileName().toString();

        FileTransferSnapshot current = new FileTransferSnapshot(
                transferId,
                FileTransferSnapshot.Direction.SEND,
                targetPeer.nodeUuid(),
                targetPeer.hostname(),
                fileName,
                fileSize,
                0L,
                0.0,
                FileTransferSnapshot.TransferState.REQUESTING,
                "Connecting to " + targetPeer.endpointLabel() + "...",
                "",
                sourceFile
        );
        publishSnapshot(current);

        try (TcpConnection connection = TcpConnection.connect(targetPeer.address(), targetPeer.tcpPort())) {
            connection.setSoTimeout(ProtocolConstants.TCP_TRANSFER_SO_TIMEOUT_MS);

            ActiveTransferControl control = new ActiveTransferControl(transferId, connection);
            activeTransfers.put(transferId, control);

            try {
                byte[] reqPayload = FileTransferCodec.encodeFileReq(
                        localIdentity,
                        tcpPortSupplier.getAsInt(),
                        udpPortSupplier.getAsInt(),
                        transferId,
                        fileName,
                        fileSize
                );
                connection.writeFrame(TcpFrameType.FILE_REQ, reqPayload);
                emitEvent(NetworkEventType.FILE_REQUESTED, targetPeer.nodeUuid(),
                        "Sent FILE_REQ '" + fileName + "' (" + fileSize + " bytes) to " + targetPeer.hostname());

                current = updateState(current, FileTransferSnapshot.TransferState.WAITING_APPROVAL,
                        "Waiting for peer approval...", 0L, 0.0, "");

                PacketFrame respFrame = connection.readFrame();
                if (respFrame.type() == TcpFrameType.FILE_CANCEL) {
                    var cancel = FileTransferCodec.decodeFileCancel(respFrame.payload());
                    current = updateState(current, FileTransferSnapshot.TransferState.CANCELLED,
                            "Cancelled: " + cancel.reason(), 0L, 0.0, "");
                    emitEvent(NetworkEventType.FILE_CANCELLED, targetPeer.nodeUuid(), cancel.reason());
                    return current;
                }
                if (respFrame.type() != TcpFrameType.FILE_RESPONSE) {
                    throw new ProtocolException("Expected FILE_RESPONSE, got " + respFrame.type());
                }

                var response = FileTransferCodec.decodeFileResponse(respFrame.payload());
                if (!response.transferId().equals(transferId)) {
                    throw new ProtocolException("Mismatched transferId in FILE_RESPONSE");
                }
                if (!response.accepted()) {
                    String reason = response.reason().isBlank() ? "Rejected by peer" : response.reason();
                    current = updateState(current, FileTransferSnapshot.TransferState.REJECTED, reason, 0L, 0.0, "");
                    emitEvent(NetworkEventType.FILE_REJECTED, targetPeer.nodeUuid(),
                            "Peer rejected '" + fileName + "': " + reason);
                    return current;
                }

                emitEvent(NetworkEventType.FILE_ACCEPTED, targetPeer.nodeUuid(),
                        "Peer accepted '" + fileName + "'");
                current = updateState(current, FileTransferSnapshot.TransferState.TRANSFERRING,
                        "Sending chunks...", 0L, 0.0, "");

                return streamOutboundFile(connection, control, targetPeer, sourceFile, fileSize, current);
            } catch (Exception e) {
                if (control.isCancelled()) {
                    return finalizeCancelledOutbound(current, targetPeer, control, current.bytesTransferred());
                }
                throw e;
            } finally {
                activeTransfers.remove(transferId);
            }
        } catch (Exception e) {
            if (current.isTerminal()) {
                return current;
            }
            String msg = "Transfer failed: " + e.getMessage();
            current = updateState(current, FileTransferSnapshot.TransferState.FAILED, msg,
                    current.bytesTransferred(), 0.0, "");
            emitEvent(NetworkEventType.ERROR, targetPeer.nodeUuid(), msg);
            return current;
        }
    }

    private FileTransferSnapshot streamOutboundFile(
            TcpConnection connection,
            ActiveTransferControl control,
            PeerInfo targetPeer,
            Path sourceFile,
            long fileSize,
            FileTransferSnapshot current
    ) throws IOException {
        CompletableFuture<FileTransferCodec.FileResponsePayload> finalAckFuture = new CompletableFuture<>();
        Thread readerThread = new Thread(
                () -> listenOutboundControlFrames(connection, control, finalAckFuture),
                "lanp-file-send-ack-" + control.transferId.substring(0, 8)
        );
        readerThread.setDaemon(true);
        readerThread.start();

        MessageDigest sha256 = newSha256();
        byte[] buffer = new byte[ProtocolConstants.FILE_CHUNK_SIZE];
        long totalSent = 0L;
        int seq = 0;
        long startNano = System.nanoTime();
        long lastEmitNano = startNano;

        try (InputStream in = Files.newInputStream(sourceFile)) {
            int read;
            while ((read = in.read(buffer)) != -1) {
                if (control.isCancelled()) {
                    return finalizeCancelledOutbound(current, targetPeer, control, totalSent);
                }
                sha256.update(buffer, 0, read);
                byte[] chunkPayload = FileTransferCodec.encodeFileChunk(control.transferId, seq++, buffer, read);
                connection.writeFrame(TcpFrameType.FILE_CHUNK, chunkPayload);
                totalSent += read;

                long now = System.nanoTime();
                if (now - lastEmitNano >= PROGRESS_EMIT_INTERVAL_NANOS || totalSent == fileSize) {
                    double speed = computeSpeedBytesPerSec(totalSent, startNano, now);
                    current = updateState(current, FileTransferSnapshot.TransferState.TRANSFERRING,
                            "Sending...", totalSent, speed, "");
                    lastEmitNano = now;
                }
            }

            if (control.isCancelled()) {
                return finalizeCancelledOutbound(current, targetPeer, control, totalSent);
            }

            String sha256Hex = HexFormat.of().formatHex(sha256.digest());
            current = updateState(current, FileTransferSnapshot.TransferState.VERIFYING,
                    "Verifying SHA-256 on receiver...", totalSent,
                    computeSpeedBytesPerSec(totalSent, startNano, System.nanoTime()), sha256Hex);

            connection.writeFrame(
                    TcpFrameType.FILE_END,
                    FileTransferCodec.encodeFileEnd(control.transferId, sha256Hex, totalSent)
            );

            return awaitReceiverVerification(current, targetPeer, control, finalAckFuture, totalSent, sha256Hex);
        } catch (IOException e) {
            if (control.isCancelled()) {
                return finalizeCancelledOutbound(current, targetPeer, control, totalSent);
            }
            if (finalAckFuture.isDone() && !finalAckFuture.isCompletedExceptionally()) {
                String sha256Hex = HexFormat.of().formatHex(sha256.digest());
                return awaitReceiverVerification(current, targetPeer, control, finalAckFuture, totalSent, sha256Hex);
            }
            throw e;
        }
    }

    private void listenOutboundControlFrames(
            TcpConnection connection,
            ActiveTransferControl control,
            CompletableFuture<FileTransferCodec.FileResponsePayload> finalAckFuture
    ) {
        try {
            while (!control.isCancelled()) {
                PacketFrame frame = connection.readFrame();
                if (frame.type() == TcpFrameType.FILE_CANCEL) {
                    var cancel = FileTransferCodec.decodeFileCancel(frame.payload());
                    control.cancelReason = cancel.reason().isBlank() ? "Cancelled by receiver" : cancel.reason();
                    control.remoteCancelled.set(true);
                    finalAckFuture.completeExceptionally(new IOException(control.cancelReason));
                    return;
                }
                if (frame.type() == TcpFrameType.FILE_RESPONSE) {
                    var resp = FileTransferCodec.decodeFileResponse(frame.payload());
                    finalAckFuture.complete(resp);
                    return;
                }
            }
        } catch (EOFException eof) {
            if (!finalAckFuture.isDone()) {
                finalAckFuture.completeExceptionally(eof);
            }
        } catch (Exception e) {
            if (!finalAckFuture.isDone()) {
                finalAckFuture.completeExceptionally(e);
            }
        }
    }

    private FileTransferSnapshot awaitReceiverVerification(
            FileTransferSnapshot current,
            PeerInfo targetPeer,
            ActiveTransferControl control,
            CompletableFuture<FileTransferCodec.FileResponsePayload> finalAckFuture,
            long totalSent,
            String sha256Hex
    ) {
        try {
            var ack = finalAckFuture.get(ProtocolConstants.TCP_TRANSFER_SO_TIMEOUT_MS, TimeUnit.MILLISECONDS);
            if (!ack.accepted()) {
                String reason = ack.reason().isBlank() ? "Receiver verification failed" : ack.reason();
                current = updateState(current, FileTransferSnapshot.TransferState.FAILED,
                        reason, totalSent, 0.0, sha256Hex);
                emitEvent(NetworkEventType.FILE_HASH_FAIL, targetPeer.nodeUuid(),
                        "Receiver reported failure for '" + current.fileName() + "': " + reason);
                return current;
            }
            current = updateState(current, FileTransferSnapshot.TransferState.COMPLETED,
                    "Completed & SHA-256 verified", totalSent, current.speedBytesPerSec(), sha256Hex);
            emitEvent(NetworkEventType.FILE_HASH_OK, targetPeer.nodeUuid(),
                    "Sent '" + current.fileName() + "' (SHA-256: " + sha256Hex + ")");
            return current;
        } catch (ExecutionException e) {
            if (control.isCancelled()) {
                return finalizeCancelledOutbound(current, targetPeer, control, totalSent);
            }
            String reason = "No final verification from receiver: " + e.getCause().getMessage();
            current = updateState(current, FileTransferSnapshot.TransferState.FAILED, reason, totalSent, 0.0, sha256Hex);
            emitEvent(NetworkEventType.ERROR, targetPeer.nodeUuid(), reason);
            return current;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return finalizeCancelledOutbound(current, targetPeer, control, totalSent);
        } catch (TimeoutException e) {
            String reason = "Timed out waiting for receiver SHA-256 verification";
            current = updateState(current, FileTransferSnapshot.TransferState.FAILED, reason, totalSent, 0.0, sha256Hex);
            emitEvent(NetworkEventType.ERROR, targetPeer.nodeUuid(), reason);
            return current;
        }
    }

    private FileTransferSnapshot finalizeCancelledOutbound(
            FileTransferSnapshot current,
            PeerInfo targetPeer,
            ActiveTransferControl control,
            long totalSent
    ) {
        FileTransferSnapshot cancelled = updateState(current, FileTransferSnapshot.TransferState.CANCELLED,
                control.cancelReason, totalSent, 0.0, "");
        emitEvent(NetworkEventType.FILE_CANCELLED, targetPeer.nodeUuid(),
                "Transfer '" + current.fileName() + "' cancelled: " + control.cancelReason);
        return cancelled;
    }

    private void handleIncomingFileRequest(TcpConnection connection, PacketFrame firstFrame) throws IOException {
        connection.setSoTimeout(ProtocolConstants.TCP_TRANSFER_SO_TIMEOUT_MS);

        FileTransferCodec.FileReqPayload req;
        try {
            req = FileTransferCodec.decodeAndVerifyFileReq(firstFrame.payload(), identityVerifier);
        } catch (ProtocolException e) {
            emitEvent(NetworkEventType.SECURITY_WARNING,
                    "Rejected forged/invalid FILE_REQ from " + connection.getRemoteAddress().getHostAddress()
                            + ": " + e.getMessage());
            throw e;
        }

        if (req.senderUuid().equals(localIdentity.nodeUuid())) {
            connection.writeFrame(TcpFrameType.FILE_RESPONSE,
                    FileTransferCodec.encodeFileResponse(req.transferId(), false, "Cannot send file to self"));
            return;
        }

        String safeFileName = FileSafety.sanitizeFileName(req.fileName());
        FileRiskAssessment risk = FileSafety.assessFileNameRisk(req.fileName(), safeFileName);
        FileReceivePolicy activePolicy = receivePolicy.get();

        var assessment = identityVerifier.assessSender(
                req.senderUuid(), req.senderName(), connection.getRemoteAddress(), knownPeersSupplier.get()
        );
        if (assessment.hasWarning()) {
            emitEvent(NetworkEventType.SECURITY_WARNING, req.senderUuid(), assessment.warningMessage());
        }
        if (risk.isSpoofingAttempt()) {
            emitEvent(NetworkEventType.SECURITY_WARNING, req.senderUuid(),
                    "Suspicious filename from " + req.senderName() + ": " + risk.summaryText());
        }

        PeerLearnedCallback learnedCb = this.peerLearnedCallback;
        if (learnedCb != null) {
            learnedCb.onVerifiedPeerSeen(
                    req.senderUuid(),
                    req.senderName(),
                    connection.getRemoteAddress(),
                    req.senderTcpPort(),
                    req.senderUdpPort(),
                    req.senderPublicKey()
            );
        }

        emitEvent(NetworkEventType.FILE_REQUESTED, req.senderUuid(),
                "Incoming file '" + safeFileName + "' (" + req.fileSizeBytes() + " bytes, "
                        + risk.riskLevel().name() + ") from "
                        + req.senderName() + " @ " + connection.getRemoteAddress().getHostAddress());

        FileTransferSnapshot current = new FileTransferSnapshot(
                req.transferId(),
                FileTransferSnapshot.Direction.RECEIVE,
                req.senderUuid(),
                req.senderName(),
                safeFileName,
                req.fileSizeBytes(),
                0L,
                0.0,
                FileTransferSnapshot.TransferState.WAITING_APPROVAL,
                "Waiting for user decision...",
                "",
                null
        );
        publishSnapshot(current);

        if (!allowInboundRequestRate(req.senderUuid())) {
            String reason = "Rate limit exceeded: too many incoming file requests from peer";
            connection.writeFrame(TcpFrameType.FILE_RESPONSE,
                    FileTransferCodec.encodeFileResponse(req.transferId(), false, reason));
            updateState(current, FileTransferSnapshot.TransferState.REJECTED, reason, 0L, 0.0, "");
            emitEvent(NetworkEventType.SECURITY_WARNING, req.senderUuid(),
                    "Rate-limited FILE_REQ '" + safeFileName + "' from " + req.senderName());
            emitEvent(NetworkEventType.FILE_REJECTED, req.senderUuid(),
                    "Auto-rejected '" + safeFileName + "' (" + reason + ")");
            return;
        }

        if (presenceManager.shouldAutoRejectFileRequest()) {
            String reason = "Peer is in Do Not Disturb mode";
            connection.writeFrame(TcpFrameType.FILE_RESPONSE,
                    FileTransferCodec.encodeFileResponse(req.transferId(), false, reason));
            updateState(current, FileTransferSnapshot.TransferState.REJECTED, reason, 0L, 0.0, "");
            emitEvent(NetworkEventType.FILE_REJECTED, req.senderUuid(),
                    "Auto-rejected '" + safeFileName + "' (" + reason + ")");
            return;
        }

        String policyRejection = FileSafety.evaluatePolicyBeforeApproval(activePolicy, risk);
        if (policyRejection != null) {
            connection.writeFrame(TcpFrameType.FILE_RESPONSE,
                    FileTransferCodec.encodeFileResponse(req.transferId(), false, policyRejection));
            updateState(current, FileTransferSnapshot.TransferState.REJECTED, policyRejection, 0L, 0.0, "");
            emitEvent(NetworkEventType.SECURITY_WARNING, req.senderUuid(),
                    "Policy blocked '" + safeFileName + "': " + policyRejection);
            emitEvent(NetworkEventType.FILE_REJECTED, req.senderUuid(),
                    "Auto-rejected '" + safeFileName + "': " + policyRejection);
            return;
        }

        Path saveDir = saveDirectory.get();
        Files.createDirectories(saveDir);
        long usableSpace = Files.getFileStore(saveDir).getUsableSpace();
        if (req.fileSizeBytes() > 0 && usableSpace < req.fileSizeBytes()) {
            String reason = "Insufficient disk space on receiver (need "
                    + req.fileSizeBytes() + " B, available " + usableSpace + " B)";
            connection.writeFrame(TcpFrameType.FILE_RESPONSE,
                    FileTransferCodec.encodeFileResponse(req.transferId(), false, reason));
            updateState(current, FileTransferSnapshot.TransferState.REJECTED, reason, 0L, 0.0, "");
            emitEvent(NetworkEventType.FILE_REJECTED, req.senderUuid(),
                    "Auto-rejected '" + safeFileName + "': " + reason);
            return;
        }

        long maxAllowed = this.maxReceiveFileSizeBytes;
        if (maxAllowed > 0 && req.fileSizeBytes() > maxAllowed) {
            String reason = "File exceeds receiver maximum size limit ("
                    + req.fileSizeBytes() + " B > " + maxAllowed + " B)";
            connection.writeFrame(TcpFrameType.FILE_RESPONSE,
                    FileTransferCodec.encodeFileResponse(req.transferId(), false, reason));
            updateState(current, FileTransferSnapshot.TransferState.REJECTED, reason, 0L, 0.0, "");
            emitEvent(NetworkEventType.SECURITY_WARNING, req.senderUuid(),
                    "Rejected oversized file '" + safeFileName + "': " + reason);
            emitEvent(NetworkEventType.FILE_REJECTED, req.senderUuid(),
                    "Auto-rejected '" + safeFileName + "': " + reason);
            return;
        }

        IncomingFileRequest approvalReq = new IncomingFileRequest(
                req.transferId(),
                req.senderUuid(),
                req.senderName(),
                req.senderTcpPort(),
                req.senderUdpPort(),
                connection.getRemoteAddress(),
                safeFileName,
                req.fileSizeBytes(),
                assessment,
                risk,
                activePolicy
        );

        boolean accepted = approvalHandler.requestApproval(approvalReq);
        if (!accepted) {
            String reason = "Rejected by user";
            connection.writeFrame(TcpFrameType.FILE_RESPONSE,
                    FileTransferCodec.encodeFileResponse(req.transferId(), false, reason));
            updateState(current, FileTransferSnapshot.TransferState.REJECTED, reason, 0L, 0.0, "");
            emitEvent(NetworkEventType.FILE_REJECTED, req.senderUuid(),
                    "Rejected incoming file '" + safeFileName + "'");
            return;
        }

        connection.writeFrame(TcpFrameType.FILE_RESPONSE,
                FileTransferCodec.encodeFileResponse(req.transferId(), true, "Accepted"));
        emitEvent(NetworkEventType.FILE_ACCEPTED, req.senderUuid(),
                "Accepted incoming file '" + safeFileName + "'");

        current = updateState(current, FileTransferSnapshot.TransferState.TRANSFERRING,
                "Receiving chunks...", 0L, 0.0, "");

        receiveInboundStream(connection, req, safeFileName, risk, activePolicy, current);
    }

    private boolean allowInboundRequestRate(String senderUuid) {
        int maxReq = this.rateLimitMaxRequests;
        if (maxReq <= 0) {
            return true;
        }
        long windowNanos = this.rateLimitWindowNanos;
        long now = System.nanoTime();
        Deque<Long> timestamps = inboundRequestWindows.computeIfAbsent(senderUuid, k -> new ArrayDeque<>());
        synchronized (timestamps) {
            while (!timestamps.isEmpty() && now - timestamps.peekFirst() > windowNanos) {
                timestamps.removeFirst();
            }
            if (timestamps.size() >= maxReq) {
                return false;
            }
            timestamps.addLast(now);
            return true;
        }
    }

    private void receiveInboundStream(
            TcpConnection connection,
            FileTransferCodec.FileReqPayload req,
            String safeFileName,
            FileRiskAssessment risk,
            FileReceivePolicy activePolicy,
            FileTransferSnapshot current
    ) throws IOException {
        Path saveDir = saveDirectory.get();
        Path partPath = FileSafety.buildPartPath(saveDir, safeFileName, req.transferId());
        ActiveTransferControl control = new ActiveTransferControl(req.transferId(), connection);
        activeTransfers.put(req.transferId(), control);

        MessageDigest sha256 = newSha256();
        long bytesReceived = 0L;
        int expectedSeq = 0;
        boolean committed = false;
        long startNano = System.nanoTime();
        long lastEmitNano = startNano;

        byte[] headerProbe = new byte[MAGIC_PROBE_BYTES];
        int headerProbeLen = 0;
        boolean headerInspected = false;
        boolean routeToQuarantine = (activePolicy == FileReceivePolicy.WARN_AND_QUARANTINE) && risk.isHighRisk();

        OutputStream out = null;
        try {
            out = new BufferedOutputStream(Files.newOutputStream(partPath));
            while (!control.isCancelled()) {
                PacketFrame frame = connection.readFrame();
                switch (frame.type()) {
                    case FILE_CHUNK -> {
                        var chunk = FileTransferCodec.decodeFileChunk(frame.payload());
                        if (!chunk.transferId().equals(req.transferId())) {
                            throw new ProtocolException("Mismatched transferId in FILE_CHUNK");
                        }
                        if (chunk.sequenceNumber() != expectedSeq) {
                            throw new ProtocolException(
                                    "Out-of-order chunk: expected " + expectedSeq + ", got " + chunk.sequenceNumber()
                            );
                        }
                        if (bytesReceived + chunk.data().length > req.fileSizeBytes()) {
                            throw new ProtocolException("Received bytes exceed declared fileSizeBytes");
                        }

                        if (!headerInspected && headerProbeLen < MAGIC_PROBE_BYTES) {
                            int copyLen = Math.min(chunk.data().length, MAGIC_PROBE_BYTES - headerProbeLen);
                            System.arraycopy(chunk.data(), 0, headerProbe, headerProbeLen, copyLen);
                            headerProbeLen += copyLen;
                            if (headerProbeLen >= MAGIC_MIN_READY_BYTES
                                    || bytesReceived + chunk.data().length == req.fileSizeBytes()) {
                                headerInspected = true;
                                var inspection = FileSignatureInspector.inspect(
                                        safeFileName, headerProbe, headerProbeLen, activePolicy
                                );
                                if (inspection.shouldAbort()) {
                                    String reason = inspection.detailMessage();
                                    updateState(current, FileTransferSnapshot.TransferState.FAILED,
                                            reason, bytesReceived, 0.0, "");
                                    sendFinalAckQuietly(connection, req.transferId(), false, reason);
                                    emitEvent(NetworkEventType.SECURITY_WARNING, req.senderUuid(),
                                            "Blocked inbound file '" + safeFileName + "': " + reason);
                                    return;
                                }
                                if (inspection.requiresQuarantine()) {
                                    routeToQuarantine = true;
                                    emitEvent(NetworkEventType.SECURITY_WARNING, req.senderUuid(),
                                            "Content inspection flagged '" + safeFileName + "': "
                                                    + inspection.detailMessage());
                                }
                            }
                        }

                        out.write(chunk.data());
                        sha256.update(chunk.data());
                        bytesReceived += chunk.data().length;
                        expectedSeq++;

                        long now = System.nanoTime();
                        if (now - lastEmitNano >= PROGRESS_EMIT_INTERVAL_NANOS
                                || bytesReceived == req.fileSizeBytes()) {
                            double speed = computeSpeedBytesPerSec(bytesReceived, startNano, now);
                            current = updateState(current, FileTransferSnapshot.TransferState.TRANSFERRING,
                                    "Receiving...", bytesReceived, speed, "");
                            lastEmitNano = now;
                        }
                    }
                    case FILE_END -> {
                        var end = FileTransferCodec.decodeFileEnd(frame.payload());
                        if (!end.transferId().equals(req.transferId())) {
                            throw new ProtocolException("Mismatched transferId in FILE_END");
                        }
                        out.flush();
                        out.close();
                        out = null;

                        if (!headerInspected && headerProbeLen > 0) {
                            headerInspected = true;
                            var inspection = FileSignatureInspector.inspect(
                                    safeFileName, headerProbe, headerProbeLen, activePolicy
                            );
                            if (inspection.shouldAbort()) {
                                String reason = inspection.detailMessage();
                                updateState(current, FileTransferSnapshot.TransferState.FAILED,
                                        reason, bytesReceived, 0.0, "");
                                sendFinalAckQuietly(connection, req.transferId(), false, reason);
                                emitEvent(NetworkEventType.SECURITY_WARNING, req.senderUuid(),
                                        "Blocked inbound file '" + safeFileName + "': " + reason);
                                return;
                            }
                            if (inspection.requiresQuarantine()) {
                                routeToQuarantine = true;
                            }
                        }

                        if (bytesReceived != req.fileSizeBytes() || end.totalBytesSent() != bytesReceived) {
                            String reason = "Incomplete file: expected " + req.fileSizeBytes()
                                    + " bytes, received " + bytesReceived;
                            updateState(current, FileTransferSnapshot.TransferState.FAILED,
                                    reason, bytesReceived, 0.0, "");
                            sendFinalAckQuietly(connection, req.transferId(), false, reason);
                            emitEvent(NetworkEventType.FILE_HASH_FAIL, req.senderUuid(), reason);
                            return;
                        }

                        String actualHex = HexFormat.of().formatHex(sha256.digest());
                        if (!actualHex.equalsIgnoreCase(end.sha256Hex())) {
                            String reason = "SHA-256 mismatch (expected " + end.sha256Hex()
                                    + ", got " + actualHex + ")";
                            updateState(current, FileTransferSnapshot.TransferState.FAILED,
                                    reason, bytesReceived, 0.0, actualHex);
                            sendFinalAckQuietly(connection, req.transferId(), false, reason);
                            emitEvent(NetworkEventType.FILE_HASH_FAIL, req.senderUuid(),
                                    "Hash mismatch for '" + safeFileName + "': " + reason);
                            return;
                        }

                        Path targetDir = routeToQuarantine ? FileSafety.resolveQuarantineDir(saveDir) : saveDir;
                        Path finalPath;
                        targetResolveLock.lock();
                        try {
                            finalPath = FileSafety.resolveUniqueTarget(targetDir, safeFileName);
                            FileSafety.movePartToFinal(partPath, finalPath);
                            committed = true;
                        } finally {
                            targetResolveLock.unlock();
                        }

                        FileSafety.HardeningResult hardening = FileSafety.hardenReceivedFile(finalPath);

                        String ackMsg = routeToQuarantine
                                ? "SHA-256 verified (saved to Quarantine)"
                                : "SHA-256 verified";
                        sendFinalAckQuietly(connection, req.transferId(), true, ackMsg);

                        double avgSpeed = computeSpeedBytesPerSec(bytesReceived, startNano, System.nanoTime());
                        String completionDetail = routeToQuarantine
                                ? "Quarantined [" + hardening.summary() + "] & SHA-256 verified"
                                : "Completed [" + hardening.summary() + "] & SHA-256 verified";
                        FileTransferSnapshot done = new FileTransferSnapshot(
                                req.transferId(),
                                FileTransferSnapshot.Direction.RECEIVE,
                                req.senderUuid(),
                                req.senderName(),
                                finalPath.getFileName().toString(),
                                req.fileSizeBytes(),
                                bytesReceived,
                                avgSpeed,
                                FileTransferSnapshot.TransferState.COMPLETED,
                                completionDetail,
                                actualHex,
                                finalPath
                        );
                        publishSnapshot(done);
                        emitEvent(NetworkEventType.FILE_HASH_OK, req.senderUuid(),
                                "Received '" + finalPath.getFileName() + "'"
                                        + (routeToQuarantine ? " -> Quarantine/" : "")
                                        + " (" + hardening.summary() + ", SHA-256 OK: " + actualHex + ")");
                        return;
                    }
                    case FILE_CANCEL -> {
                        var cancel = FileTransferCodec.decodeFileCancel(frame.payload());
                        String reason = cancel.reason().isBlank() ? "Cancelled by sender" : cancel.reason();
                        updateState(current, FileTransferSnapshot.TransferState.CANCELLED,
                                reason, bytesReceived, 0.0, "");
                        emitEvent(NetworkEventType.FILE_CANCELLED, req.senderUuid(),
                                "Sender cancelled '" + safeFileName + "': " + reason);
                        return;
                    }
                    default -> throw new ProtocolException("Unexpected frame during file transfer: " + frame.type());
                }
            }

            if (control.isCancelled()) {
                updateState(current, FileTransferSnapshot.TransferState.CANCELLED,
                        control.cancelReason, bytesReceived, 0.0, "");
                emitEvent(NetworkEventType.FILE_CANCELLED, req.senderUuid(),
                        "Cancelled receiving '" + safeFileName + "': " + control.cancelReason);
            }
        } catch (Exception e) {
            if (control.isCancelled()) {
                updateState(current, FileTransferSnapshot.TransferState.CANCELLED,
                        control.cancelReason, bytesReceived, 0.0, "");
                emitEvent(NetworkEventType.FILE_CANCELLED, req.senderUuid(),
                        "Cancelled receiving '" + safeFileName + "': " + control.cancelReason);
            } else {
                String reason = "Receive failed: " + e.getMessage();
                updateState(current, FileTransferSnapshot.TransferState.FAILED, reason, bytesReceived, 0.0, "");
                emitEvent(NetworkEventType.ERROR, req.senderUuid(),
                        "Failed receiving '" + safeFileName + "': " + e.getMessage());
            }
        } finally {
            activeTransfers.remove(req.transferId());
            if (out != null) {
                try {
                    out.close();
                } catch (IOException ignored) {
                }
            }
            if (!committed) {
                FileSafety.deleteQuietly(partPath);
            }
        }
    }

    private static void sendFinalAckQuietly(
            TcpConnection connection,
            String transferId,
            boolean accepted,
            String reason
    ) {
        try {
            connection.writeFrame(
                    TcpFrameType.FILE_RESPONSE,
                    FileTransferCodec.encodeFileResponse(transferId, accepted, reason)
            );
        } catch (IOException ignored) {
            // Best-effort ack if sender already disconnected
        }
    }

    private FileTransferSnapshot updateState(
            FileTransferSnapshot prev,
            FileTransferSnapshot.TransferState nextState,
            String message,
            long bytesTransferred,
            double speedBytesPerSec,
            String sha256Hex
    ) {
        FileTransferSnapshot next = new FileTransferSnapshot(
                prev.transferId(),
                prev.direction(),
                prev.peerUuid(),
                prev.peerName(),
                prev.fileName(),
                prev.totalBytes(),
                bytesTransferred,
                speedBytesPerSec,
                nextState,
                message,
                sha256Hex,
                prev.targetPath()
        );
        publishSnapshot(next);
        return next;
    }

    private void publishSnapshot(FileTransferSnapshot snapshot) {
        snapshots.put(snapshot.transferId(), snapshot);
        for (FileTransferListener listener : transferListeners) {
            listener.onTransferUpdated(snapshot);
        }
    }

    private void emitEvent(NetworkEventType type, String message) {
        if (eventListener != null) {
            eventListener.onNetworkEvent(NetworkEvent.now(type, "FileTransfer", message));
        }
    }

    private void emitEvent(NetworkEventType type, String peerUuid, String message) {
        if (eventListener != null) {
            eventListener.onNetworkEvent(NetworkEvent.now(type, "FileTransfer", peerUuid, message));
        }
    }

    private static MessageDigest newSha256() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 not available", e);
        }
    }

    private static double computeSpeedBytesPerSec(long bytes, long startNano, long nowNano) {
        long elapsedNano = Math.max(1L, nowNano - startNano);
        return (bytes * 1_000_000_000.0) / elapsedNano;
    }

    @Override
    public void close() {
        for (String id : activeTransfers.keySet()) {
            cancelTransfer(id, "Service shutting down");
        }
        if (ownsExecutor) {
            executor.shutdownNow();
        }
    }
}
