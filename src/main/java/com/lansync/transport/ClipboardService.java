package com.lansync.transport;

import com.lansync.monitor.PresenceManager;
import com.lansync.protocol.IdentityVerifier;
import com.lansync.protocol.NetworkEvent;
import com.lansync.protocol.NetworkEventListener;
import com.lansync.protocol.NetworkEventType;
import com.lansync.protocol.NodeIdentity;
import com.lansync.protocol.PacketFrame;
import com.lansync.protocol.PeerInfo;
import com.lansync.protocol.ProtocolException;
import com.lansync.protocol.TcpFrameType;

import java.io.IOException;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.Collection;
import java.util.Deque;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.IntSupplier;
import java.util.function.Supplier;

/**
 * Synchronizes UTF-8 text clipboard payloads across LAN peers over TCP (0x01),
 * enforcing 1 MiB frame bounds, Ed25519 identity checks, DO_NOT_DISTURB blocking,
 * auto-overwrite toggling, and anti-echo loop protection.
 */
public final class ClipboardService {

    public static final int DEFAULT_RATE_LIMIT_MAX_REQUESTS = 15;
    public static final long DEFAULT_RATE_LIMIT_WINDOW_MS = 30_000L;

    public record ClipboardUpdate(
            Instant timestamp,
            boolean inbound,
            String peerUuid,
            String peerName,
            InetAddress remoteAddress,
            String text,
            int utf8Bytes,
            boolean appliedToSystemClipboard,
            String note
    ) {
    }

    @FunctionalInterface
    public interface ClipboardListener {
        void onClipboardUpdate(ClipboardUpdate update);
    }

    private final NodeIdentity localIdentity;
    private final IntSupplier tcpPortSupplier;
    private final IntSupplier udpPortSupplier;
    private final Supplier<Collection<PeerInfo>> knownPeersSupplier;
    private final PresenceManager presenceManager;
    private final IdentityVerifier identityVerifier;
    private final ClipboardAccessor clipboardAccessor;
    private final NetworkEventListener eventListener;

    private final AtomicBoolean autoOverwriteEnabled = new AtomicBoolean(true);
    private final AtomicBoolean requireKnownPeerForAutoOverwrite = new AtomicBoolean(false);
    private final CopyOnWriteArrayList<ClipboardListener> listeners = new CopyOnWriteArrayList<>();
    private final ConcurrentHashMap<String, Deque<Long>> inboundRequestWindows = new ConcurrentHashMap<>();
    private final ReentrantLock clipboardLock = new ReentrantLock();

    private volatile PeerLearnedCallback peerLearnedCallback;
    private volatile int rateLimitMaxRequests = DEFAULT_RATE_LIMIT_MAX_REQUESTS;
    private volatile long rateLimitWindowNanos = DEFAULT_RATE_LIMIT_WINDOW_MS * 1_000_000L;

    public ClipboardService(
            NodeIdentity localIdentity,
            IntSupplier tcpPortSupplier,
            IntSupplier udpPortSupplier,
            Supplier<Collection<PeerInfo>> knownPeersSupplier,
            PresenceManager presenceManager,
            IdentityVerifier identityVerifier,
            ClipboardAccessor clipboardAccessor,
            NetworkEventListener eventListener
    ) {
        this.localIdentity = Objects.requireNonNull(localIdentity, "localIdentity must not be null");
        this.tcpPortSupplier = Objects.requireNonNull(tcpPortSupplier, "tcpPortSupplier must not be null");
        this.udpPortSupplier = Objects.requireNonNull(udpPortSupplier, "udpPortSupplier must not be null");
        this.knownPeersSupplier = Objects.requireNonNull(knownPeersSupplier, "knownPeersSupplier must not be null");
        this.presenceManager = Objects.requireNonNull(presenceManager, "presenceManager must not be null");
        this.identityVerifier = Objects.requireNonNull(identityVerifier, "identityVerifier must not be null");
        this.clipboardAccessor = Objects.requireNonNull(clipboardAccessor, "clipboardAccessor must not be null");
        this.eventListener = eventListener;
    }

    public void registerOn(PacketRouter router) {
        Objects.requireNonNull(router, "router must not be null");
        router.register(TcpFrameType.CLIPBOARD_SYNC, this::handleIncomingClipboard);
    }

    public void setPeerLearnedCallback(PeerLearnedCallback callback) {
        this.peerLearnedCallback = callback;
    }

    public void setAutoOverwriteEnabled(boolean enabled) {
        this.autoOverwriteEnabled.set(enabled);
    }

    public boolean isAutoOverwriteEnabled() {
        return autoOverwriteEnabled.get();
    }

    /**
     * When enabled, automatic OS clipboard overwrite only applies to already-known VERIFIED peers;
     * first-contact NEW_PEER updates are still displayed in preview for manual copy.
     */
    public void setRequireKnownPeerForAutoOverwrite(boolean required) {
        this.requireKnownPeerForAutoOverwrite.set(required);
    }

    public boolean isRequireKnownPeerForAutoOverwrite() {
        return requireKnownPeerForAutoOverwrite.get();
    }

    /**
     * Configures per-sender sliding-window rate limit for inbound CLIPBOARD_SYNC frames.
     * Pass maxRequests <= 0 to disable rate limiting.
     */
    public void setInboundRateLimit(int maxRequests, long windowMs) {
        this.rateLimitMaxRequests = Math.max(0, maxRequests);
        this.rateLimitWindowNanos = Math.max(1_000L, windowMs) * 1_000_000L;
    }

    public void addListener(ClipboardListener listener) {
        Objects.requireNonNull(listener, "listener must not be null");
        listeners.addIfAbsent(listener);
    }

    public void removeListener(ClipboardListener listener) {
        listeners.remove(listener);
    }

    /**
     * Reads UTF-8 text from the local System Clipboard and sends it to targetPeer.
     */
    public ClipboardUpdate syncLocalClipboardTo(PeerInfo targetPeer) throws IOException {
        Objects.requireNonNull(targetPeer, "targetPeer must not be null");
        Optional<String> textOpt = clipboardAccessor.readText();
        String text = textOpt.orElseThrow(() ->
                new ClipboardAccessException("System Clipboard is empty — copy UTF-8 text first"));
        return sendTextTo(targetPeer, text);
    }

    /**
     * Sends explicit UTF-8 text to targetPeer after validating the 1 MiB MAX_FRAME_SIZE budget.
     */
    public ClipboardUpdate sendTextTo(PeerInfo targetPeer, String text) throws IOException {
        Objects.requireNonNull(targetPeer, "targetPeer must not be null");
        Objects.requireNonNull(text, "text must not be null");
        if (text.isEmpty()) {
            throw new ClipboardAccessException("Clipboard text must not be empty");
        }

        byte[] payload = ClipboardCodec.encode(
                localIdentity,
                tcpPortSupplier.getAsInt(),
                udpPortSupplier.getAsInt(),
                text
        );

        try (TcpConnection connection = TcpConnection.connect(targetPeer.address(), targetPeer.tcpPort())) {
            connection.writeFrame(TcpFrameType.CLIPBOARD_SYNC, payload);
        }

        int utf8Bytes = text.getBytes(StandardCharsets.UTF_8).length;
        ClipboardUpdate update = new ClipboardUpdate(
                Instant.now(),
                false,
                targetPeer.nodeUuid(),
                targetPeer.hostname(),
                targetPeer.address(),
                text,
                utf8Bytes,
                false,
                "Sent to " + targetPeer.hostname()
        );
        notifyListeners(update);
        emitEvent(NetworkEventType.CLIPBOARD_SENT, targetPeer.nodeUuid(),
                "Sent clipboard (" + utf8Bytes + " UTF-8 bytes) to " + targetPeer.hostname());
        return update;
    }

    private void handleIncomingClipboard(TcpConnection connection, PacketFrame frame) throws IOException {
        ClipboardCodec.ClipboardPayload msg;
        try {
            msg = ClipboardCodec.decodeAndVerify(frame.payload(), identityVerifier);
        } catch (ProtocolException e) {
            emitEvent(NetworkEventType.SECURITY_WARNING,
                    "Rejected invalid CLIPBOARD_SYNC from " + connection.getRemoteAddress().getHostAddress()
                            + ": " + e.getMessage());
            throw e;
        }

        if (msg.senderUuid().equals(localIdentity.nodeUuid())) {
            return;
        }

        var assessment = identityVerifier.assessSender(
                msg.senderUuid(), msg.senderName(), connection.getRemoteAddress(), knownPeersSupplier.get()
        );
        if (assessment.hasWarning()) {
            emitEvent(NetworkEventType.SECURITY_WARNING, msg.senderUuid(), assessment.warningMessage());
        }

        if (!allowInboundRate(msg.senderUuid())) {
            String note = "Rate limit exceeded (clipboard flood blocked)";
            emitEvent(NetworkEventType.SECURITY_WARNING, msg.senderUuid(),
                    note + " from " + msg.senderName() + " @ " + connection.getRemoteAddress().getHostAddress());
            emitEvent(NetworkEventType.CLIPBOARD_IGNORED, msg.senderUuid(),
                    note + " from " + msg.senderName());
            return;
        }

        PeerLearnedCallback learnedCb = this.peerLearnedCallback;
        if (learnedCb != null) {
            learnedCb.onVerifiedPeerSeen(
                    msg.senderUuid(),
                    msg.senderName(),
                    connection.getRemoteAddress(),
                    msg.senderTcpPort(),
                    msg.senderUdpPort(),
                    msg.senderPublicKey()
            );
        }

        int utf8Bytes = msg.textContent().getBytes(StandardCharsets.UTF_8).length;

        if (assessment.hasWarning()) {
            String note = "Blocked auto-overwrite (security warning: " + assessment.trustLevel() + "; preview only)";
            emitEvent(NetworkEventType.CLIPBOARD_IGNORED, msg.senderUuid(),
                    note + " from " + msg.senderName());
            notifyListeners(new ClipboardUpdate(
                    Instant.now(), true, msg.senderUuid(), msg.senderName(),
                    connection.getRemoteAddress(), msg.textContent(), utf8Bytes, false, note
            ));
            return;
        }

        if (requireKnownPeerForAutoOverwrite.get()
                && assessment.trustLevel() == IdentityVerifier.TrustLevel.NEW_PEER) {
            String note = "Auto-overwrite blocked for unknown/new peer (preview only)";
            emitEvent(NetworkEventType.CLIPBOARD_IGNORED, msg.senderUuid(),
                    "Received clipboard (" + utf8Bytes + " B) from new peer " + msg.senderName() + " - " + note);
            notifyListeners(new ClipboardUpdate(
                    Instant.now(), true, msg.senderUuid(), msg.senderName(),
                    connection.getRemoteAddress(), msg.textContent(), utf8Bytes, false, note
            ));
            return;
        }

        if (!presenceManager.shouldAutoOverwriteClipboard()) {
            String note = "Ignored auto-overwrite (Do Not Disturb mode)";
            emitEvent(NetworkEventType.CLIPBOARD_IGNORED, msg.senderUuid(),
                    note + " from " + msg.senderName());
            notifyListeners(new ClipboardUpdate(
                    Instant.now(), true, msg.senderUuid(), msg.senderName(),
                    connection.getRemoteAddress(), msg.textContent(), utf8Bytes, false, note
            ));
            return;
        }

        if (!autoOverwriteEnabled.get()) {
            String note = "Auto-overwrite OFF (preview only)";
            emitEvent(NetworkEventType.CLIPBOARD_IGNORED, msg.senderUuid(),
                    "Received clipboard (" + utf8Bytes + " B) from " + msg.senderName() + " - " + note);
            notifyListeners(new ClipboardUpdate(
                    Instant.now(), true, msg.senderUuid(), msg.senderName(),
                    connection.getRemoteAddress(), msg.textContent(), utf8Bytes, false, note
            ));
            return;
        }

        clipboardLock.lock();
        try {
            Optional<String> currentText = Optional.empty();
            try {
                currentText = clipboardAccessor.readText();
            } catch (ClipboardAccessException ignored) {
                // Local clipboard may currently hold non-text or be locked; safe to overwrite with incoming text
            }

            if (currentText.isPresent() && currentText.get().equals(msg.textContent())) {
                String note = "Skipped overwrite (identical content)";
                emitEvent(NetworkEventType.CLIPBOARD_IGNORED, msg.senderUuid(),
                        note + " from " + msg.senderName());
                notifyListeners(new ClipboardUpdate(
                        Instant.now(), true, msg.senderUuid(), msg.senderName(),
                        connection.getRemoteAddress(), msg.textContent(), utf8Bytes, false, note
                ));
                return;
            }

            clipboardAccessor.writeText(msg.textContent());
        } finally {
            clipboardLock.unlock();
        }

        emitEvent(NetworkEventType.CLIPBOARD_RECEIVED, msg.senderUuid(),
                "Synced clipboard (" + utf8Bytes + " UTF-8 bytes) from "
                        + msg.senderName() + " @ " + connection.getRemoteAddress().getHostAddress());
        notifyListeners(new ClipboardUpdate(
                Instant.now(), true, msg.senderUuid(), msg.senderName(),
                connection.getRemoteAddress(), msg.textContent(), utf8Bytes, true, "Applied to System Clipboard"
        ));
    }

    private boolean allowInboundRate(String senderUuid) {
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

    private void notifyListeners(ClipboardUpdate update) {
        for (ClipboardListener listener : listeners) {
            listener.onClipboardUpdate(update);
        }
    }

    private void emitEvent(NetworkEventType type, String message) {
        if (eventListener != null) {
            eventListener.onNetworkEvent(NetworkEvent.now(type, "ClipboardService", message));
        }
    }

    private void emitEvent(NetworkEventType type, String peerUuid, String message) {
        if (eventListener != null) {
            eventListener.onNetworkEvent(NetworkEvent.now(type, "ClipboardService", peerUuid, message));
        }
    }
}
