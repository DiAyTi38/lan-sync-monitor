package com.lansync.monitor;

import com.lansync.discovery.NeighborTable;
import com.lansync.protocol.LatencyStats;
import com.lansync.protocol.NetworkEvent;
import com.lansync.protocol.NetworkEventListener;
import com.lansync.protocol.NetworkEventType;
import com.lansync.protocol.PeerInfo;
import com.lansync.protocol.ProtocolConstants;

import java.io.Closeable;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.SocketAddress;
import java.security.SecureRandom;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.locks.ReentrantLock;

/**
 * Measures two-way UDP Unicast RTT, Min/Avg RTT, Jitter, and % Packet Loss for selected LAN peers.
 */
public final class LatencyMonitor implements Closeable {

    public static final int DEFAULT_PROBE_INTERVAL_MS = 1_000;
    private static final int HISTORY_WINDOW_SIZE = 30;

    public record PingResult(String peerUuid, long pingId, boolean success, double rttMs, LatencyStats stats) {
    }

    private record PendingPing(
            String peerUuid,
            long pingId,
            long t1Nano,
            CompletableFuture<PingResult> future,
            ScheduledFuture<?> timeoutTask
    ) {
    }

    private static final class PeerAccumulator {
        private final String peerUuid;
        private final ReentrantLock lock = new ReentrantLock();
        private final Deque<Double> recentRttsMs = new ArrayDeque<>(HISTORY_WINDOW_SIZE);
        private int sentCount = 0;
        private int receivedCount = 0;
        private double minRttMs = Double.POSITIVE_INFINITY;
        private double sumRttMs = 0.0;
        private double lastRttMs = -1.0;
        private boolean lastTimedOut = false;

        PeerAccumulator(String peerUuid) {
            this.peerUuid = peerUuid;
        }

        LatencyStats recordSuccess(double rttMs) {
            lock.lock();
            try {
                sentCount++;
                receivedCount++;
                if (rttMs < minRttMs) {
                    minRttMs = rttMs;
                }
                sumRttMs += rttMs;
                lastRttMs = rttMs;
                lastTimedOut = false;
                appendSample(rttMs);
                return snapshotLocked();
            } finally {
                lock.unlock();
            }
        }

        LatencyStats recordTimeout() {
            lock.lock();
            try {
                sentCount++;
                lastTimedOut = true;
                appendSample(-1.0);
                return snapshotLocked();
            } finally {
                lock.unlock();
            }
        }

        LatencyStats snapshot() {
            lock.lock();
            try {
                return snapshotLocked();
            } finally {
                lock.unlock();
            }
        }

        private void appendSample(double rttOrMinusOne) {
            if (recentRttsMs.size() >= HISTORY_WINDOW_SIZE) {
                recentRttsMs.removeFirst();
            }
            recentRttsMs.addLast(rttOrMinusOne);
        }

        private LatencyStats snapshotLocked() {
            double effectiveMin = receivedCount == 0 ? -1.0 : minRttMs;
            double avg = receivedCount == 0 ? -1.0 : (sumRttMs / receivedCount);
            double lossPercent = sentCount == 0 ? 0.0 : ((sentCount - receivedCount) * 100.0) / sentCount;
            double jitter = computeJitter(recentRttsMs);
            return new LatencyStats(
                    peerUuid,
                    effectiveMin,
                    avg,
                    lastRttMs,
                    jitter,
                    lossPercent,
                    sentCount,
                    receivedCount,
                    new ArrayList<>(recentRttsMs)
            );
        }

        private static double computeJitter(Deque<Double> samples) {
            List<Double> valid = new ArrayList<>();
            for (Double d : samples) {
                if (d != null && d >= 0.0) {
                    valid.add(d);
                }
            }
            if (valid.size() < 2) {
                return 0.0;
            }
            double deltaSum = 0.0;
            for (int i = 1; i < valid.size(); i++) {
                deltaSum += Math.abs(valid.get(i) - valid.get(i - 1));
            }
            return deltaSum / (valid.size() - 1);
        }
    }

    private final UdpPingServer pingServer;
    private final NeighborTable neighborTable;
    private final NetworkEventListener eventListener;
    private final long pingTimeoutMs;
    private final long probeIntervalMs;

    private final ConcurrentHashMap<Long, PendingPing> pendingPings = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, PeerAccumulator> accumulators = new ConcurrentHashMap<>();
    private final CopyOnWriteArrayList<LatencyStatsListener> statsListeners = new CopyOnWriteArrayList<>();
    private final AtomicLong pingSequence = new AtomicLong(new SecureRandom().nextLong() & 0x7FFFFFFFFFFFFFFFL);
    private final ScheduledExecutorService scheduler;
    private final ReentrantLock monitorLock = new ReentrantLock();

    private volatile String activeTargetPeerUuid;
    private ScheduledFuture<?> activeProbeTask;

    public LatencyMonitor(
            UdpPingServer pingServer,
            NeighborTable neighborTable,
            NetworkEventListener eventListener
    ) {
        this(pingServer, neighborTable, eventListener, ProtocolConstants.PING_TIMEOUT_MS, DEFAULT_PROBE_INTERVAL_MS);
    }

    public LatencyMonitor(
            UdpPingServer pingServer,
            NeighborTable neighborTable,
            NetworkEventListener eventListener,
            long pingTimeoutMs,
            long probeIntervalMs
    ) {
        this.pingServer = Objects.requireNonNull(pingServer, "pingServer must not be null");
        this.neighborTable = Objects.requireNonNull(neighborTable, "neighborTable must not be null");
        this.eventListener = eventListener;
        if (pingTimeoutMs <= 0 || probeIntervalMs <= 0) {
            throw new IllegalArgumentException("pingTimeoutMs and probeIntervalMs must be > 0");
        }
        this.pingTimeoutMs = pingTimeoutMs;
        this.probeIntervalMs = probeIntervalMs;
        this.scheduler = Executors.newScheduledThreadPool(2, r -> {
            Thread t = new Thread(r, "lanp-latency-monitor");
            t.setDaemon(true);
            return t;
        });
        this.pingServer.setPongHandler(this::handlePong);
    }

    public void addListener(LatencyStatsListener listener) {
        Objects.requireNonNull(listener, "listener must not be null");
        statsListeners.addIfAbsent(listener);
    }

    public void removeListener(LatencyStatsListener listener) {
        statsListeners.remove(listener);
    }

    public void startMonitoring(String peerUuid) {
        Objects.requireNonNull(peerUuid, "peerUuid must not be null");
        monitorLock.lock();
        try {
            if (peerUuid.equals(activeTargetPeerUuid) && activeProbeTask != null && !activeProbeTask.isDone()) {
                return;
            }
            stopMonitoringLocked();
            activeTargetPeerUuid = peerUuid;
            activeProbeTask = scheduler.scheduleAtFixedRate(
                    this::probeActiveTarget,
                    0,
                    probeIntervalMs,
                    TimeUnit.MILLISECONDS
            );
        } finally {
            monitorLock.unlock();
        }
    }

    public void stopMonitoring() {
        monitorLock.lock();
        try {
            stopMonitoringLocked();
        } finally {
            monitorLock.unlock();
        }
    }

    private void stopMonitoringLocked() {
        activeTargetPeerUuid = null;
        if (activeProbeTask != null) {
            activeProbeTask.cancel(false);
            activeProbeTask = null;
        }
    }

    public String getActiveTargetPeerUuid() {
        return activeTargetPeerUuid;
    }

    public LatencyStats getStats(String peerUuid) {
        PeerAccumulator acc = accumulators.get(peerUuid);
        return acc == null ? LatencyStats.empty(peerUuid) : acc.snapshot();
    }

    public CompletableFuture<PingResult> pingOnce(PeerInfo peer) {
        Objects.requireNonNull(peer, "peer must not be null");
        if (peer.udpPort() <= 0) {
            CompletableFuture<PingResult> failed = new CompletableFuture<>();
            failed.completeExceptionally(new IllegalStateException(
                    "Peer " + peer.hostname() + " does not advertise a UDP Unicast port (manual peer)"
            ));
            return failed;
        }

        long pingId = pingSequence.incrementAndGet();
        long t1Nano = System.nanoTime();
        CompletableFuture<PingResult> future = new CompletableFuture<>();

        ScheduledFuture<?> timeoutTask = scheduler.schedule(
                () -> handleTimeout(pingId),
                pingTimeoutMs,
                TimeUnit.MILLISECONDS
        );
        PendingPing pending = new PendingPing(peer.nodeUuid(), pingId, t1Nano, future, timeoutTask);
        pendingPings.put(pingId, pending);

        try {
            pingServer.sendPing(new InetSocketAddress(peer.address(), peer.udpPort()), pingId, t1Nano);
        } catch (IOException e) {
            if (pendingPings.remove(pingId, pending)) {
                timeoutTask.cancel(false);
                recordTimeoutAndNotify(peer.nodeUuid(), pingId, future,
                        "Ping send failed to " + peer.address().getHostAddress() + ": " + e.getMessage());
            }
        }
        return future;
    }

    private void probeActiveTarget() {
        String targetUuid = activeTargetPeerUuid;
        if (targetUuid == null) {
            return;
        }
        PeerInfo peer = neighborTable.getPeer(targetUuid);
        if (peer == null) {
            stopMonitoring();
            return;
        }
        if (peer.udpPort() <= 0) {
            return;
        }
        pingOnce(peer);
    }

    private void handlePong(UdpPingCodec.PongPacket pong, long receivedNano, SocketAddress remoteAddress) {
        PendingPing pending = pendingPings.get(pong.pingId());
        if (pending == null) {
            return;
        }
        if (!pending.peerUuid().equals(pong.responderUuid()) || pending.t1Nano() != pong.t1Nano()) {
            return;
        }
        if (!pendingPings.remove(pong.pingId(), pending)) {
            return;
        }
        pending.timeoutTask().cancel(false);

        double rttMs = Math.max(0.001, (receivedNano - pending.t1Nano()) / 1_000_000.0);
        PeerAccumulator acc = accumulators.computeIfAbsent(pending.peerUuid(), PeerAccumulator::new);
        boolean wasTimedOut;
        acc.lock.lock();
        try {
            wasTimedOut = acc.lastTimedOut;
        } finally {
            acc.lock.unlock();
        }
        LatencyStats stats = acc.recordSuccess(rttMs);

        neighborTable.updateLatency(pending.peerUuid(), rttMs, stats.packetLossPercent());
        notifyStatsListeners(stats);
        if (wasTimedOut) {
            emitEvent(NetworkEventType.PING_OK, pending.peerUuid(),
                    String.format("Ping recovered for %s (RTT %.2f ms)", shortId(pending.peerUuid()), rttMs));
        }
        pending.future().complete(new PingResult(pending.peerUuid(), pong.pingId(), true, rttMs, stats));
    }

    private void handleTimeout(long pingId) {
        PendingPing pending = pendingPings.remove(pingId);
        if (pending == null) {
            return;
        }
        recordTimeoutAndNotify(
                pending.peerUuid(),
                pingId,
                pending.future(),
                "PING timeout (> " + pingTimeoutMs + " ms) for peer " + shortId(pending.peerUuid())
        );
    }

    private void recordTimeoutAndNotify(
            String peerUuid,
            long pingId,
            CompletableFuture<PingResult> future,
            String reason
    ) {
        PeerAccumulator acc = accumulators.computeIfAbsent(peerUuid, PeerAccumulator::new);
        LatencyStats stats = acc.recordTimeout();

        neighborTable.updateLatency(peerUuid, -1.0, stats.packetLossPercent());
        notifyStatsListeners(stats);
        emitEvent(NetworkEventType.PING_TIMEOUT, peerUuid, reason);
        future.complete(new PingResult(peerUuid, pingId, false, -1.0, stats));
    }

    private void notifyStatsListeners(LatencyStats stats) {
        for (LatencyStatsListener listener : statsListeners) {
            listener.onLatencyUpdated(stats);
        }
    }

    private void emitEvent(NetworkEventType type, String peerUuid, String message) {
        if (eventListener != null) {
            eventListener.onNetworkEvent(NetworkEvent.now(type, "LatencyMonitor", peerUuid, message));
        }
    }

    private static String shortId(String uuid) {
        return uuid.length() >= 8 ? uuid.substring(0, 8) : uuid;
    }

    @Override
    public void close() {
        stopMonitoring();
        for (PendingPing pending : pendingPings.values()) {
            pending.timeoutTask().cancel(false);
            pending.future().cancel(true);
        }
        pendingPings.clear();
        scheduler.shutdownNow();
    }
}
