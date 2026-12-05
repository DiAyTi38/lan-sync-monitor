package com.lansync.discovery;

import com.lansync.protocol.NetworkEvent;
import com.lansync.protocol.NetworkEventListener;
import com.lansync.protocol.NetworkEventType;
import com.lansync.protocol.PeerInfo;
import com.lansync.protocol.PeerTableListener;
import com.lansync.protocol.PresenceStatus;
import com.lansync.protocol.ProtocolConstants;

import java.io.Closeable;
import java.net.InetAddress;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Comparator;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.LongSupplier;

/**
 * Thread-safe table of active LAN peers using monotonic System.nanoTime() for 6s TTL eviction.
 */
public final class NeighborTable implements Closeable {

    private final String localNodeUuid;
    private final long ttlNanos;
    private final LongSupplier nanoTimeSource;
    private final NetworkEventListener eventListener;
    private final ConcurrentHashMap<String, PeerInfo> peers = new ConcurrentHashMap<>();
    private final CopyOnWriteArrayList<PeerTableListener> tableListeners = new CopyOnWriteArrayList<>();
    private final ScheduledExecutorService cleanupExecutor;

    public NeighborTable(String localNodeUuid, NetworkEventListener eventListener) {
        this(localNodeUuid, ProtocolConstants.NEIGHBOR_TTL_NANOS, System::nanoTime, eventListener, true);
    }

    public NeighborTable(
            String localNodeUuid,
            long ttlNanos,
            LongSupplier nanoTimeSource,
            NetworkEventListener eventListener,
            boolean startScheduler
    ) {
        this.localNodeUuid = Objects.requireNonNull(localNodeUuid, "localNodeUuid must not be null");
        if (ttlNanos <= 0) {
            throw new IllegalArgumentException("ttlNanos must be > 0");
        }
        this.ttlNanos = ttlNanos;
        this.nanoTimeSource = Objects.requireNonNull(nanoTimeSource, "nanoTimeSource must not be null");
        this.eventListener = eventListener;
        if (startScheduler) {
            this.cleanupExecutor = Executors.newSingleThreadScheduledExecutor(r -> {
                Thread t = new Thread(r, "lanp-neighbor-cleanup");
                t.setDaemon(true);
                return t;
            });
            this.cleanupExecutor.scheduleAtFixedRate(
                    this::evictExpired,
                    ProtocolConstants.CLEANUP_INTERVAL_MS,
                    ProtocolConstants.CLEANUP_INTERVAL_MS,
                    TimeUnit.MILLISECONDS
            );
        } else {
            this.cleanupExecutor = null;
        }
    }

    public void addListener(PeerTableListener listener) {
        Objects.requireNonNull(listener, "listener must not be null");
        tableListeners.addIfAbsent(listener);
    }

    public void removeListener(PeerTableListener listener) {
        tableListeners.remove(listener);
    }

    public PeerInfo upsertBeacon(UdpDiscoveryCodec.BeaconPacket beacon, InetAddress sourceAddress) {
        Objects.requireNonNull(beacon, "beacon must not be null");
        Objects.requireNonNull(sourceAddress, "sourceAddress must not be null");
        if (beacon.nodeUuid().equals(localNodeUuid)) {
            return null;
        }

        // Remove any manual placeholder or stale restarted session occupying the exact same (IP, tcpPort)
        for (PeerInfo existing : peers.values()) {
            if (!existing.nodeUuid().equals(beacon.nodeUuid())
                    && existing.address().equals(sourceAddress)
                    && existing.tcpPort() == beacon.tcpListenPort()) {
                if (peers.remove(existing.nodeUuid(), existing)) {
                    notifyRemoved(existing, existing.manual() ? "Promoted to discovered peer" : "Peer restarted");
                }
            }
        }

        long now = nanoTimeSource.getAsLong();
        String pubKeyB64 = Base64.getEncoder().encodeToString(beacon.publicKeyEncoded());
        AtomicBoolean isNew = new AtomicBoolean(false);
        AtomicBoolean significantChange = new AtomicBoolean(false);

        PeerInfo updated = peers.compute(beacon.nodeUuid(), (uuid, prev) -> {
            if (prev == null) {
                isNew.set(true);
                return new PeerInfo(
                        beacon.nodeUuid(),
                        beacon.hostname(),
                        beacon.osName(),
                        sourceAddress,
                        beacon.tcpListenPort(),
                        beacon.udpUnicastPort(),
                        beacon.status(),
                        now,
                        false,
                        -1.0,
                        0.0,
                        pubKeyB64
                );
            }
            if (prev.status() != beacon.status()
                    || !prev.address().equals(sourceAddress)
                    || prev.tcpPort() != beacon.tcpListenPort()
                    || prev.udpPort() != beacon.udpUnicastPort()
                    || !prev.hostname().equals(beacon.hostname())) {
                significantChange.set(true);
            }
            return prev.withHeartbeat(
                    beacon.hostname(),
                    beacon.osName(),
                    sourceAddress,
                    beacon.tcpListenPort(),
                    beacon.udpUnicastPort(),
                    beacon.status(),
                    now,
                    pubKeyB64
            );
        });

        if (isNew.get()) {
            notifyAdded(updated);
            emitEvent(NetworkEventType.PEER_JOINED, updated.nodeUuid(),
                    "Peer joined: " + updated.hostname() + " [" + updated.shortUuid() + "] at "
                            + updated.endpointLabel());
        } else {
            notifyUpdated(updated);
            if (significantChange.get()) {
                emitEvent(NetworkEventType.PEER_UPDATED, updated.nodeUuid(),
                        "Peer updated: " + updated.hostname() + " -> " + updated.status().getDisplayName());
            }
        }
        return updated;
    }

    public PeerInfo removeByBye(String nodeUuid) {
        if (nodeUuid == null || nodeUuid.equals(localNodeUuid)) {
            return null;
        }
        PeerInfo removed = peers.remove(nodeUuid);
        if (removed != null) {
            notifyRemoved(removed, "BYE");
            emitEvent(NetworkEventType.PEER_BYE, removed.nodeUuid(),
                    "Peer left gracefully (BYE): " + removed.hostname() + " [" + removed.shortUuid() + "]");
        }
        return removed;
    }

    public PeerInfo addManualPeer(InetAddress address, int tcpPort, String displayName) {
        Objects.requireNonNull(address, "address must not be null");
        if (tcpPort < 1 || tcpPort > 65535) {
            throw new IllegalArgumentException("Invalid tcpPort: " + tcpPort);
        }

        for (PeerInfo existing : peers.values()) {
            if (existing.address().equals(address) && existing.tcpPort() == tcpPort) {
                return existing;
            }
        }

        String label = (displayName == null || displayName.isBlank())
                ? "Manual-" + address.getHostAddress()
                : displayName.trim();
        String manualId = "manual-" + address.getHostAddress() + ":" + tcpPort;
        PeerInfo manualPeer = new PeerInfo(
                manualId,
                label,
                "Manual",
                address,
                tcpPort,
                0,
                PresenceStatus.AVAILABLE,
                nanoTimeSource.getAsLong(),
                true,
                -1.0,
                0.0,
                ""
        );

        PeerInfo prev = peers.putIfAbsent(manualId, manualPeer);
        if (prev == null) {
            notifyAdded(manualPeer);
            emitEvent(NetworkEventType.PEER_JOINED, manualPeer.nodeUuid(),
                    "Manual peer added: " + label + " at " + manualPeer.endpointLabel());
            return manualPeer;
        }
        return prev;
    }

    /**
     * Registers or enriches a peer learned from a cryptographically verified TCP frame
     * (CLIPBOARD_SYNC or FILE_REQ) so the receiver can connect or ping back even if Multicast is blocked.
     */
    public PeerInfo learnPeerFromSignedTcp(
            String senderUuid,
            String senderName,
            InetAddress remoteAddress,
            int senderTcpPort,
            int senderUdpPort,
            byte[] publicKeyEncoded
    ) {
        if (senderUuid == null || senderUuid.equals(localNodeUuid) || remoteAddress == null || senderTcpPort < 1) {
            return null;
        }
        String pubKeyB64 = (publicKeyEncoded == null) ? "" : Base64.getEncoder().encodeToString(publicKeyEncoded);
        long now = nanoTimeSource.getAsLong();

        // Promote any matching manual-* placeholder for the same (IP, tcpPort)
        for (PeerInfo existing : peers.values()) {
            if (existing.manual()
                    && !existing.nodeUuid().equals(senderUuid)
                    && existing.address().equals(remoteAddress)
                    && existing.tcpPort() == senderTcpPort) {
                if (peers.remove(existing.nodeUuid(), existing)) {
                    notifyRemoved(existing, "Promoted via verified TCP identity");
                }
            }
        }

        PeerInfo existing = peers.get(senderUuid);
        if (existing != null) {
            return existing;
        }

        PeerInfo learned = new PeerInfo(
                senderUuid,
                (senderName == null || senderName.isBlank()) ? remoteAddress.getHostAddress() : senderName,
                "Unknown",
                remoteAddress,
                senderTcpPort,
                Math.max(0, senderUdpPort),
                PresenceStatus.AVAILABLE,
                now,
                true, // Retain across TTL until Multicast BEACONs arrive
                -1.0,
                0.0,
                pubKeyB64
        );
        PeerInfo raced = peers.putIfAbsent(senderUuid, learned);
        if (raced == null) {
            notifyAdded(learned);
            emitEvent(NetworkEventType.PEER_JOINED, learned.nodeUuid(),
                    "Peer learned from verified TCP: " + learned.hostname() + " [" + learned.shortUuid()
                            + "] at " + learned.endpointLabel());
            return learned;
        }
        return raced;
    }

    public boolean removeManualPeer(String nodeUuid) {
        PeerInfo existing = peers.get(nodeUuid);
        if (existing != null && existing.manual() && peers.remove(nodeUuid, existing)) {
            notifyRemoved(existing, "Manual peer removed");
            return true;
        }
        return false;
    }

    public void updateLatency(String nodeUuid, double rttMs, double packetLossPercent) {
        if (nodeUuid == null) {
            return;
        }
        PeerInfo updated = peers.computeIfPresent(nodeUuid, (id, prev) -> prev.withLatency(rttMs, packetLossPercent));
        if (updated != null) {
            notifyUpdated(updated);
        }
    }

    public int evictExpired() {
        long now = nanoTimeSource.getAsLong();
        int evicted = 0;
        for (PeerInfo peer : new ArrayList<>(peers.values())) {
            if (peer.manual()) {
                continue;
            }
            if (now - peer.lastSeenNano() >= ttlNanos) {
                if (peers.remove(peer.nodeUuid(), peer)) {
                    evicted++;
                    notifyRemoved(peer, "TTL timeout (6s)");
                    emitEvent(NetworkEventType.PEER_TIMEOUT, peer.nodeUuid(),
                            "Peer timed out (6s TTL): " + peer.hostname() + " [" + peer.shortUuid() + "]");
                }
            }
        }
        return evicted;
    }

    public PeerInfo getPeer(String nodeUuid) {
        return nodeUuid == null ? null : peers.get(nodeUuid);
    }

    public List<PeerInfo> getSnapshot() {
        return peers.values().stream()
                .sorted(Comparator.comparing(PeerInfo::hostname, String.CASE_INSENSITIVE_ORDER)
                        .thenComparing(PeerInfo::nodeUuid))
                .toList();
    }

    public int size() {
        return peers.size();
    }

    private void notifyAdded(PeerInfo peer) {
        List<PeerInfo> snapshot = getSnapshot();
        for (PeerTableListener listener : tableListeners) {
            listener.onPeerAdded(peer);
            listener.onPeerListChanged(snapshot);
        }
    }

    private void notifyUpdated(PeerInfo peer) {
        List<PeerInfo> snapshot = getSnapshot();
        for (PeerTableListener listener : tableListeners) {
            listener.onPeerUpdated(peer);
            listener.onPeerListChanged(snapshot);
        }
    }

    private void notifyRemoved(PeerInfo peer, String reason) {
        List<PeerInfo> snapshot = getSnapshot();
        for (PeerTableListener listener : tableListeners) {
            listener.onPeerRemoved(peer, reason);
            listener.onPeerListChanged(snapshot);
        }
    }

    private void emitEvent(NetworkEventType type, String peerId, String message) {
        if (eventListener != null) {
            eventListener.onNetworkEvent(NetworkEvent.now(type, "NeighborTable", peerId, message));
        }
    }

    @Override
    public void close() {
        if (cleanupExecutor != null) {
            cleanupExecutor.shutdownNow();
        }
    }
}
