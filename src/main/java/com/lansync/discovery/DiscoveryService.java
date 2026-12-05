package com.lansync.discovery;

import com.lansync.protocol.IdentityVerifier;
import com.lansync.protocol.NetworkEvent;
import com.lansync.protocol.NetworkEventListener;
import com.lansync.protocol.NetworkEventType;
import com.lansync.protocol.NodeIdentity;
import com.lansync.protocol.PeerInfo;
import com.lansync.protocol.PresenceStatus;
import com.lansync.protocol.ProtocolConstants;

import java.io.Closeable;
import java.io.IOException;
import java.net.InetAddress;
import java.util.Objects;
import java.util.function.Supplier;

/**
 * Facade coordinating LAN service discovery (Multicast + Broadcast Fallback + Manual Peer)
 * and the NeighborTable lifecycle.
 */
public final class DiscoveryService implements Closeable {

    private final NodeIdentity identity;
    private final NeighborTable neighborTable;
    private final BeaconBroadcaster broadcaster;
    private final BeaconListener listener;
    private final NetworkEventListener eventListener;

    private volatile NetworkInterfaceOption activeInterface;

    public DiscoveryService(
            NodeIdentity identity,
            int tcpListenPort,
            int udpUnicastPort,
            NetworkInterfaceOption initialInterface,
            DiscoveryMode initialMode,
            Supplier<PresenceStatus> statusSupplier,
            IdentityVerifier identityVerifier,
            NetworkEventListener eventListener
    ) throws IOException {
        this(
                identity,
                tcpListenPort,
                udpUnicastPort,
                InetAddress.getByName(ProtocolConstants.MULTICAST_GROUP),
                ProtocolConstants.DISCOVERY_PORT,
                initialInterface,
                initialMode,
                statusSupplier,
                identityVerifier,
                eventListener
        );
    }

    public DiscoveryService(
            NodeIdentity identity,
            int tcpListenPort,
            int udpUnicastPort,
            InetAddress multicastGroup,
            int discoveryPort,
            NetworkInterfaceOption initialInterface,
            DiscoveryMode initialMode,
            Supplier<PresenceStatus> statusSupplier,
            IdentityVerifier identityVerifier,
            NetworkEventListener eventListener
    ) {
        this.identity = Objects.requireNonNull(identity, "identity must not be null");
        this.activeInterface = Objects.requireNonNull(initialInterface, "initialInterface must not be null");
        this.eventListener = eventListener;
        this.neighborTable = new NeighborTable(identity.nodeUuid(), eventListener);
        this.broadcaster = new BeaconBroadcaster(
                identity,
                tcpListenPort,
                udpUnicastPort,
                multicastGroup,
                discoveryPort,
                initialInterface,
                initialMode,
                statusSupplier,
                eventListener
        );
        this.listener = new BeaconListener(
                identity.nodeUuid(),
                multicastGroup,
                discoveryPort,
                initialInterface,
                this.neighborTable,
                identityVerifier,
                eventListener
        );
    }

    public void start() throws IOException {
        listener.start();
        broadcaster.start();
    }

    public void switchInterface(NetworkInterfaceOption newInterface) throws IOException {
        Objects.requireNonNull(newInterface, "newInterface must not be null");
        this.activeInterface = newInterface;
        listener.switchInterface(newInterface);
        broadcaster.switchInterface(newInterface);
        if (eventListener != null) {
            eventListener.onNetworkEvent(NetworkEvent.now(
                    NetworkEventType.NETWORK_CONFIG,
                    "DiscoveryService",
                    "Switched network interface to " + newInterface
            ));
        }
    }

    public void setDiscoveryMode(DiscoveryMode mode) {
        broadcaster.setDiscoveryMode(mode);
        if (eventListener != null) {
            eventListener.onNetworkEvent(NetworkEvent.now(
                    NetworkEventType.NETWORK_CONFIG,
                    "DiscoveryService",
                    "Discovery mode changed to " + mode.getLabel()
            ));
        }
    }

    public DiscoveryMode getDiscoveryMode() {
        return broadcaster.getDiscoveryMode();
    }

    public NetworkInterfaceOption getActiveInterface() {
        return activeInterface;
    }

    public void triggerImmediateBeacon() {
        broadcaster.sendImmediateBeacon();
    }

    public PeerInfo addManualPeer(InetAddress address, int tcpPort, String displayName) {
        return neighborTable.addManualPeer(address, tcpPort, displayName);
    }

    public NeighborTable getNeighborTable() {
        return neighborTable;
    }

    public NodeIdentity getIdentity() {
        return identity;
    }

    @Override
    public void close() throws IOException {
        broadcaster.close();
        listener.close();
        neighborTable.close();
    }
}
