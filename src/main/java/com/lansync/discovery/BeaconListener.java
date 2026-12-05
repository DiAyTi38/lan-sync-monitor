package com.lansync.discovery;

import com.lansync.protocol.IdentityVerifier;
import com.lansync.protocol.NetworkEvent;
import com.lansync.protocol.NetworkEventListener;
import com.lansync.protocol.NetworkEventType;
import com.lansync.protocol.ProtocolConstants;
import com.lansync.protocol.ProtocolException;

import java.io.Closeable;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.SocketAddress;
import java.net.StandardProtocolFamily;
import java.net.StandardSocketOptions;
import java.nio.ByteBuffer;
import java.nio.channels.AsynchronousCloseException;
import java.nio.channels.DatagramChannel;
import java.nio.channels.MembershipKey;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Listens on the UDP discovery port (default 8888) for both Multicast and Broadcast
 * BEACON/BYE datagrams, verifying signatures and updating NeighborTable.
 */
public final class BeaconListener implements Closeable {

    private final String localNodeUuid;
    private final InetAddress multicastGroup;
    private final int discoveryPort;
    private final NeighborTable neighborTable;
    private final IdentityVerifier identityVerifier;
    private final NetworkEventListener eventListener;
    private final AtomicBoolean running = new AtomicBoolean(false);

    private volatile NetworkInterfaceOption currentInterface;
    private DatagramChannel channel;
    private MembershipKey membershipKey;
    private Thread listenerThread;

    public BeaconListener(
            String localNodeUuid,
            InetAddress multicastGroup,
            int discoveryPort,
            NetworkInterfaceOption initialInterface,
            NeighborTable neighborTable,
            IdentityVerifier identityVerifier,
            NetworkEventListener eventListener
    ) {
        this.localNodeUuid = Objects.requireNonNull(localNodeUuid, "localNodeUuid must not be null");
        this.multicastGroup = Objects.requireNonNull(multicastGroup, "multicastGroup must not be null");
        this.discoveryPort = discoveryPort;
        this.currentInterface = Objects.requireNonNull(initialInterface, "initialInterface must not be null");
        this.neighborTable = Objects.requireNonNull(neighborTable, "neighborTable must not be null");
        this.identityVerifier = Objects.requireNonNull(identityVerifier, "identityVerifier must not be null");
        this.eventListener = eventListener;
    }

    public void start() throws IOException {
        if (!running.compareAndSet(false, true)) {
            return;
        }
        DatagramChannel ch = DatagramChannel.open(StandardProtocolFamily.INET);
        try {
            ch.setOption(StandardSocketOptions.SO_REUSEADDR, true);
            if (ch.supportedOptions().contains(StandardSocketOptions.SO_REUSEPORT)) {
                try {
                    ch.setOption(StandardSocketOptions.SO_REUSEPORT, true);
                } catch (UnsupportedOperationException | IOException ignored) {
                    // SO_REUSEPORT is optional on platforms that reject it.
                }
            }
            ch.setOption(StandardSocketOptions.SO_BROADCAST, true);
            ch.bind(new InetSocketAddress(discoveryPort));
            this.channel = ch;
            joinMulticastGroup(currentInterface);
        } catch (IOException e) {
            running.set(false);
            try {
                ch.close();
            } catch (IOException suppressed) {
                e.addSuppressed(suppressed);
            }
            throw e;
        }

        this.listenerThread = new Thread(this::listenLoop, "lanp-beacon-listener-" + discoveryPort);
        this.listenerThread.setDaemon(true);
        this.listenerThread.start();
    }

    public synchronized void switchInterface(NetworkInterfaceOption newInterface) {
        Objects.requireNonNull(newInterface, "newInterface must not be null");
        this.currentInterface = newInterface;
        if (!running.get() || channel == null || !channel.isOpen()) {
            return;
        }
        if (membershipKey != null && membershipKey.isValid()) {
            membershipKey.drop();
            membershipKey = null;
        }
        joinMulticastGroup(newInterface);
    }

    private void joinMulticastGroup(NetworkInterfaceOption nifOpt) {
        try {
            membershipKey = channel.join(multicastGroup, nifOpt.networkInterface());
            emitEvent(NetworkEventType.NETWORK_CONFIG,
                    "Listening for discovery on " + nifOpt + " -> " + multicastGroup.getHostAddress()
                            + ":" + discoveryPort);
        } catch (IOException e) {
            emitEvent(NetworkEventType.ERROR,
                    "Multicast join failed on " + nifOpt.name() + " (Broadcast/Manual still active): "
                            + e.getMessage());
        }
    }

    private void listenLoop() {
        ByteBuffer buffer = ByteBuffer.allocate(ProtocolConstants.MAX_UDP_PACKET_SIZE);
        while (running.get()) {
            try {
                buffer.clear();
                SocketAddress sender = channel.receive(buffer);
                if (sender == null) {
                    continue;
                }
                buffer.flip();
                int len = buffer.remaining();
                if (len < 6) {
                    continue;
                }
                byte[] bytes = new byte[len];
                buffer.get(bytes);

                InetAddress sourceAddress = (sender instanceof InetSocketAddress isa)
                        ? isa.getAddress()
                        : null;
                if (sourceAddress == null) {
                    continue;
                }

                handleDatagram(bytes, sourceAddress);
            } catch (AsynchronousCloseException e) {
                break;
            } catch (IOException e) {
                if (running.get()) {
                    emitEvent(NetworkEventType.ERROR, "Beacon receive error: " + e.getMessage());
                }
            }
        }
    }

    private void handleDatagram(byte[] bytes, InetAddress sourceAddress) {
        try {
            UdpDiscoveryCodec.DecodedPacket packet =
                    UdpDiscoveryCodec.decodeAndVerify(bytes, 0, bytes.length, identityVerifier);
            if (packet instanceof UdpDiscoveryCodec.BeaconPacket beacon) {
                if (!beacon.nodeUuid().equals(localNodeUuid)) {
                    neighborTable.upsertBeacon(beacon, sourceAddress);
                }
            } else if (packet instanceof UdpDiscoveryCodec.ByePacket bye) {
                if (!bye.nodeUuid().equals(localNodeUuid)) {
                    neighborTable.removeByBye(bye.nodeUuid());
                }
            }
        } catch (ProtocolException e) {
            emitEvent(NetworkEventType.SECURITY_WARNING,
                    "Rejected UDP discovery packet from " + sourceAddress.getHostAddress() + ": " + e.getMessage());
        } catch (IOException e) {
            emitEvent(NetworkEventType.ERROR, "Malformed UDP discovery datagram: " + e.getMessage());
        }
    }

    private void emitEvent(NetworkEventType type, String message) {
        if (eventListener != null) {
            eventListener.onNetworkEvent(NetworkEvent.now(type, "BeaconListener", message));
        }
    }

    @Override
    public void close() throws IOException {
        if (!running.compareAndSet(true, false)) {
            return;
        }
        if (membershipKey != null && membershipKey.isValid()) {
            membershipKey.drop();
        }
        if (channel != null) {
            channel.close();
        }
    }
}
