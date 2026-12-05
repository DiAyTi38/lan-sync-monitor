package com.lansync.discovery;

import com.lansync.protocol.NetworkEvent;
import com.lansync.protocol.NetworkEventListener;
import com.lansync.protocol.NetworkEventType;
import com.lansync.protocol.NodeIdentity;
import com.lansync.protocol.PresenceStatus;
import com.lansync.protocol.ProtocolConstants;

import java.io.Closeable;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.StandardProtocolFamily;
import java.net.StandardSocketOptions;
import java.nio.ByteBuffer;
import java.nio.channels.DatagramChannel;
import java.util.Objects;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Supplier;

/**
 * Periodically broadcasts signed BEACON datagrams (every 2s) over Multicast and/or UDP Broadcast,
 * supports immediate status-change announcements, and sends BYE datagrams on close.
 */
public final class BeaconBroadcaster implements Closeable {

    private final NodeIdentity identity;
    private final int tcpListenPort;
    private final int udpUnicastPort;
    private final InetAddress multicastGroup;
    private final int discoveryPort;
    private final Supplier<PresenceStatus> statusSupplier;
    private final NetworkEventListener eventListener;

    private final AtomicReference<NetworkInterfaceOption> currentInterface = new AtomicReference<>();
    private final AtomicReference<DiscoveryMode> currentMode = new AtomicReference<>(DiscoveryMode.MULTICAST);
    private final AtomicBoolean running = new AtomicBoolean(false);
    private final ReentrantLock sendLock = new ReentrantLock();

    private DatagramChannel channel;
    private ScheduledExecutorService scheduler;

    public BeaconBroadcaster(
            NodeIdentity identity,
            int tcpListenPort,
            int udpUnicastPort,
            InetAddress multicastGroup,
            int discoveryPort,
            NetworkInterfaceOption initialInterface,
            DiscoveryMode initialMode,
            Supplier<PresenceStatus> statusSupplier,
            NetworkEventListener eventListener
    ) {
        this.identity = Objects.requireNonNull(identity, "identity must not be null");
        this.tcpListenPort = tcpListenPort;
        this.udpUnicastPort = udpUnicastPort;
        this.multicastGroup = Objects.requireNonNull(multicastGroup, "multicastGroup must not be null");
        this.discoveryPort = discoveryPort;
        this.currentInterface.set(Objects.requireNonNull(initialInterface, "initialInterface must not be null"));
        this.currentMode.set(Objects.requireNonNull(initialMode, "initialMode must not be null"));
        this.statusSupplier = Objects.requireNonNull(statusSupplier, "statusSupplier must not be null");
        this.eventListener = eventListener;
    }

    public void start() throws IOException {
        if (!running.compareAndSet(false, true)) {
            return;
        }
        sendLock.lock();
        try {
            openChannel(currentInterface.get());
        } catch (IOException e) {
            running.set(false);
            throw e;
        } finally {
            sendLock.unlock();
        }

        scheduler = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "lanp-beacon-broadcaster");
            t.setDaemon(true);
            return t;
        });
        scheduler.scheduleAtFixedRate(
                this::sendBeaconSafe,
                0,
                ProtocolConstants.BEACON_INTERVAL_MS,
                TimeUnit.MILLISECONDS
        );
    }

    public void switchInterface(NetworkInterfaceOption newOption) throws IOException {
        Objects.requireNonNull(newOption, "newOption must not be null");
        currentInterface.set(newOption);
        if (!running.get()) {
            return;
        }
        sendLock.lock();
        try {
            closeChannel();
            openChannel(newOption);
        } finally {
            sendLock.unlock();
        }
        sendImmediateBeacon();
    }

    public void setDiscoveryMode(DiscoveryMode mode) {
        currentMode.set(Objects.requireNonNull(mode, "mode must not be null"));
        if (running.get()) {
            sendImmediateBeacon();
        }
    }

    public DiscoveryMode getDiscoveryMode() {
        return currentMode.get();
    }

    public void sendImmediateBeacon() {
        if (!running.get()) {
            return;
        }
        if (scheduler != null && !scheduler.isShutdown()) {
            scheduler.execute(this::sendBeaconSafe);
        } else {
            sendBeaconSafe();
        }
    }

    public void sendBye() {
        sendLock.lock();
        try {
            if (channel == null || !channel.isOpen()) {
                return;
            }
            // Send twice in quick succession to mitigate single-datagram UDP loss on shutdown,
            // using a fresh signed packet per datagram so anti-replay caches accept both.
            dispatchSigned(() -> UdpDiscoveryCodec.encodeBye(identity));
            dispatchSigned(() -> UdpDiscoveryCodec.encodeBye(identity));
        } catch (IOException e) {
            emitEvent(NetworkEventType.ERROR, "Failed to send BYE packet: " + e.getMessage());
        } finally {
            sendLock.unlock();
        }
    }

    private void sendBeaconSafe() {
        if (!running.get()) {
            return;
        }
        sendLock.lock();
        try {
            if (channel == null || !channel.isOpen()) {
                return;
            }
            PresenceStatus status = statusSupplier.get();
            dispatchSigned(() -> UdpDiscoveryCodec.encodeBeacon(identity, status, tcpListenPort, udpUnicastPort));
        } catch (Exception e) {
            if (running.get()) {
                emitEvent(NetworkEventType.ERROR, "Beacon send failed: " + e.getMessage());
            }
        } finally {
            sendLock.unlock();
        }
    }

    @FunctionalInterface
    private interface PacketEncoder {
        byte[] encode() throws IOException;
    }

    private void dispatchSigned(PacketEncoder encoder) throws IOException {
        DiscoveryMode mode = currentMode.get();
        NetworkInterfaceOption nifOpt = currentInterface.get();

        if (mode == DiscoveryMode.MULTICAST || mode == DiscoveryMode.HYBRID) {
            byte[] multicastPacket = encoder.encode();
            channel.send(ByteBuffer.wrap(multicastPacket), new InetSocketAddress(multicastGroup, discoveryPort));
        }
        if (mode == DiscoveryMode.BROADCAST_FALLBACK || mode == DiscoveryMode.HYBRID) {
            byte[] broadcastPacket = encoder.encode();
            channel.send(ByteBuffer.wrap(broadcastPacket), new InetSocketAddress(nifOpt.broadcastAddress(), discoveryPort));
        }
    }

    private void openChannel(NetworkInterfaceOption nifOpt) throws IOException {
        DatagramChannel ch = DatagramChannel.open(StandardProtocolFamily.INET);
        try {
            ch.setOption(StandardSocketOptions.SO_BROADCAST, true);
            ch.setOption(StandardSocketOptions.IP_MULTICAST_LOOP, true);
            ch.setOption(StandardSocketOptions.IP_MULTICAST_TTL, 4);
            ch.setOption(StandardSocketOptions.IP_MULTICAST_IF, nifOpt.networkInterface());
            ch.bind(new InetSocketAddress(nifOpt.ipv4Address(), 0));
            this.channel = ch;
        } catch (IOException e) {
            try {
                ch.close();
            } catch (IOException suppressed) {
                e.addSuppressed(suppressed);
            }
            throw e;
        }
    }

    private void closeChannel() throws IOException {
        if (channel != null) {
            channel.close();
            channel = null;
        }
    }

    private void emitEvent(NetworkEventType type, String message) {
        if (eventListener != null) {
            eventListener.onNetworkEvent(NetworkEvent.now(type, "BeaconBroadcaster", identity.nodeUuid(), message));
        }
    }

    @Override
    public void close() {
        if (!running.compareAndSet(true, false)) {
            return;
        }
        sendBye();
        if (scheduler != null) {
            scheduler.shutdownNow();
        }
        sendLock.lock();
        try {
            closeChannel();
        } catch (IOException ignored) {
            // Closing
        } finally {
            sendLock.unlock();
        }
    }
}
