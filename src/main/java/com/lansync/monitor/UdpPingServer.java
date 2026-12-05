package com.lansync.monitor;

import com.lansync.protocol.NetworkEvent;
import com.lansync.protocol.NetworkEventListener;
import com.lansync.protocol.NetworkEventType;
import com.lansync.protocol.ProtocolConstants;
import com.lansync.protocol.ProtocolException;

import java.io.Closeable;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.SocketAddress;
import java.net.StandardProtocolFamily;
import java.nio.ByteBuffer;
import java.nio.channels.AsynchronousCloseException;
import java.nio.channels.DatagramChannel;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.locks.ReentrantLock;

/**
 * UDP Unicast socket listening on a dynamic port (advertised in BEACONs) that immediately
 * replies PONG(responderUuid, pingId, t1Nano) to incoming PINGs and forwards PONGs to LatencyMonitor.
 */
public final class UdpPingServer implements Closeable {

    @FunctionalInterface
    public interface PongHandler {
        void onPongReceived(UdpPingCodec.PongPacket pong, long receivedNano, SocketAddress remoteAddress);
    }

    private final String localNodeUuid;
    private final NetworkEventListener eventListener;
    private final AtomicBoolean running = new AtomicBoolean(false);
    private final ReentrantLock sendLock = new ReentrantLock();

    private DatagramChannel channel;
    private Thread receiveThread;
    private volatile PongHandler pongHandler;

    public UdpPingServer(String localNodeUuid, NetworkEventListener eventListener) {
        this.localNodeUuid = Objects.requireNonNull(localNodeUuid, "localNodeUuid must not be null");
        this.eventListener = eventListener;
    }

    public void setPongHandler(PongHandler pongHandler) {
        this.pongHandler = pongHandler;
    }

    public int start() throws IOException {
        return start(0);
    }

    public int start(int port) throws IOException {
        if (!running.compareAndSet(false, true)) {
            return getLocalPort();
        }
        DatagramChannel ch = DatagramChannel.open(StandardProtocolFamily.INET);
        try {
            ch.bind(new InetSocketAddress(port));
            this.channel = ch;
        } catch (IOException e) {
            running.set(false);
            try {
                ch.close();
            } catch (IOException suppressed) {
                e.addSuppressed(suppressed);
            }
            throw e;
        }

        int boundPort = getLocalPort();
        this.receiveThread = new Thread(this::receiveLoop, "lanp-udp-ping-" + boundPort);
        this.receiveThread.setDaemon(true);
        this.receiveThread.start();
        return boundPort;
    }

    public int getLocalPort() {
        DatagramChannel ch = this.channel;
        if (ch == null) {
            return -1;
        }
        try {
            SocketAddress local = ch.getLocalAddress();
            return (local instanceof InetSocketAddress isa) ? isa.getPort() : -1;
        } catch (IOException e) {
            return -1;
        }
    }

    public void sendPing(SocketAddress destination, long pingId, long t1Nano) throws IOException {
        Objects.requireNonNull(destination, "destination must not be null");
        byte[] packet = UdpPingCodec.encodePing(localNodeUuid, pingId, t1Nano);
        sendBytes(packet, destination);
    }

    private void sendBytes(byte[] packet, SocketAddress destination) throws IOException {
        sendLock.lock();
        try {
            DatagramChannel ch = this.channel;
            if (ch == null || !ch.isOpen()) {
                throw new IOException("UdpPingServer socket is closed");
            }
            ch.send(ByteBuffer.wrap(packet), destination);
        } finally {
            sendLock.unlock();
        }
    }

    private void receiveLoop() {
        ByteBuffer buffer = ByteBuffer.allocate(ProtocolConstants.MAX_UDP_PACKET_SIZE);
        while (running.get()) {
            try {
                buffer.clear();
                SocketAddress sender = channel.receive(buffer);
                long receivedNano = System.nanoTime();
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
                handleDatagram(bytes, sender, receivedNano);
            } catch (AsynchronousCloseException e) {
                break;
            } catch (IOException e) {
                if (running.get()) {
                    emitEvent(NetworkEventType.ERROR, "UDP Ping receive error: " + e.getMessage());
                }
            }
        }
    }

    private void handleDatagram(byte[] bytes, SocketAddress sender, long receivedNano) {
        try {
            UdpPingCodec.DecodedPingPacket decoded = UdpPingCodec.decode(bytes, 0, bytes.length);
            if (decoded instanceof UdpPingCodec.PingPacket ping) {
                byte[] pongBytes = UdpPingCodec.encodePong(localNodeUuid, ping.pingId(), ping.t1Nano());
                sendBytes(pongBytes, sender);
            } else if (decoded instanceof UdpPingCodec.PongPacket pong) {
                PongHandler handler = this.pongHandler;
                if (handler != null) {
                    handler.onPongReceived(pong, receivedNano, sender);
                }
            }
        } catch (ProtocolException e) {
            emitEvent(NetworkEventType.SECURITY_WARNING, "Ignored invalid UDP ping/pong: " + e.getMessage());
        } catch (IOException e) {
            if (running.get()) {
                emitEvent(NetworkEventType.ERROR, "Failed to handle UDP ping/pong: " + e.getMessage());
            }
        }
    }

    private void emitEvent(NetworkEventType type, String message) {
        if (eventListener != null) {
            eventListener.onNetworkEvent(NetworkEvent.now(type, "UdpPingServer", localNodeUuid, message));
        }
    }

    @Override
    public void close() throws IOException {
        if (!running.compareAndSet(true, false)) {
            return;
        }
        if (channel != null) {
            channel.close();
        }
    }
}
