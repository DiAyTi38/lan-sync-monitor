package com.lansync.transport;

import com.lansync.protocol.PacketFrame;
import com.lansync.protocol.PacketFramer;
import com.lansync.protocol.ProtocolConstants;
import com.lansync.protocol.TcpFrameType;

import java.io.Closeable;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketException;
import java.util.Objects;

/**
 * Wraps a TCP Socket and its PacketFramer for framed binary communication.
 */
public final class TcpConnection implements Closeable {

    private final Socket socket;
    private final PacketFramer framer;

    public TcpConnection(Socket socket) throws IOException {
        this.socket = Objects.requireNonNull(socket, "socket must not be null");
        this.framer = new PacketFramer(socket.getInputStream(), socket.getOutputStream());
    }

    public static TcpConnection connect(InetAddress address, int port) throws IOException {
        return connect(address, port, ProtocolConstants.TCP_CONNECT_TIMEOUT_MS);
    }

    public static TcpConnection connect(InetAddress address, int port, int connectTimeoutMs) throws IOException {
        Objects.requireNonNull(address, "address must not be null");
        Socket socket = new Socket();
        try {
            socket.connect(new InetSocketAddress(address, port), connectTimeoutMs);
            socket.setTcpNoDelay(true);
            socket.setSoTimeout(ProtocolConstants.TCP_TRANSFER_SO_TIMEOUT_MS);
            return new TcpConnection(socket);
        } catch (IOException e) {
            try {
                socket.close();
            } catch (IOException suppressed) {
                e.addSuppressed(suppressed);
            }
            throw e;
        }
    }

    public PacketFrame readFrame() throws IOException {
        return framer.readFrame();
    }

    public void writeFrame(TcpFrameType type, byte[] payload) throws IOException {
        framer.writeFrame(type, payload);
    }

    public void writeFrame(PacketFrame frame) throws IOException {
        framer.writeFrame(frame);
    }

    public void setSoTimeout(int timeoutMs) throws SocketException {
        socket.setSoTimeout(timeoutMs);
    }

    public InetAddress getRemoteAddress() {
        return socket.getInetAddress();
    }

    public int getRemotePort() {
        return socket.getPort();
    }

    public boolean isClosed() {
        return socket.isClosed();
    }

    @Override
    public void close() throws IOException {
        socket.close();
    }
}
