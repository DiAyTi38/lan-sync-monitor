package com.lansync.transport;

import com.lansync.protocol.NetworkEvent;
import com.lansync.protocol.NetworkEventListener;
import com.lansync.protocol.NetworkEventType;
import com.lansync.protocol.PacketFrame;
import com.lansync.protocol.ProtocolConstants;

import java.io.Closeable;
import java.io.EOFException;
import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketException;
import java.util.Objects;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Multi-threaded TCP server accepting framed LANP connections and dispatching them via PacketRouter.
 */
public final class TcpServer implements Closeable {

    private final PacketRouter router;
    private final NetworkEventListener eventListener;
    private final ExecutorService executor;
    private final boolean ownsExecutor;
    private final AtomicBoolean running = new AtomicBoolean(false);

    private ServerSocket serverSocket;
    private Thread acceptThread;

    public TcpServer(PacketRouter router, NetworkEventListener eventListener) {
        this(router, eventListener, Executors.newCachedThreadPool(), true);
    }

    public TcpServer(PacketRouter router, NetworkEventListener eventListener, ExecutorService executor) {
        this(router, eventListener, executor, false);
    }

    private TcpServer(
            PacketRouter router,
            NetworkEventListener eventListener,
            ExecutorService executor,
            boolean ownsExecutor
    ) {
        this.router = Objects.requireNonNull(router, "router must not be null");
        this.eventListener = eventListener;
        this.executor = Objects.requireNonNull(executor, "executor must not be null");
        this.ownsExecutor = ownsExecutor;
    }

    public int start() throws IOException {
        return start(0, null);
    }

    public int start(int port) throws IOException {
        return start(port, null);
    }

    public int start(int port, InetAddress bindAddress) throws IOException {
        if (!running.compareAndSet(false, true)) {
            return serverSocket.getLocalPort();
        }

        ServerSocket ss = new ServerSocket();
        try {
            ss.setReuseAddress(true);
            ss.bind(bindAddress == null
                    ? new java.net.InetSocketAddress(port)
                    : new java.net.InetSocketAddress(bindAddress, port));
        } catch (IOException e) {
            running.set(false);
            try {
                ss.close();
            } catch (IOException suppressed) {
                e.addSuppressed(suppressed);
            }
            throw e;
        }

        this.serverSocket = ss;
        this.acceptThread = new Thread(this::acceptLoop, "lanp-tcp-accept-" + ss.getLocalPort());
        this.acceptThread.setDaemon(true);
        this.acceptThread.start();

        emitEvent(NetworkEventType.NETWORK_CONFIG, "TCP Server listening on port " + ss.getLocalPort());
        return ss.getLocalPort();
    }

    public int getLocalPort() {
        ServerSocket ss = this.serverSocket;
        return ss == null ? -1 : ss.getLocalPort();
    }

    public boolean isRunning() {
        return running.get() && serverSocket != null && !serverSocket.isClosed();
    }

    private void acceptLoop() {
        while (running.get()) {
            try {
                Socket clientSocket = serverSocket.accept();
                executor.submit(() -> handleClient(clientSocket));
            } catch (SocketException e) {
                if (running.get()) {
                    emitEvent(NetworkEventType.ERROR, "TCP accept error: " + e.getMessage());
                }
                break;
            } catch (IOException e) {
                if (running.get()) {
                    emitEvent(NetworkEventType.ERROR, "TCP accept I/O failure: " + e.getMessage());
                }
            }
        }
    }

    private void handleClient(Socket clientSocket) {
        try (TcpConnection connection = new TcpConnection(clientSocket)) {
            connection.setSoTimeout(ProtocolConstants.TCP_INITIAL_SO_TIMEOUT_MS);
            PacketFrame firstFrame = connection.readFrame();
            router.route(connection, firstFrame);
        } catch (EOFException e) {
            // Peer closed connection before sending a frame.
        } catch (Exception e) {
            if (running.get()) {
                String remote = clientSocket.getInetAddress() != null
                        ? clientSocket.getInetAddress().getHostAddress()
                        : "unknown";
                emitEvent(NetworkEventType.ERROR, "TCP client (" + remote + ") error: " + e.getMessage());
            }
        }
    }

    private void emitEvent(NetworkEventType type, String message) {
        if (eventListener != null) {
            eventListener.onNetworkEvent(NetworkEvent.now(type, "TcpServer", message));
        }
    }

    @Override
    public void close() throws IOException {
        if (!running.compareAndSet(true, false)) {
            return;
        }
        if (serverSocket != null && !serverSocket.isClosed()) {
            serverSocket.close();
        }
        if (ownsExecutor) {
            executor.shutdownNow();
        }
    }
}
