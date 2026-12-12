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
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.SynchronousQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Multi-threaded TCP server accepting framed LANP connections and dispatching them via PacketRouter,
 * hardened with bounded worker threads and global + per-IP concurrent connection caps to resist
 * Slowloris / thread-exhaustion DoS attacks.
 */
public final class TcpServer implements Closeable {

    public static final int DEFAULT_MAX_CONCURRENT_CONNECTIONS = 64;
    public static final int DEFAULT_MAX_CONNECTIONS_PER_IP = 16;
    private static final long REJECT_LOG_THROTTLE_NANOS = 1_000_000_000L; // 1s

    private final PacketRouter router;
    private final NetworkEventListener eventListener;
    private final ExecutorService executor;
    private final boolean ownsExecutor;
    private final AtomicBoolean running = new AtomicBoolean(false);

    private final AtomicInteger activeTotalConnections = new AtomicInteger(0);
    private final ConcurrentHashMap<String, AtomicInteger> activeConnectionsByIp = new ConcurrentHashMap<>();
    private final AtomicLong lastRejectWarningNano = new AtomicLong(0L);

    private volatile int maxConcurrentConnections = DEFAULT_MAX_CONCURRENT_CONNECTIONS;
    private volatile int maxConnectionsPerIp = DEFAULT_MAX_CONNECTIONS_PER_IP;

    private ServerSocket serverSocket;
    private Thread acceptThread;

    public TcpServer(PacketRouter router, NetworkEventListener eventListener) {
        this(router, eventListener, createBoundedDaemonExecutor(DEFAULT_MAX_CONCURRENT_CONNECTIONS), true);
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

    public static ExecutorService createBoundedDaemonExecutor(int maxThreads) {
        int cap = Math.max(4, maxThreads);
        AtomicInteger threadSeq = new AtomicInteger(1);
        return new ThreadPoolExecutor(
                4,
                cap,
                60L,
                TimeUnit.SECONDS,
                new SynchronousQueue<>(),
                r -> {
                    Thread t = new Thread(r, "lanp-tcp-worker-" + threadSeq.getAndIncrement());
                    t.setDaemon(true);
                    return t;
                }
        );
    }

    /**
     * Configures global and per-IP concurrent TCP connection caps.
     */
    public void setConnectionLimits(int maxTotal, int maxPerIp) {
        if (maxTotal <= 0 || maxPerIp <= 0) {
            throw new IllegalArgumentException("Connection limits must be > 0");
        }
        this.maxConcurrentConnections = maxTotal;
        this.maxConnectionsPerIp = maxPerIp;
    }

    public int getActiveConnectionCount() {
        return activeTotalConnections.get();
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
                String remoteIp = clientSocket.getInetAddress() != null
                        ? clientSocket.getInetAddress().getHostAddress()
                        : "unknown";

                if (!tryAcquireConnectionSlot(remoteIp)) {
                    closeQuietly(clientSocket);
                    emitThrottledSecurityWarning(
                            "Rejected TCP connection from " + remoteIp
                                    + ": concurrent connection limit exceeded (total="
                                    + activeTotalConnections.get() + "/" + maxConcurrentConnections
                                    + ", per-IP cap=" + maxConnectionsPerIp + ")"
                    );
                    continue;
                }

                try {
                    executor.submit(() -> {
                        try {
                            handleClient(clientSocket);
                        } finally {
                            releaseConnectionSlot(remoteIp);
                        }
                    });
                } catch (RejectedExecutionException rejected) {
                    releaseConnectionSlot(remoteIp);
                    closeQuietly(clientSocket);
                    emitThrottledSecurityWarning(
                            "Rejected TCP connection from " + remoteIp + ": worker pool saturated"
                    );
                }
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

    private boolean tryAcquireConnectionSlot(String remoteIp) {
        int maxTotal = this.maxConcurrentConnections;
        int total = activeTotalConnections.incrementAndGet();
        if (total > maxTotal) {
            activeTotalConnections.decrementAndGet();
            return false;
        }

        int maxPerIp = this.maxConnectionsPerIp;
        AtomicInteger ipCounter = activeConnectionsByIp.computeIfAbsent(remoteIp, k -> new AtomicInteger(0));
        int ipCount = ipCounter.incrementAndGet();
        if (ipCount > maxPerIp) {
            decrementIpCounter(remoteIp, ipCounter);
            activeTotalConnections.decrementAndGet();
            return false;
        }
        return true;
    }

    private void releaseConnectionSlot(String remoteIp) {
        AtomicInteger ipCounter = activeConnectionsByIp.get(remoteIp);
        if (ipCounter != null) {
            decrementIpCounter(remoteIp, ipCounter);
        }
        activeTotalConnections.decrementAndGet();
    }

    private void decrementIpCounter(String remoteIp, AtomicInteger counter) {
        if (counter.decrementAndGet() <= 0) {
            activeConnectionsByIp.remove(remoteIp, counter);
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

    private void emitThrottledSecurityWarning(String message) {
        long now = System.nanoTime();
        long prev = lastRejectWarningNano.get();
        if (now - prev >= REJECT_LOG_THROTTLE_NANOS && lastRejectWarningNano.compareAndSet(prev, now)) {
            emitEvent(NetworkEventType.SECURITY_WARNING, message);
        }
    }

    private static void closeQuietly(Socket socket) {
        if (socket != null) {
            try {
                socket.close();
            } catch (IOException ignored) {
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
