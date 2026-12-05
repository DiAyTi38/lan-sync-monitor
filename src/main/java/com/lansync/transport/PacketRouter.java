package com.lansync.transport;

import com.lansync.protocol.PacketFrame;
import com.lansync.protocol.ProtocolException;
import com.lansync.protocol.TcpFrameType;

import java.io.IOException;
import java.util.EnumMap;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.locks.ReentrantReadWriteLock;

/**
 * Routes incoming TCP connections to handlers registered per initial TcpFrameType.
 */
public final class PacketRouter {

    private final Map<TcpFrameType, TcpFrameHandler> handlers = new EnumMap<>(TcpFrameType.class);
    private final ReentrantReadWriteLock lock = new ReentrantReadWriteLock();

    public void register(TcpFrameType frameType, TcpFrameHandler handler) {
        Objects.requireNonNull(frameType, "frameType must not be null");
        Objects.requireNonNull(handler, "handler must not be null");
        lock.writeLock().lock();
        try {
            handlers.put(frameType, handler);
        } finally {
            lock.writeLock().unlock();
        }
    }

    public void unregister(TcpFrameType frameType) {
        Objects.requireNonNull(frameType, "frameType must not be null");
        lock.writeLock().lock();
        try {
            handlers.remove(frameType);
        } finally {
            lock.writeLock().unlock();
        }
    }

    public boolean hasHandler(TcpFrameType frameType) {
        lock.readLock().lock();
        try {
            return handlers.containsKey(frameType);
        } finally {
            lock.readLock().unlock();
        }
    }

    public void route(TcpConnection connection, PacketFrame initialFrame) throws IOException {
        Objects.requireNonNull(connection, "connection must not be null");
        Objects.requireNonNull(initialFrame, "initialFrame must not be null");

        TcpFrameHandler handler;
        lock.readLock().lock();
        try {
            handler = handlers.get(initialFrame.type());
        } finally {
            lock.readLock().unlock();
        }

        if (handler == null) {
            throw new ProtocolException("No handler registered for TCP frame type: " + initialFrame.type());
        }
        handler.handle(connection, initialFrame);
    }
}
