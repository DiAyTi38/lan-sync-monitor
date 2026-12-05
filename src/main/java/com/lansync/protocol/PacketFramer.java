package com.lansync.protocol;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.Objects;
import java.util.concurrent.locks.ReentrantLock;

/**
 * Thread-safe binary TCP frame reader and writer.
 * 10-byte header wire layout aligned with UDP:
 * [4B Magic (0x4C414E50)][1B Version (0x01)][1B Type][4B Length][N Bytes Payload].
 * Uses ReentrantLock instead of synchronized around blocking socket I/O to stay Virtual-Thread safe.
 */
public final class PacketFramer {

    private final DataInputStream in;
    private final DataOutputStream out;
    private final int maxFrameSize;
    private final ReentrantLock readLock = new ReentrantLock();
    private final ReentrantLock writeLock = new ReentrantLock();

    public PacketFramer(InputStream inputStream, OutputStream outputStream) {
        this(inputStream, outputStream, ProtocolConstants.MAX_FRAME_SIZE);
    }

    public PacketFramer(InputStream inputStream, OutputStream outputStream, int maxFrameSize) {
        Objects.requireNonNull(inputStream, "inputStream must not be null");
        Objects.requireNonNull(outputStream, "outputStream must not be null");
        if (maxFrameSize <= 0) {
            throw new IllegalArgumentException("maxFrameSize must be > 0");
        }
        this.in = new DataInputStream(new BufferedInputStream(inputStream));
        this.out = new DataOutputStream(new BufferedOutputStream(outputStream));
        this.maxFrameSize = maxFrameSize;
    }

    /**
     * Reads one complete 10-byte-header frame using readFully().
     *
     * @return decoded PacketFrame
     * @throws EOFException      if stream reaches clean EOF before the next frame header
     * @throws ProtocolException if magic header, protocol version, type opcode, or frame length is invalid
     * @throws IOException       if an underlying I/O or truncated-frame error occurs
     */
    public PacketFrame readFrame() throws IOException {
        readLock.lock();
        try {
            int magic = in.readInt();
            if (magic != ProtocolConstants.MAGIC_HEADER) {
                throw new ProtocolException("Invalid TCP magic header: 0x" + String.format("%08X", magic));
            }

            byte version = in.readByte();
            if (version != ProtocolConstants.PROTOCOL_VERSION) {
                throw new ProtocolException("Unsupported TCP protocol version: 0x" + String.format("%02X", version));
            }

            byte typeCode = in.readByte();
            TcpFrameType type = TcpFrameType.fromCode(typeCode);

            int length = in.readInt();
            if (length < 0 || length > maxFrameSize) {
                throw new ProtocolException(
                        "Frame payload length " + length + " out of bounds [0, " + maxFrameSize + "]"
                );
            }

            byte[] payload = new byte[length];
            in.readFully(payload);
            return new PacketFrame(type, payload);
        } finally {
            readLock.unlock();
        }
    }

    /**
     * Writes and flushes one complete 10-byte-header frame atomically under writeLock.
     */
    public void writeFrame(TcpFrameType type, byte[] payload) throws IOException {
        Objects.requireNonNull(type, "type must not be null");
        Objects.requireNonNull(payload, "payload must not be null");
        if (payload.length > maxFrameSize) {
            throw new ProtocolException(
                    "Outgoing frame length " + payload.length + " exceeds maxFrameSize " + maxFrameSize
            );
        }

        writeLock.lock();
        try {
            out.writeInt(ProtocolConstants.MAGIC_HEADER);
            out.writeByte(ProtocolConstants.PROTOCOL_VERSION);
            out.writeByte(type.getCode());
            out.writeInt(payload.length);
            out.write(payload);
            out.flush();
        } finally {
            writeLock.unlock();
        }
    }

    public void writeFrame(PacketFrame frame) throws IOException {
        Objects.requireNonNull(frame, "frame must not be null");
        writeFrame(frame.type(), frame.payload());
    }
}
