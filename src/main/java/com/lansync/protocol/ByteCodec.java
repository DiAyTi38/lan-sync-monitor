package com.lansync.protocol;

import java.io.ByteArrayOutputStream;
import java.io.DataInput;
import java.io.DataOutput;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;

/**
 * Binary encoding/decoding helpers enforcing length-prefixed UTF-8 strings and bounds checks.
 * Never uses DataOutput.writeUTF / DataInput.readUTF (which are limited to 65,535 bytes).
 */
public final class ByteCodec {

    private ByteCodec() {
    }

    public static void writeString(DataOutput out, String value) throws IOException {
        writeString(out, value, ProtocolConstants.MAX_STRING_BYTES);
    }

    public static void writeString(DataOutput out, String value, int maxBytes) throws IOException {
        if (value == null) {
            throw new ProtocolException("Cannot encode null string");
        }
        byte[] utf8 = value.getBytes(StandardCharsets.UTF_8);
        if (utf8.length > maxBytes) {
            throw new ProtocolException(
                    "Encoded UTF-8 string length (" + utf8.length + " bytes) exceeds limit (" + maxBytes + " bytes)"
            );
        }
        out.writeInt(utf8.length);
        out.write(utf8);
    }

    public static String readString(DataInput in) throws IOException {
        return readString(in, ProtocolConstants.MAX_STRING_BYTES);
    }

    public static String readString(DataInput in, int maxBytes) throws IOException {
        int len = in.readInt();
        if (len < 0 || len > maxBytes) {
            throw new ProtocolException("Invalid UTF-8 string byte length: " + len + " (max " + maxBytes + ")");
        }
        byte[] utf8 = new byte[len];
        in.readFully(utf8);
        return new String(utf8, StandardCharsets.UTF_8);
    }

    public static void writeBytes(DataOutput out, byte[] data, int offset, int length, int maxBytes)
            throws IOException {
        if (data == null) {
            throw new ProtocolException("Byte array must not be null");
        }
        if (offset < 0 || length < 0 || offset + length > data.length || length > maxBytes) {
            throw new ProtocolException("Invalid byte slice: offset=" + offset + ", length=" + length);
        }
        out.writeInt(length);
        out.write(data, offset, length);
    }

    public static byte[] readBytes(DataInput in, int maxBytes) throws IOException {
        int len = in.readInt();
        if (len < 0 || len > maxBytes) {
            throw new ProtocolException("Invalid byte array length: " + len + " (max " + maxBytes + ")");
        }
        byte[] buf = new byte[len];
        in.readFully(buf);
        return buf;
    }

    @FunctionalInterface
    public interface PayloadWriter {
        void writeTo(DataOutputStream out) throws IOException;
    }

    public static byte[] buildPayload(PayloadWriter writer) throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream(256);
        try (DataOutputStream dos = new DataOutputStream(baos)) {
            writer.writeTo(dos);
            dos.flush();
            return baos.toByteArray();
        }
    }
}
