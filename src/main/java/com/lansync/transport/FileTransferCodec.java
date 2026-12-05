package com.lansync.transport;

import com.lansync.protocol.ByteCodec;
import com.lansync.protocol.IdentityVerifier;
import com.lansync.protocol.NodeIdentity;
import com.lansync.protocol.ProtocolConstants;
import com.lansync.protocol.ProtocolException;
import com.lansync.protocol.TcpFrameType;

import java.io.ByteArrayInputStream;
import java.io.DataInputStream;
import java.io.IOException;
import java.util.Objects;

/**
 * Encodes and decodes TCP File Transfer frame payloads (0x02..0x06) per LANP v1.
 */
public final class FileTransferCodec {

    private static final int MAX_META_STRING_BYTES = 4096;

    private FileTransferCodec() {
    }

    public record FileReqPayload(
            String transferId,
            String senderUuid,
            String senderName,
            int senderTcpPort,
            int senderUdpPort,
            long nonce,
            byte[] senderPublicKey,
            String fileName,
            long fileSizeBytes
    ) {
    }

    public record FileResponsePayload(String transferId, boolean accepted, String reason) {
    }

    public record FileChunkPayload(String transferId, int sequenceNumber, byte[] data) {
    }

    public record FileEndPayload(String transferId, String sha256Hex, long totalBytesSent) {
    }

    public record FileCancelPayload(String transferId, String reason) {
    }

    public static byte[] encodeFileReq(
            NodeIdentity identity,
            int senderTcpPort,
            int senderUdpPort,
            String transferId,
            String fileName,
            long fileSizeBytes
    ) throws IOException {
        Objects.requireNonNull(identity, "identity must not be null");
        Objects.requireNonNull(transferId, "transferId must not be null");
        Objects.requireNonNull(fileName, "fileName must not be null");
        if (fileSizeBytes < 0) {
            throw new IllegalArgumentException("fileSizeBytes must be >= 0");
        }

        long nonce = identity.nextNonce();
        byte[] publicKey = identity.publicKeyEncoded();
        byte[] canonical = buildFileReqCanonical(
                transferId,
                identity.nodeUuid(),
                identity.hostname(),
                senderTcpPort,
                senderUdpPort,
                nonce,
                publicKey,
                fileName,
                fileSizeBytes
        );
        byte[] signature = identity.sign(canonical);

        return ByteCodec.buildPayload(out -> {
            ByteCodec.writeString(out, transferId, MAX_META_STRING_BYTES);
            ByteCodec.writeString(out, identity.nodeUuid(), MAX_META_STRING_BYTES);
            ByteCodec.writeString(out, identity.hostname(), MAX_META_STRING_BYTES);
            out.writeInt(senderTcpPort);
            out.writeInt(senderUdpPort);
            out.writeLong(nonce);
            ByteCodec.writeBytes(out, publicKey, 0, publicKey.length, ProtocolConstants.MAX_PUBLIC_KEY_BYTES);
            ByteCodec.writeString(out, fileName, MAX_META_STRING_BYTES);
            out.writeLong(fileSizeBytes);
            ByteCodec.writeBytes(out, signature, 0, signature.length, ProtocolConstants.ED25519_SIGNATURE_BYTES);
        });
    }

    public static FileReqPayload decodeAndVerifyFileReq(byte[] payload, IdentityVerifier verifier)
            throws IOException {
        Objects.requireNonNull(payload, "payload must not be null");
        Objects.requireNonNull(verifier, "verifier must not be null");

        try (DataInputStream in = new DataInputStream(new ByteArrayInputStream(payload))) {
            String transferId = ByteCodec.readString(in, MAX_META_STRING_BYTES);
            String senderUuid = ByteCodec.readString(in, MAX_META_STRING_BYTES);
            String senderName = ByteCodec.readString(in, MAX_META_STRING_BYTES);
            int senderTcpPort = in.readInt();
            int senderUdpPort = in.readInt();
            long nonce = in.readLong();
            byte[] publicKey = ByteCodec.readBytes(in, ProtocolConstants.MAX_PUBLIC_KEY_BYTES);
            String fileName = ByteCodec.readString(in, MAX_META_STRING_BYTES);
            long fileSizeBytes = in.readLong();
            byte[] signature = ByteCodec.readBytes(in, ProtocolConstants.ED25519_SIGNATURE_BYTES);

            if (fileSizeBytes < 0) {
                throw new ProtocolException("Negative fileSizeBytes in FILE_REQ: " + fileSizeBytes);
            }
            if (senderTcpPort < 1 || senderTcpPort > 65535) {
                throw new ProtocolException("Invalid senderTcpPort in FILE_REQ: " + senderTcpPort);
            }
            if (senderUdpPort < 0 || senderUdpPort > 65535) {
                throw new ProtocolException("Invalid senderUdpPort in FILE_REQ: " + senderUdpPort);
            }

            byte[] canonical = buildFileReqCanonical(
                    transferId, senderUuid, senderName, senderTcpPort, senderUdpPort,
                    nonce, publicKey, fileName, fileSizeBytes
            );
            verifier.verifyAndRecordNonce(senderUuid, publicKey, canonical, signature, nonce);

            return new FileReqPayload(
                    transferId, senderUuid, senderName, senderTcpPort, senderUdpPort,
                    nonce, publicKey, fileName, fileSizeBytes
            );
        }
    }

    public static byte[] encodeFileResponse(String transferId, boolean accepted, String reason) throws IOException {
        String safeReason = reason == null ? "" : reason;
        return ByteCodec.buildPayload(out -> {
            ByteCodec.writeString(out, transferId, MAX_META_STRING_BYTES);
            out.writeByte(accepted ? 1 : 0);
            ByteCodec.writeString(out, safeReason, MAX_META_STRING_BYTES);
        });
    }

    public static FileResponsePayload decodeFileResponse(byte[] payload) throws IOException {
        try (DataInputStream in = new DataInputStream(new ByteArrayInputStream(payload))) {
            String transferId = ByteCodec.readString(in, MAX_META_STRING_BYTES);
            byte acceptedByte = in.readByte();
            String reason = ByteCodec.readString(in, MAX_META_STRING_BYTES);
            return new FileResponsePayload(transferId, acceptedByte == 1, reason);
        }
    }

    public static byte[] encodeFileChunk(String transferId, int sequenceNumber, byte[] buffer, int dataLength)
            throws IOException {
        if (dataLength < 1 || dataLength > ProtocolConstants.FILE_CHUNK_SIZE) {
            throw new ProtocolException("Chunk length out of range [1, 65536]: " + dataLength);
        }
        return ByteCodec.buildPayload(out -> {
            ByteCodec.writeString(out, transferId, MAX_META_STRING_BYTES);
            out.writeInt(sequenceNumber);
            ByteCodec.writeBytes(out, buffer, 0, dataLength, ProtocolConstants.FILE_CHUNK_SIZE);
        });
    }

    public static FileChunkPayload decodeFileChunk(byte[] payload) throws IOException {
        try (DataInputStream in = new DataInputStream(new ByteArrayInputStream(payload))) {
            String transferId = ByteCodec.readString(in, MAX_META_STRING_BYTES);
            int seq = in.readInt();
            byte[] data = ByteCodec.readBytes(in, ProtocolConstants.FILE_CHUNK_SIZE);
            if (data.length == 0) {
                throw new ProtocolException("FILE_CHUNK must contain at least 1 byte");
            }
            return new FileChunkPayload(transferId, seq, data);
        }
    }

    public static byte[] encodeFileEnd(String transferId, String sha256Hex, long totalBytesSent) throws IOException {
        return ByteCodec.buildPayload(out -> {
            ByteCodec.writeString(out, transferId, MAX_META_STRING_BYTES);
            ByteCodec.writeString(out, sha256Hex, 128);
            out.writeLong(totalBytesSent);
        });
    }

    public static FileEndPayload decodeFileEnd(byte[] payload) throws IOException {
        try (DataInputStream in = new DataInputStream(new ByteArrayInputStream(payload))) {
            String transferId = ByteCodec.readString(in, MAX_META_STRING_BYTES);
            String sha256Hex = ByteCodec.readString(in, 128);
            long totalBytesSent = in.readLong();
            if (totalBytesSent < 0) {
                throw new ProtocolException("Negative totalBytesSent in FILE_END");
            }
            return new FileEndPayload(transferId, sha256Hex, totalBytesSent);
        }
    }

    public static byte[] encodeFileCancel(String transferId, String reason) throws IOException {
        String safeReason = reason == null ? "" : reason;
        return ByteCodec.buildPayload(out -> {
            ByteCodec.writeString(out, transferId, MAX_META_STRING_BYTES);
            ByteCodec.writeString(out, safeReason, MAX_META_STRING_BYTES);
        });
    }

    public static FileCancelPayload decodeFileCancel(byte[] payload) throws IOException {
        try (DataInputStream in = new DataInputStream(new ByteArrayInputStream(payload))) {
            String transferId = ByteCodec.readString(in, MAX_META_STRING_BYTES);
            String reason = ByteCodec.readString(in, MAX_META_STRING_BYTES);
            return new FileCancelPayload(transferId, reason);
        }
    }

    private static byte[] buildFileReqCanonical(
            String transferId,
            String senderUuid,
            String senderName,
            int senderTcpPort,
            int senderUdpPort,
            long nonce,
            byte[] publicKey,
            String fileName,
            long fileSizeBytes
    ) throws IOException {
        return ByteCodec.buildPayload(out -> {
            out.writeByte(TcpFrameType.FILE_REQ.getCode());
            ByteCodec.writeString(out, transferId, MAX_META_STRING_BYTES);
            ByteCodec.writeString(out, senderUuid, MAX_META_STRING_BYTES);
            ByteCodec.writeString(out, senderName, MAX_META_STRING_BYTES);
            out.writeInt(senderTcpPort);
            out.writeInt(senderUdpPort);
            out.writeLong(nonce);
            ByteCodec.writeBytes(out, publicKey, 0, publicKey.length, ProtocolConstants.MAX_PUBLIC_KEY_BYTES);
            ByteCodec.writeString(out, fileName, MAX_META_STRING_BYTES);
            out.writeLong(fileSizeBytes);
        });
    }
}
