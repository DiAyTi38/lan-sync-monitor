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
 * Encodes and decodes signed CLIPBOARD_SYNC (0x01) TCP frame payloads per LANP v1.
 */
public final class ClipboardCodec {

    private static final int MAX_META_STRING_BYTES = 1024;

    private ClipboardCodec() {
    }

    public record ClipboardPayload(
            String senderUuid,
            String senderName,
            int senderTcpPort,
            int senderUdpPort,
            long nonce,
            byte[] senderPublicKey,
            String textContent
    ) {
    }

    public static byte[] encode(
            NodeIdentity identity,
            int senderTcpPort,
            int senderUdpPort,
            String textContent
    ) throws IOException {
        Objects.requireNonNull(identity, "identity must not be null");
        Objects.requireNonNull(textContent, "textContent must not be null");

        int textUtf8Bytes = textContent.getBytes(java.nio.charset.StandardCharsets.UTF_8).length;
        if (textUtf8Bytes > ProtocolConstants.MAX_FRAME_SIZE) {
            throw new ClipboardAccessException(
                    "Clipboard text (" + textUtf8Bytes + " UTF-8 bytes) exceeds MAX_FRAME_SIZE ("
                            + ProtocolConstants.MAX_FRAME_SIZE + " bytes / 1 MiB). Sync rejected."
            );
        }

        long nonce = identity.nextNonce();
        byte[] publicKey = identity.publicKeyEncoded();
        byte[] canonical = buildCanonical(
                identity.nodeUuid(),
                identity.hostname(),
                senderTcpPort,
                senderUdpPort,
                nonce,
                publicKey,
                textContent
        );
        byte[] signature = identity.sign(canonical);

        byte[] framePayload = ByteCodec.buildPayload(out -> {
            ByteCodec.writeString(out, identity.nodeUuid(), MAX_META_STRING_BYTES);
            ByteCodec.writeString(out, identity.hostname(), MAX_META_STRING_BYTES);
            out.writeInt(senderTcpPort);
            out.writeInt(senderUdpPort);
            out.writeLong(nonce);
            ByteCodec.writeBytes(out, publicKey, 0, publicKey.length, ProtocolConstants.MAX_PUBLIC_KEY_BYTES);
            ByteCodec.writeString(out, textContent, ProtocolConstants.MAX_FRAME_SIZE);
            ByteCodec.writeBytes(out, signature, 0, signature.length, ProtocolConstants.ED25519_SIGNATURE_BYTES);
        });

        if (framePayload.length > ProtocolConstants.MAX_FRAME_SIZE) {
            throw new ClipboardAccessException(
                    "Clipboard payload (" + framePayload.length + " bytes) exceeds MAX_FRAME_SIZE ("
                            + ProtocolConstants.MAX_FRAME_SIZE + " bytes / 1 MiB). Sync rejected."
            );
        }
        return framePayload;
    }

    public static ClipboardPayload decodeAndVerify(byte[] payload, IdentityVerifier verifier) throws IOException {
        Objects.requireNonNull(payload, "payload must not be null");
        Objects.requireNonNull(verifier, "verifier must not be null");

        try (DataInputStream in = new DataInputStream(new ByteArrayInputStream(payload))) {
            String senderUuid = ByteCodec.readString(in, MAX_META_STRING_BYTES);
            String senderName = ByteCodec.readString(in, MAX_META_STRING_BYTES);
            int senderTcpPort = in.readInt();
            int senderUdpPort = in.readInt();
            long nonce = in.readLong();
            byte[] publicKey = ByteCodec.readBytes(in, ProtocolConstants.MAX_PUBLIC_KEY_BYTES);
            String textContent = ByteCodec.readString(in, ProtocolConstants.MAX_FRAME_SIZE);
            byte[] signature = ByteCodec.readBytes(in, ProtocolConstants.ED25519_SIGNATURE_BYTES);

            if (senderTcpPort < 1 || senderTcpPort > 65535) {
                throw new ProtocolException("Invalid senderTcpPort in CLIPBOARD_SYNC: " + senderTcpPort);
            }
            if (senderUdpPort < 0 || senderUdpPort > 65535) {
                throw new ProtocolException("Invalid senderUdpPort in CLIPBOARD_SYNC: " + senderUdpPort);
            }

            byte[] canonical = buildCanonical(
                    senderUuid, senderName, senderTcpPort, senderUdpPort, nonce, publicKey, textContent
            );
            verifier.verifyAndRecordNonce(senderUuid, publicKey, canonical, signature, nonce);

            return new ClipboardPayload(
                    senderUuid, senderName, senderTcpPort, senderUdpPort, nonce, publicKey, textContent
            );
        }
    }

    private static byte[] buildCanonical(
            String senderUuid,
            String senderName,
            int senderTcpPort,
            int senderUdpPort,
            long nonce,
            byte[] publicKey,
            String textContent
    ) throws IOException {
        return ByteCodec.buildPayload(out -> {
            out.writeByte(TcpFrameType.CLIPBOARD_SYNC.getCode());
            ByteCodec.writeString(out, senderUuid, MAX_META_STRING_BYTES);
            ByteCodec.writeString(out, senderName, MAX_META_STRING_BYTES);
            out.writeInt(senderTcpPort);
            out.writeInt(senderUdpPort);
            out.writeLong(nonce);
            ByteCodec.writeBytes(out, publicKey, 0, publicKey.length, ProtocolConstants.MAX_PUBLIC_KEY_BYTES);
            ByteCodec.writeString(out, textContent, ProtocolConstants.MAX_FRAME_SIZE);
        });
    }
}
