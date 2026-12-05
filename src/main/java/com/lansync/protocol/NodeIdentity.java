package com.lansync.protocol;

import java.net.InetAddress;
import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.Objects;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Cryptographic node identity backed by an ephemeral Ed25519 keypair.
 * The nodeUuid is self-certifying: derived deterministically from SHA-256(publicKey).
 */
public final class NodeIdentity {

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private final String nodeUuid;
    private final String hostname;
    private final String osName;
    private final PrivateKey privateKey;
    private final byte[] publicKeyEncoded;
    private final String publicKeyBase64;
    private final AtomicLong nonceCounter;

    private NodeIdentity(String hostname, String osName, KeyPair keyPair) {
        this.hostname = Objects.requireNonNull(hostname, "hostname must not be null");
        this.osName = Objects.requireNonNull(osName, "osName must not be null");
        Objects.requireNonNull(keyPair, "keyPair must not be null");
        this.privateKey = keyPair.getPrivate();
        this.publicKeyEncoded = keyPair.getPublic().getEncoded();
        this.publicKeyBase64 = Base64.getEncoder().encodeToString(this.publicKeyEncoded);
        this.nodeUuid = deriveNodeUuid(this.publicKeyEncoded);
        this.nonceCounter = new AtomicLong(SECURE_RANDOM.nextLong());
    }

    public static NodeIdentity generate() {
        String host = resolveLocalHostname();
        String os = System.getProperty("os.name", "Unknown");
        return generate(host, os);
    }

    public static NodeIdentity generate(String hostname, String osName) {
        try {
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("Ed25519");
            KeyPair keyPair = kpg.generateKeyPair();
            return new NodeIdentity(hostname, osName, keyPair);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("Ed25519 is not available on this JVM", e);
        }
    }

    public String nodeUuid() {
        return nodeUuid;
    }

    public String shortUuid() {
        return nodeUuid.substring(0, 8);
    }

    public String hostname() {
        return hostname;
    }

    public String osName() {
        return osName;
    }

    public byte[] publicKeyEncoded() {
        return publicKeyEncoded.clone();
    }

    public String publicKeyBase64() {
        return publicKeyBase64;
    }

    public long nextNonce() {
        long counter = nonceCounter.incrementAndGet();
        long salt = SECURE_RANDOM.nextInt() & 0xFFFFFFFFL;
        return (counter ^ (salt << 32));
    }

    public byte[] sign(byte[] canonicalPayload) {
        Objects.requireNonNull(canonicalPayload, "canonicalPayload must not be null");
        try {
            Signature sig = Signature.getInstance("Ed25519");
            sig.initSign(privateKey);
            sig.update(canonicalPayload);
            return sig.sign();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Failed to sign payload with Ed25519", e);
        }
    }

    /**
     * Derives a deterministic UUID string from an X.509-encoded public key.
     */
    public static String deriveNodeUuid(byte[] publicKeyEncoded) {
        if (publicKeyEncoded == null || publicKeyEncoded.length == 0) {
            throw new IllegalArgumentException("publicKeyEncoded must not be empty");
        }
        try {
            byte[] hash = MessageDigest.getInstance("SHA-256").digest(publicKeyEncoded);
            ByteBuffer bb = ByteBuffer.wrap(hash);
            long msb = bb.getLong();
            long lsb = bb.getLong();
            // Set UUID version 4 / IETF variant bits for standard UUID formatting.
            msb = (msb & ~0x0000F000L) | 0x00004000L;
            lsb = (lsb & ~(0xC000000000000000L)) | 0x8000000000000000L;
            return new UUID(msb, lsb).toString();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    /**
     * Verifies both the self-certifying UUID binding and the Ed25519 signature.
     */
    public static void verifySignature(
            String claimedUuid,
            byte[] publicKeyEncoded,
            byte[] canonicalPayload,
            byte[] signatureBytes
    ) throws ProtocolException {
        if (claimedUuid == null || claimedUuid.isBlank()) {
            throw new ProtocolException("Missing senderUuid");
        }
        if (publicKeyEncoded == null || publicKeyEncoded.length == 0
                || publicKeyEncoded.length > ProtocolConstants.MAX_PUBLIC_KEY_BYTES) {
            throw new ProtocolException("Invalid sender public key length");
        }
        if (signatureBytes == null || signatureBytes.length != ProtocolConstants.ED25519_SIGNATURE_BYTES) {
            throw new ProtocolException("Invalid Ed25519 signature length");
        }

        String expectedUuid = deriveNodeUuid(publicKeyEncoded);
        if (!expectedUuid.equals(claimedUuid)) {
            throw new ProtocolException(
                    "Self-certifying UUID mismatch: claimed=" + claimedUuid + ", derived=" + expectedUuid
            );
        }

        try {
            KeyFactory kf = KeyFactory.getInstance("Ed25519");
            PublicKey publicKey = kf.generatePublic(new X509EncodedKeySpec(publicKeyEncoded));
            Signature verifier = Signature.getInstance("Ed25519");
            verifier.initVerify(publicKey);
            verifier.update(canonicalPayload);
            if (!verifier.verify(signatureBytes)) {
                throw new ProtocolException("Ed25519 signature verification failed for " + claimedUuid);
            }
        } catch (ProtocolException e) {
            throw e;
        } catch (GeneralSecurityException e) {
            throw new ProtocolException("Malformed Ed25519 key or signature: " + e.getMessage(), e);
        }
    }

    private static String resolveLocalHostname() {
        try {
            String host = InetAddress.getLocalHost().getHostName();
            if (host != null && !host.isBlank()) {
                return host;
            }
        } catch (Exception ignored) {
            // Fall through to environment variable / default
        }
        String envHost = System.getenv("HOSTNAME");
        if (envHost != null && !envHost.isBlank()) {
            return envHost;
        }
        return "lan-node";
    }
}
