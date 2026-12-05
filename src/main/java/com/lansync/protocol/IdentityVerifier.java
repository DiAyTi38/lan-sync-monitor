package com.lansync.protocol;

import java.net.InetAddress;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.locks.ReentrantLock;

/**
 * Verifies peer cryptographic signatures, blocks replayed nonces, and cross-checks
 * sender identity against known peers in NeighborTable.
 */
public final class IdentityVerifier {

    public enum TrustLevel {
        VERIFIED,
        NEW_PEER,
        IP_MISMATCH,
        NAME_IMPERSONATION
    }

    public record VerificationAssessment(TrustLevel trustLevel, String warningMessage) {
        public boolean hasWarning() {
            return trustLevel == TrustLevel.IP_MISMATCH || trustLevel == TrustLevel.NAME_IMPERSONATION;
        }
    }

    private final int maxCacheSize;
    private final ReentrantLock cacheLock = new ReentrantLock();
    private final Map<String, Boolean> seenNonces;

    public IdentityVerifier() {
        this(ProtocolConstants.NONCE_CACHE_MAX_SIZE);
    }

    public IdentityVerifier(int maxCacheSize) {
        if (maxCacheSize <= 0) {
            throw new IllegalArgumentException("maxCacheSize must be > 0");
        }
        this.maxCacheSize = maxCacheSize;
        this.seenNonces = new LinkedHashMap<>(128, 0.75f, false) {
            @Override
            protected boolean removeEldestEntry(Map.Entry<String, Boolean> eldest) {
                return size() > IdentityVerifier.this.maxCacheSize;
            }
        };
    }

    /**
     * Validates self-certifying UUID binding, Ed25519 signature, and anti-replay nonce uniqueness.
     */
    public void verifyAndRecordNonce(
            String senderUuid,
            byte[] publicKeyEncoded,
            byte[] canonicalPayload,
            byte[] signatureBytes,
            long nonce
    ) throws ProtocolException {
        NodeIdentity.verifySignature(senderUuid, publicKeyEncoded, canonicalPayload, signatureBytes);

        String cacheKey = senderUuid + ":" + nonce;
        cacheLock.lock();
        try {
            if (seenNonces.containsKey(cacheKey)) {
                throw new ProtocolException("Replayed nonce detected for peer " + senderUuid);
            }
            seenNonces.put(cacheKey, Boolean.TRUE);
        } finally {
            cacheLock.unlock();
        }
    }

    /**
     * Cross-checks a cryptographically valid sender against the current NeighborTable snapshot.
     */
    public VerificationAssessment assessSender(
            String senderUuid,
            String senderName,
            InetAddress remoteAddress,
            Collection<PeerInfo> knownPeers
    ) {
        Objects.requireNonNull(senderUuid, "senderUuid must not be null");
        Objects.requireNonNull(senderName, "senderName must not be null");
        Objects.requireNonNull(remoteAddress, "remoteAddress must not be null");

        if (knownPeers == null || knownPeers.isEmpty()) {
            return new VerificationAssessment(TrustLevel.NEW_PEER, null);
        }

        PeerInfo matchedByUuid = null;
        PeerInfo matchedByName = null;
        for (PeerInfo peer : knownPeers) {
            if (peer.nodeUuid().equals(senderUuid)) {
                matchedByUuid = peer;
                break;
            }
            if (peer.hostname().equalsIgnoreCase(senderName)) {
                matchedByName = peer;
            }
        }

        if (matchedByUuid != null) {
            if (!matchedByUuid.address().equals(remoteAddress)) {
                return new VerificationAssessment(
                        TrustLevel.IP_MISMATCH,
                        "Peer " + senderName + " (" + matchedByUuid.shortUuid()
                                + ") expected at " + matchedByUuid.address().getHostAddress()
                                + " but connected from " + remoteAddress.getHostAddress()
                );
            }
            return new VerificationAssessment(TrustLevel.VERIFIED, null);
        }

        if (matchedByName != null) {
            return new VerificationAssessment(
                    TrustLevel.NAME_IMPERSONATION,
                    "New peer at " + remoteAddress.getHostAddress() + " uses duplicate display name '"
                            + senderName + "' (existing peer UUID: " + matchedByName.shortUuid() + ")"
            );
        }

        return new VerificationAssessment(TrustLevel.NEW_PEER, null);
    }
}
