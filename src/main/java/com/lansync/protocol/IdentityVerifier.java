package com.lansync.protocol;

import java.net.InetAddress;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.locks.ReentrantLock;

/**
 * Verifies peer cryptographic signatures, blocks replayed nonces using a per-peer
 * isolated anti-replay cache (preventing cross-peer cache eviction attacks), and
 * cross-checks sender identity against known peers in NeighborTable.
 */
public final class IdentityVerifier {

    public static final int DEFAULT_MAX_NONCES_PER_PEER = 256;
    public static final int DEFAULT_MAX_TRACKED_PEERS = 256;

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

    private final int maxNoncesPerPeer;
    private final int maxTrackedPeers;
    private final ReentrantLock cacheLock = new ReentrantLock();
    private final Map<String, Map<Long, Boolean>> seenNoncesByPeer;

    public IdentityVerifier() {
        this(DEFAULT_MAX_NONCES_PER_PEER, DEFAULT_MAX_TRACKED_PEERS);
    }

    public IdentityVerifier(int maxNoncesPerPeer) {
        this(maxNoncesPerPeer, DEFAULT_MAX_TRACKED_PEERS);
    }

    public IdentityVerifier(int maxNoncesPerPeer, int maxTrackedPeers) {
        if (maxNoncesPerPeer <= 0) {
            throw new IllegalArgumentException("maxNoncesPerPeer must be > 0");
        }
        if (maxTrackedPeers <= 0) {
            throw new IllegalArgumentException("maxTrackedPeers must be > 0");
        }
        this.maxNoncesPerPeer = maxNoncesPerPeer;
        this.maxTrackedPeers = maxTrackedPeers;
        // accessOrder = true keeps actively communicating peers resident against idle churn
        this.seenNoncesByPeer = new LinkedHashMap<>(64, 0.75f, true) {
            @Override
            protected boolean removeEldestEntry(Map.Entry<String, Map<Long, Boolean>> eldest) {
                return size() > IdentityVerifier.this.maxTrackedPeers;
            }
        };
    }

    /**
     * Validates self-certifying UUID binding, Ed25519 signature, and per-peer anti-replay nonce uniqueness.
     */
    public void verifyAndRecordNonce(
            String senderUuid,
            byte[] publicKeyEncoded,
            byte[] canonicalPayload,
            byte[] signatureBytes,
            long nonce
    ) throws ProtocolException {
        NodeIdentity.verifySignature(senderUuid, publicKeyEncoded, canonicalPayload, signatureBytes);

        cacheLock.lock();
        try {
            Map<Long, Boolean> peerNonces = seenNoncesByPeer.computeIfAbsent(senderUuid, k -> createPeerNonceMap());
            if (peerNonces.containsKey(nonce)) {
                throw new ProtocolException("Replayed nonce detected for peer " + senderUuid);
            }
            peerNonces.put(nonce, Boolean.TRUE);
        } finally {
            cacheLock.unlock();
        }
    }

    private Map<Long, Boolean> createPeerNonceMap() {
        int initialCap = Math.min(64, Math.max(16, maxNoncesPerPeer));
        return new LinkedHashMap<>(initialCap, 0.75f, false) {
            @Override
            protected boolean removeEldestEntry(Map.Entry<Long, Boolean> eldest) {
                return size() > IdentityVerifier.this.maxNoncesPerPeer;
            }
        };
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
