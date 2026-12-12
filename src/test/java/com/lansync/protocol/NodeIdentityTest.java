package com.lansync.protocol;

import org.junit.jupiter.api.Test;

import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class NodeIdentityTest {

    @Test
    void generatesDistinctSelfCertifyingIdentities() {
        NodeIdentity nodeA = NodeIdentity.generate("Node-A", "macOS");
        NodeIdentity nodeB = NodeIdentity.generate("Node-B", "macOS");

        assertNotEquals(nodeA.nodeUuid(), nodeB.nodeUuid());
        assertEquals(nodeA.nodeUuid(), NodeIdentity.deriveNodeUuid(nodeA.publicKeyEncoded()));
        assertEquals(nodeB.nodeUuid(), NodeIdentity.deriveNodeUuid(nodeB.publicKeyEncoded()));
    }

    @Test
    void verifiesValidSignatureAndRejectsSpoofingTamperingAndReplay() throws Exception {
        NodeIdentity alice = NodeIdentity.generate("Alice", "macOS");
        NodeIdentity mallory = NodeIdentity.generate("Mallory", "Linux");
        IdentityVerifier verifier = new IdentityVerifier(16);

        byte[] canonical = "CLIPBOARD|hello-world".getBytes(StandardCharsets.UTF_8);
        long nonce = alice.nextNonce();
        byte[] sig = alice.sign(canonical);

        // Valid signature passes
        verifier.verifyAndRecordNonce(alice.nodeUuid(), alice.publicKeyEncoded(), canonical, sig, nonce);

        // Replay of exact same (uuid, nonce) is blocked
        assertThrows(ProtocolException.class, () ->
                verifier.verifyAndRecordNonce(alice.nodeUuid(), alice.publicKeyEncoded(), canonical, sig, nonce));

        // Tampered payload fails Ed25519 verification
        byte[] tampered = "CLIPBOARD|evil-payload".getBytes(StandardCharsets.UTF_8);
        assertThrows(ProtocolException.class, () ->
                verifier.verifyAndRecordNonce(
                        alice.nodeUuid(), alice.publicKeyEncoded(), tampered, sig, alice.nextNonce()
                ));

        // Mallory signs with her own key but claims Alice's UUID -> self-certifying check fails
        byte[] mallorySig = mallory.sign(canonical);
        assertThrows(ProtocolException.class, () ->
                verifier.verifyAndRecordNonce(
                        alice.nodeUuid(), mallory.publicKeyEncoded(), canonical, mallorySig, mallory.nextNonce()
                ));
    }

    @Test
    void detectsIpMismatchAndDisplayNameImpersonation() throws Exception {
        NodeIdentity alice = NodeIdentity.generate("Alice-Mac", "macOS");
        NodeIdentity imposter = NodeIdentity.generate("Alice-Mac", "Windows");
        IdentityVerifier verifier = new IdentityVerifier();

        InetAddress ip1 = InetAddress.getByName("192.168.1.10");
        InetAddress ip2 = InetAddress.getByName("192.168.1.99");

        PeerInfo alicePeer = new PeerInfo(
                alice.nodeUuid(), "Alice-Mac", "macOS", ip1, 5001, 5002,
                PresenceStatus.AVAILABLE, System.nanoTime(), false, -1, 0, alice.publicKeyBase64()
        );

        var ok = verifier.assessSender(alice.nodeUuid(), "Alice-Mac", ip1, List.of(alicePeer));
        assertEquals(IdentityVerifier.TrustLevel.VERIFIED, ok.trustLevel());
        assertFalse(ok.hasWarning());

        var ipMismatch = verifier.assessSender(alice.nodeUuid(), "Alice-Mac", ip2, List.of(alicePeer));
        assertEquals(IdentityVerifier.TrustLevel.IP_MISMATCH, ipMismatch.trustLevel());
        assertTrue(ipMismatch.hasWarning());

        var nameSpoof = verifier.assessSender(imposter.nodeUuid(), "Alice-Mac", ip2, List.of(alicePeer));
        assertEquals(IdentityVerifier.TrustLevel.NAME_IMPERSONATION, nameSpoof.trustLevel());
        assertTrue(nameSpoof.hasWarning());

        var newPeer = verifier.assessSender(imposter.nodeUuid(), "Bob-PC", ip2, List.of(alicePeer));
        assertEquals(IdentityVerifier.TrustLevel.NEW_PEER, newPeer.trustLevel());
        assertFalse(newPeer.hasWarning());
    }

    @Test
    void perPeerNonceCachePreventsCrossPeerEvictionReplay() throws Exception {
        NodeIdentity alice = NodeIdentity.generate("Alice", "macOS");
        NodeIdentity mallory = NodeIdentity.generate("Mallory", "Linux");
        IdentityVerifier verifier = new IdentityVerifier(8, 16);

        byte[] alicePayload = "CLIPBOARD|alice-secret".getBytes(StandardCharsets.UTF_8);
        long aliceNonce = alice.nextNonce();
        byte[] aliceSig = alice.sign(alicePayload);
        verifier.verifyAndRecordNonce(alice.nodeUuid(), alice.publicKeyEncoded(), alicePayload, aliceSig, aliceNonce);

        // Mallory floods far more than maxNoncesPerPeer valid signed messages
        byte[] malloryPayload = "BEACON|flood".getBytes(StandardCharsets.UTF_8);
        for (int i = 0; i < 100; i++) {
            long n = mallory.nextNonce();
            byte[] sig = mallory.sign(malloryPayload);
            verifier.verifyAndRecordNonce(mallory.nodeUuid(), mallory.publicKeyEncoded(), malloryPayload, sig, n);
        }

        // Alice's original nonce must still be cached and rejected on replay
        assertThrows(ProtocolException.class, () ->
                verifier.verifyAndRecordNonce(alice.nodeUuid(), alice.publicKeyEncoded(), alicePayload, aliceSig, aliceNonce));
    }
}
