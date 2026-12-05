package com.lansync.transport;

import java.net.InetAddress;

/**
 * Optional callback invoked when a cryptographically verified TCP frame reveals
 * a sender's listening TCP/UDP ports and public key for reverse reachability.
 */
@FunctionalInterface
public interface PeerLearnedCallback {

    void onVerifiedPeerSeen(
            String senderUuid,
            String senderName,
            InetAddress remoteAddress,
            int senderTcpPort,
            int senderUdpPort,
            byte[] publicKeyEncoded
    );
}
