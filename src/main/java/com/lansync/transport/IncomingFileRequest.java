package com.lansync.transport;

import com.lansync.protocol.IdentityVerifier;

import java.net.InetAddress;

/**
 * Metadata presented to the receiver when deciding whether to Accept or Reject an incoming file.
 */
public record IncomingFileRequest(
        String transferId,
        String senderUuid,
        String senderName,
        int senderTcpPort,
        int senderUdpPort,
        InetAddress remoteAddress,
        String sanitizedFileName,
        long fileSizeBytes,
        IdentityVerifier.VerificationAssessment assessment
) {

    public String senderShortUuid() {
        return senderUuid.length() >= 8 ? senderUuid.substring(0, 8) : senderUuid;
    }
}
