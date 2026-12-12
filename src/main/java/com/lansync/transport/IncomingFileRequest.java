package com.lansync.transport;

import com.lansync.protocol.IdentityVerifier;

import java.net.InetAddress;
import java.util.Objects;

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
        IdentityVerifier.VerificationAssessment assessment,
        FileRiskAssessment riskAssessment,
        FileReceivePolicy activePolicy
) {

    public IncomingFileRequest {
        riskAssessment = riskAssessment == null
                ? FileSafety.assessFileNameRisk(sanitizedFileName, sanitizedFileName)
                : riskAssessment;
        activePolicy = activePolicy == null ? FileReceivePolicy.WARN_AND_QUARANTINE : activePolicy;
    }

    public IncomingFileRequest(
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
        this(
                transferId,
                senderUuid,
                senderName,
                senderTcpPort,
                senderUdpPort,
                remoteAddress,
                sanitizedFileName,
                fileSizeBytes,
                assessment,
                FileSafety.assessFileNameRisk(sanitizedFileName, sanitizedFileName),
                FileReceivePolicy.WARN_AND_QUARANTINE
        );
    }

    public String senderShortUuid() {
        return senderUuid.length() >= 8 ? senderUuid.substring(0, 8) : senderUuid;
    }

    public boolean willQuarantineOnAccept() {
        return activePolicy == FileReceivePolicy.WARN_AND_QUARANTINE && riskAssessment.isHighRisk();
    }

    public boolean requiresElevatedConfirmation() {
        return riskAssessment.isHighRisk()
                || riskAssessment.isSpoofingAttempt()
                || (assessment != null && assessment.hasWarning());
    }
}
