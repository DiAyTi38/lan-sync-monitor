package com.lansync.transport;

import java.util.List;
import java.util.Objects;

/**
 * Security risk evaluation for an incoming file based on its raw and sanitized filename.
 */
public record FileRiskAssessment(
        RiskLevel riskLevel,
        String extension,
        boolean doubleExtension,
        boolean bidiSpoofDetected,
        boolean hiddenWhitespaceTrick,
        boolean inSafeAllowlist,
        List<String> warnings
) {

    public enum RiskLevel {
        LOW("Low Risk (Standard File)"),
        MEDIUM("Medium Risk (Archive / Macro / Web)"),
        HIGH("HIGH RISK (Executable / Script / Spoofed Name)");

        private final String label;

        RiskLevel(String label) {
            this.label = label;
        }

        public String getLabel() {
            return label;
        }
    }

    public FileRiskAssessment {
        Objects.requireNonNull(riskLevel, "riskLevel must not be null");
        extension = extension == null ? "" : extension;
        warnings = warnings == null ? List.of() : List.copyOf(warnings);
    }

    public boolean isHighRisk() {
        return riskLevel == RiskLevel.HIGH;
    }

    public boolean hasWarnings() {
        return !warnings.isEmpty();
    }

    public boolean isSpoofingAttempt() {
        return bidiSpoofDetected || doubleExtension || hiddenWhitespaceTrick;
    }

    public String summaryText() {
        if (warnings.isEmpty()) {
            return riskLevel.getLabel();
        }
        return String.join("; ", warnings);
    }
}
