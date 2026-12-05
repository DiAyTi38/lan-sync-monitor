package com.lansync.protocol;

/**
 * User presence status advertised in UDP Beacons.
 */
public enum PresenceStatus {
    AVAILABLE((byte) 0x00, "Available"),
    BUSY((byte) 0x01, "Busy"),
    DO_NOT_DISTURB((byte) 0x02, "Do Not Disturb");

    private final byte code;
    private final String displayName;

    PresenceStatus(byte code, String displayName) {
        this.code = code;
        this.displayName = displayName;
    }

    public byte getCode() {
        return code;
    }

    public String getDisplayName() {
        return displayName;
    }

    public static PresenceStatus fromCode(byte code) throws ProtocolException {
        for (PresenceStatus status : values()) {
            if (status.code == code) {
                return status;
            }
        }
        throw new ProtocolException("Unknown PresenceStatus code: 0x" + String.format("%02X", code));
    }
}
