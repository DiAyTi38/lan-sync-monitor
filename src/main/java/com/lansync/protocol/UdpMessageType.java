package com.lansync.protocol;

/**
 * Opcodes for UDP datagrams (discovery &amp; latency probing).
 */
public enum UdpMessageType {
    BEACON((byte) 0x01),
    BYE((byte) 0x02),
    PING((byte) 0x10),
    PONG((byte) 0x11);

    private final byte code;

    UdpMessageType(byte code) {
        this.code = code;
    }

    public byte getCode() {
        return code;
    }

    public static UdpMessageType fromCode(byte code) throws ProtocolException {
        for (UdpMessageType type : values()) {
            if (type.code == code) {
                return type;
            }
        }
        throw new ProtocolException("Unknown UDP message type: 0x" + String.format("%02X", code));
    }
}
