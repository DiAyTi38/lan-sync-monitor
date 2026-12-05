package com.lansync.protocol;

/**
 * Opcodes for binary TCP frames.
 */
public enum TcpFrameType {
    CLIPBOARD_SYNC((byte) 0x01),
    FILE_REQ((byte) 0x02),
    FILE_RESPONSE((byte) 0x03),
    FILE_CHUNK((byte) 0x04),
    FILE_END((byte) 0x05),
    FILE_CANCEL((byte) 0x06);

    private final byte code;

    TcpFrameType(byte code) {
        this.code = code;
    }

    public byte getCode() {
        return code;
    }

    public static TcpFrameType fromCode(byte code) throws ProtocolException {
        for (TcpFrameType type : values()) {
            if (type.code == code) {
                return type;
            }
        }
        throw new ProtocolException("Unknown TCP frame type: 0x" + String.format("%02X", code));
    }
}
