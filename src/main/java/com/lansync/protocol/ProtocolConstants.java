package com.lansync.protocol;

/**
 * Shared protocol constants for LAN Sync &amp; Monitor (LANP v1).
 */
public final class ProtocolConstants {

    private ProtocolConstants() {
    }

    /** Fixed 4-byte Magic Header: ASCII "LANP" (0x4C414E50). */
    public static final int MAGIC_HEADER = 0x4C414E50;

    /** Current wire protocol version for both UDP datagrams and TCP frames. */
    public static final byte PROTOCOL_VERSION = 0x01;

    /** Maximum X.509 encoded Ed25519 public key length in bytes. */
    public static final int MAX_PUBLIC_KEY_BYTES = 128;

    /** Fixed Ed25519 signature length in bytes. */
    public static final int ED25519_SIGNATURE_BYTES = 64;

    /** Maximum number of recent nonces retained per peer/globally for anti-replay checks. */
    public static final int NONCE_CACHE_MAX_SIZE = 4_096;

    /** Default UDP multicast group for peer discovery (non-SSDP). */
    public static final String MULTICAST_GROUP = "239.10.20.30";

    /** Default UDP discovery port. */
    public static final int DISCOVERY_PORT = 8888;

    /** Beacon broadcast interval in milliseconds (2 seconds). */
    public static final long BEACON_INTERVAL_MS = 2_000L;

    /** Neighbor TTL in nanoseconds (6 seconds). */
    public static final long NEIGHBOR_TTL_NANOS = 6_000_000_000L;

    /** Neighbor cleanup sweep interval in milliseconds (1 second). */
    public static final long CLEANUP_INTERVAL_MS = 1_000L;

    /** Maximum allowed TCP frame payload size (1 MiB) to prevent OOM attacks/corruption. */
    public static final int MAX_FRAME_SIZE = 1_048_576;

    /** Maximum allowed UTF-8 byte length for a single string field inside a frame. */
    public static final int MAX_STRING_BYTES = MAX_FRAME_SIZE;

    /** Maximum file chunk raw payload size (64 KiB). */
    public static final int FILE_CHUNK_SIZE = 65_536;

    /** Initial TCP socket read timeout for reading the first frame header (20 seconds). */
    public static final int TCP_INITIAL_SO_TIMEOUT_MS = 20_000;

    /** Extended TCP socket read timeout while waiting for user Accept/Reject or streaming (90 seconds). */
    public static final int TCP_TRANSFER_SO_TIMEOUT_MS = 90_000;

    /** TCP connect timeout in milliseconds. */
    public static final int TCP_CONNECT_TIMEOUT_MS = 5_000;

    /** Default UDP PING timeout in milliseconds. */
    public static final int PING_TIMEOUT_MS = 2_000;

    /** Maximum UDP datagram buffer size. */
    public static final int MAX_UDP_PACKET_SIZE = 4_096;
}
