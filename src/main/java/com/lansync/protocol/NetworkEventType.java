package com.lansync.protocol;

/**
 * Categories of real-time network and application diagnostic events.
 */
public enum NetworkEventType {
    PEER_JOINED,
    PEER_UPDATED,
    PEER_TIMEOUT,
    PEER_BYE,
    PING_OK,
    PING_TIMEOUT,
    CLIPBOARD_SENT,
    CLIPBOARD_RECEIVED,
    CLIPBOARD_IGNORED,
    FILE_REQUESTED,
    FILE_ACCEPTED,
    FILE_REJECTED,
    FILE_HASH_OK,
    FILE_HASH_FAIL,
    FILE_CANCELLED,
    NETWORK_CONFIG,
    SECURITY_WARNING,
    ERROR
}
