package com.lansync.protocol;

import java.io.IOException;

/**
 * Thrown when an incoming UDP or TCP packet violates the LANP wire protocol specification.
 */
public class ProtocolException extends IOException {

    public ProtocolException(String message) {
        super(message);
    }

    public ProtocolException(String message, Throwable cause) {
        super(message, cause);
    }
}
