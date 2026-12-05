package com.lansync.transport;

import com.lansync.protocol.PacketFrame;

import java.io.IOException;

/**
 * Handles an incoming TCP connection dispatched by PacketRouter based on its initial frame.
 */
@FunctionalInterface
public interface TcpFrameHandler {

    void handle(TcpConnection connection, PacketFrame initialFrame) throws IOException;
}
