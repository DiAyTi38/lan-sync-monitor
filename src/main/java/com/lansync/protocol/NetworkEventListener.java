package com.lansync.protocol;

/**
 * Observer notified when network or transfer events occur.
 * Implementations updating Swing UI must dispatch onto the EDT via SwingUtilities.invokeLater.
 */
@FunctionalInterface
public interface NetworkEventListener {

    void onNetworkEvent(NetworkEvent event);
}
