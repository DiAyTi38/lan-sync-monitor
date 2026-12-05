package com.lansync.protocol;

import java.util.List;

/**
 * Listener notified when the active LAN peer table changes.
 */
public interface PeerTableListener {

    void onPeerAdded(PeerInfo peer);

    void onPeerUpdated(PeerInfo peer);

    void onPeerRemoved(PeerInfo peer, String reason);

    default void onPeerListChanged(List<PeerInfo> snapshot) {
    }
}
