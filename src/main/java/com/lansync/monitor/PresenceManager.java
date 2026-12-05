package com.lansync.monitor;

import com.lansync.protocol.NetworkEvent;
import com.lansync.protocol.NetworkEventListener;
import com.lansync.protocol.NetworkEventType;
import com.lansync.protocol.PresenceStatus;

import java.util.Objects;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;

/**
 * Manages the local user's PresenceStatus and triggers immediate discovery broadcasts on change.
 */
public final class PresenceManager {

    private final AtomicReference<PresenceStatus> currentStatus = new AtomicReference<>(PresenceStatus.AVAILABLE);
    private final CopyOnWriteArrayList<Consumer<PresenceStatus>> statusListeners = new CopyOnWriteArrayList<>();
    private final NetworkEventListener eventListener;
    private volatile Runnable immediateBeaconTrigger;

    public PresenceManager(NetworkEventListener eventListener) {
        this.eventListener = eventListener;
    }

    public void setImmediateBeaconTrigger(Runnable trigger) {
        this.immediateBeaconTrigger = trigger;
    }

    public PresenceStatus getStatus() {
        return currentStatus.get();
    }

    public void setStatus(PresenceStatus newStatus) {
        Objects.requireNonNull(newStatus, "newStatus must not be null");
        PresenceStatus previous = currentStatus.getAndSet(newStatus);
        if (previous == newStatus) {
            return;
        }
        Runnable trigger = this.immediateBeaconTrigger;
        if (trigger != null) {
            trigger.run();
        }
        for (Consumer<PresenceStatus> listener : statusListeners) {
            listener.accept(newStatus);
        }
        if (eventListener != null) {
            eventListener.onNetworkEvent(NetworkEvent.now(
                    NetworkEventType.NETWORK_CONFIG,
                    "PresenceManager",
                    "Local presence changed: " + previous.getDisplayName() + " -> " + newStatus.getDisplayName()
            ));
        }
    }

    public void addListener(Consumer<PresenceStatus> listener) {
        Objects.requireNonNull(listener, "listener must not be null");
        statusListeners.addIfAbsent(listener);
    }

    public void removeListener(Consumer<PresenceStatus> listener) {
        statusListeners.remove(listener);
    }

    public boolean shouldAutoOverwriteClipboard() {
        return currentStatus.get() != PresenceStatus.DO_NOT_DISTURB;
    }

    public boolean shouldAutoRejectFileRequest() {
        return currentStatus.get() == PresenceStatus.DO_NOT_DISTURB;
    }
}
