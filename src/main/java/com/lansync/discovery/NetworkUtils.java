package com.lansync.discovery;

import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InterfaceAddress;
import java.net.NetworkInterface;
import java.net.SocketException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Discovers real LAN IPv4 network interfaces while filtering out virtual/tunnel adapters.
 */
public final class NetworkUtils {

    private static final List<String> VIRTUAL_KEYWORDS = List.of(
            "docker", "veth", "vmware", "vmnet", "virtual", "vbox",
            "hyper-v", "tun", "tap", "utun", "awdl", "llw",
            "bridge", "tailscale", "zerotier", "wireguard", "wg", "hamachi"
    );

    private NetworkUtils() {
    }

    /**
     * Lists active IPv4 LAN interfaces (excluding virtual adapters and loopback).
     * Falls back to including loopback if no real LAN interface is currently up.
     */
    public static List<NetworkInterfaceOption> listLanInterfaces() throws SocketException {
        return listInterfaces(false, true);
    }

    /**
     * Lists active IPv4 interfaces.
     *
     * @param includeVirtual  include adapters matching known virtual/VPN keywords
     * @param includeLoopback include loopback interface (e.g. lo0) when requested or as fallback
     */
    public static List<NetworkInterfaceOption> listInterfaces(boolean includeVirtual, boolean includeLoopback)
            throws SocketException {
        List<NetworkInterfaceOption> lanResults = new ArrayList<>();
        List<NetworkInterfaceOption> loopbackResults = new ArrayList<>();

        for (NetworkInterface nif : Collections.list(NetworkInterface.getNetworkInterfaces())) {
            if (!nif.isUp()) {
                continue;
            }
            boolean isLoopback = nif.isLoopback();
            if (isLoopback && !includeLoopback) {
                continue;
            }
            if (!isLoopback && nif.isPointToPoint()) {
                continue;
            }
            if (!isLoopback && !includeVirtual && isVirtualInterface(nif)) {
                continue;
            }

            for (InterfaceAddress ifAddr : nif.getInterfaceAddresses()) {
                InetAddress addr = ifAddr.getAddress();
                if (!(addr instanceof Inet4Address)) {
                    continue;
                }
                if (!isLoopback && addr.isLinkLocalAddress()) {
                    continue;
                }
                InetAddress broadcast = resolveBroadcast(ifAddr, isLoopback);
                NetworkInterfaceOption option = new NetworkInterfaceOption(
                        nif.getName(),
                        nif.getDisplayName(),
                        addr,
                        broadcast,
                        nif,
                        isLoopback
                );
                if (isLoopback) {
                    loopbackResults.add(option);
                } else {
                    lanResults.add(option);
                }
            }
        }

        lanResults.sort(Comparator
                .comparing((NetworkInterfaceOption opt) -> isLikelyPreferredLan(opt) ? 0 : 1)
                .thenComparing(NetworkInterfaceOption::name));

        List<NetworkInterfaceOption> combined = new ArrayList<>(lanResults);
        if (includeLoopback) {
            combined.addAll(loopbackResults);
        }
        return combined;
    }

    /**
     * Picks the best default interface: first real LAN IPv4 interface, or loopback if offline.
     */
    public static NetworkInterfaceOption selectDefaultInterface() throws SocketException {
        List<NetworkInterfaceOption> options = listLanInterfaces();
        if (options.isEmpty()) {
            throw new SocketException("No active IPv4 network interface available");
        }
        return options.get(0);
    }

    /**
     * Returns all IPv4 addresses currently assigned to this host (including loopback 127.0.0.1),
     * used to filter out peers running on the same physical machine when desired.
     */
    public static Set<InetAddress> getAllLocalIpv4Addresses() {
        Set<InetAddress> addresses = new HashSet<>();
        addresses.add(InetAddress.getLoopbackAddress());
        try {
            for (NetworkInterface nif : Collections.list(NetworkInterface.getNetworkInterfaces())) {
                for (InterfaceAddress ifAddr : nif.getInterfaceAddresses()) {
                    InetAddress addr = ifAddr.getAddress();
                    if (addr instanceof Inet4Address) {
                        addresses.add(addr);
                    }
                }
            }
        } catch (SocketException ignored) {
            // Best-effort local address enumeration
        }
        return Collections.unmodifiableSet(addresses);
    }

    static boolean isVirtualInterface(NetworkInterface nif) {
        String name = nif.getName() == null ? "" : nif.getName().toLowerCase(Locale.ROOT);
        String display = nif.getDisplayName() == null ? "" : nif.getDisplayName().toLowerCase(Locale.ROOT);
        for (String kw : VIRTUAL_KEYWORDS) {
            if (name.contains(kw) || display.contains(kw)) {
                return true;
            }
        }
        return false;
    }

    private static boolean isLikelyPreferredLan(NetworkInterfaceOption opt) {
        String n = opt.name().toLowerCase(Locale.ROOT);
        return n.startsWith("en") || n.startsWith("eth") || n.startsWith("wlan") || n.startsWith("wi");
    }

    private static InetAddress resolveBroadcast(InterfaceAddress ifAddr, boolean loopback) {
        InetAddress broadcast = ifAddr.getBroadcast();
        if (broadcast != null) {
            return broadcast;
        }
        if (loopback) {
            return ifAddr.getAddress();
        }
        try {
            return InetAddress.getByName("255.255.255.255");
        } catch (Exception e) {
            return ifAddr.getAddress();
        }
    }
}
