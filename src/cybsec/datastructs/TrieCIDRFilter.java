package cybsec.datastructs;

import java.util.Objects;

/**
 * CIDR-aware IPv4 prefix trie. Supports insertion of CIDR prefixes like "192.168.1.0/24"
 * and matching of IPv4 addresses.
 */
public class TrieCIDRFilter {
    private static class Node {
        Node[] next = new Node[2];
        boolean terminal = false;
    }

    private final Node root = new Node();

    /**
     * Insert a CIDR prefix (e.g. "10.0.0.0/8" or "192.168.1.0/24").
     */
    public void insert(String cidr) {
        Objects.requireNonNull(cidr);
        String[] parts = cidr.split("/");
        if (parts.length != 2) throw new IllegalArgumentException("Invalid CIDR: " + cidr);
        int ip = parseIPv4(parts[0]);
        int prefixLen = Integer.parseInt(parts[1]);
        if (prefixLen < 0 || prefixLen > 32) throw new IllegalArgumentException("Invalid prefix length: " + prefixLen);

        Node cur = root;
        for (int i = 31; i >= 32 - prefixLen; i--) {
            int bit = (ip >>> i) & 1;
            if (cur.next[bit] == null) cur.next[bit] = new Node();
            cur = cur.next[bit];
        }
        cur.terminal = true;
    }

    /**
     * Returns true if the given IPv4 address matches any inserted CIDR prefix.
     */
    public boolean matches(String ipStr) {
        int ip = parseIPv4(ipStr);
        Node cur = root;
        for (int i = 31; i >= 0; i--) {
            if (cur == null) return false;
            if (cur.terminal) return true; // matched a stored prefix earlier
            int bit = (ip >>> i) & 1;
            cur = cur.next[bit];
        }
        return cur != null && cur.terminal;
    }

    /**
     * Parse dotted-decimal IPv4 into a 32-bit int (network-order in Java int).
     */
    public static int parseIPv4(String s) {
        if (s == null) throw new IllegalArgumentException("IP is null");
        String[] parts = s.trim().split("\\.");
        if (parts.length != 4) throw new IllegalArgumentException("Invalid IPv4: " + s);
        int ip = 0;
        for (int i = 0; i < 4; i++) {
            int octet = Integer.parseInt(parts[i]);
            if (octet < 0 || octet > 255) throw new IllegalArgumentException("Invalid IPv4 octet: " + parts[i]);
            ip = (ip << 8) | (octet & 0xFF);
        }
        return ip;
    }
}
