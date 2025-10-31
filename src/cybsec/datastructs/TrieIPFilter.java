package cybsec.datastructs;

import java.util.HashMap;
import java.util.Map;

/**
 * Trie for IP address prefix matching. Supports whitelist and blacklist tries.
 * IPs are stored as dotted-decimal strings; insertion uses characters including '.' to support prefixes.
 */
public class TrieIPFilter {
    private static class Node {
        Map<Character, Node> next = new HashMap<>();
        boolean terminal = false;
    }

    private final Node root = new Node();

    public void insert(String ipOrPrefix) {
        Node cur = root;
        for (char c : ipOrPrefix.toCharArray()) {
            cur = cur.next.computeIfAbsent(c, k -> new Node());
        }
        cur.terminal = true;
    }

    public boolean matchesPrefix(String ip) {
        Node cur = root;
        for (char c : ip.toCharArray()) {
            if (cur.terminal) return true; // matched a stored prefix earlier
            cur = cur.next.get(c);
            if (cur == null) return false;
        }
        return cur != null && cur.terminal;
    }

    // Convenience static method to validate dotted IP structure (not strict)
    public static boolean looksLikeIP(String s) {
        return s != null && s.matches("[0-9.]+");
    }
}
