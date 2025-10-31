package cybsec.aho;

import java.util.*;

/**
 * Aho-Corasick multi-pattern matcher.
 * Patterns are stored and the automaton built; search returns all matches with positions.
 */
public class AhoCorasick {
    private static class Node {
        Map<Character, Node> next = new HashMap<>();
        Node fail = null;
        List<Integer> outputs = new ArrayList<>();
    }

    private final Node root = new Node();
    private final List<String> patterns = new ArrayList<>();

    public void addPattern(String p) {
        Node cur = root;
        for (char c : p.toCharArray()) cur = cur.next.computeIfAbsent(c, k -> new Node());
        cur.outputs.add(patterns.size());
        patterns.add(p);
    }

    public void build() {
        Queue<Node> q = new LinkedList<>();
        for (Node child : root.next.values()) {
            child.fail = root;
            q.add(child);
        }
        while (!q.isEmpty()) {
            Node r = q.remove();
            for (Map.Entry<Character, Node> e : r.next.entrySet()) {
                char a = e.getKey();
                Node s = e.getValue();
                q.add(s);
                Node state = r.fail;
                while (state != null && !state.next.containsKey(a)) state = state.fail;
                s.fail = (state == null) ? root : state.next.get(a);
                s.outputs.addAll(s.fail.outputs);
            }
        }
    }

    public List<Match> search(String text) {
        List<Match> results = new ArrayList<>();
        Node state = root;
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            while (state != root && !state.next.containsKey(c)) state = state.fail;
            if (state.next.containsKey(c)) state = state.next.get(c);
            for (int patIndex : state.outputs) {
                String p = patterns.get(patIndex);
                results.add(new Match(p, i - p.length() + 1, i));
            }
        }
        return results;
    }

    public static class Match {
        public final String pattern;
        public final int start; // inclusive
        public final int end; // inclusive

        public Match(String pattern, int start, int end) {
            this.pattern = pattern; this.start = start; this.end = end;
        }

        @Override
        public String toString() { return String.format("Match('%s' @ %d-%d)", pattern, start, end); }
    }
}
