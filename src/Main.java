import cybsec.datastructs.HashTable;
import cybsec.datastructs.TrieIPFilter;
import cybsec.aho.AhoCorasick;
import cybsec.crypto.SecureKVStore;

import java.io.Console;
import java.util.List;

/**
 * Simple console passcode guessing demo that ties together the data structures.
 */
public class Main {
    public static void main(String[] args) throws Exception {
        System.out.println("Cybersecurity Passcode Guessing Demo");

        // 1) HashTable stores allowed passcodes (for demo we store plaintext passcodes)
        HashTable<String, String> passTable = new HashTable<>();
        passTable.put("alpha", "alpha-pass");
        passTable.put("bravo", "bravo-pass");
        passTable.put("secret123", "top-secret");

    // 2) IP Trie: block an IP prefix (legacy string trie kept for simple prefix matching)
    cybsec.datastructs.TrieIPFilter legacyBlacklist = new cybsec.datastructs.TrieIPFilter();
    legacyBlacklist.insert("192.168.1."); // block that /24 prefix

    // 2b) CIDR-aware blacklist (preferred)
    cybsec.datastructs.TrieCIDRFilter cidrBlacklist = new cybsec.datastructs.TrieCIDRFilter();
    cidrBlacklist.insert("10.0.0.0/8");
    cidrBlacklist.insert("192.168.1.0/24");

        // 3) Aho-Corasick: patterns to catch malicious payload fragments
        AhoCorasick ac = new AhoCorasick();
        ac.addPattern("DROP TABLE");
        ac.addPattern("<script>");
        ac.addPattern("malware");
        ac.build();

    // 4) SecureKVStore for statistics
    byte[] salt = "somesalt12345678".getBytes("UTF-8");
    SecureKVStore kv = new SecureKVStore("demo-passphrase", salt);
        kv.put("attempts", "0");

        Console console = System.console();
        java.io.BufferedReader reader = new java.io.BufferedReader(new java.io.InputStreamReader(System.in));

        // If launched with argument "simulate", run the network simulator demo and exit
        if (args.length > 0 && "simulate".equalsIgnoreCase(args[0])) {
            cybsec.net.NetworkSimulator sim = new cybsec.net.NetworkSimulator(cidrBlacklist, ac, passTable, kv);
            sim.runDemo(30);
            System.out.println("Encrypted stats: attempts=" + kv.get("sim_attempts") + ", blocked=" + kv.get("sim_blocked") + ", detected=" + kv.get("sim_detected") + ", success=" + kv.get("sim_success"));
            return;
        }

        while (true) {
            System.out.println("\nEnter simulated client IP (or 'exit'):");
            String ip = reader.readLine();
            if (ip == null || ip.equalsIgnoreCase("exit")) break;
            if (TrieIPFilter.looksLikeIP(ip) && legacyBlacklist.matchesPrefix(ip)) {
                System.out.println("IP blocked by legacy string-trie blacklist: " + ip);
                continue;
            }

            System.out.println("Enter passcode guess:");
            String guess = reader.readLine();
            if (guess == null) break;

            // scan guess for malicious patterns
            List<AhoCorasick.Match> matches = ac.search(guess.toUpperCase());
            if (!matches.isEmpty()) {
                System.out.println("Intrusion patterns detected: " + matches);
                // store a note
                kv.put("last_intrusion", matches.toString());
                continue;
            }

            String stored = passTable.get(guess);
            if (stored != null) {
                System.out.println("Correct passcode! Value: " + stored);
                kv.put("last_success", guess);
                break;
            } else {
                System.out.println("Incorrect. Try again.");
                String attempts = kv.get("attempts");
                int a = Integer.parseInt(attempts == null ? "0" : attempts);
                a++;
                kv.put("attempts", Integer.toString(a));
            }
        }

        System.out.println("Demo finished. Encrypted stats: attempts=" + kv.get("attempts") + ", last_success=" + kv.get("last_success"));
    }
}
