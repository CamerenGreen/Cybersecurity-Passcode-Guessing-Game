package cybsec.net;

import cybsec.aho.AhoCorasick;
import cybsec.datastructs.HashTable;
import cybsec.datastructs.TrieCIDRFilter;
import cybsec.crypto.SecureKVStore;

import java.util.Random;
import java.util.UUID;

/**
 * Lightweight network traffic simulator that generates random IPv4 clients, some of which fall
 * into blacklisted CIDR ranges and/or send malicious payloads detected by Aho-Corasick.
 */
public class NetworkSimulator {
    private final TrieCIDRFilter blacklist;
    private final AhoCorasick ac;
    private final HashTable<String,String> passTable;
    private final SecureKVStore kv;
    private final Random rng = new Random();

    public NetworkSimulator(TrieCIDRFilter blacklist, AhoCorasick ac, HashTable<String,String> passTable, SecureKVStore kv) {
        this.blacklist = blacklist;
        this.ac = ac;
        this.passTable = passTable;
        this.kv = kv;
    }

    private String randomIPv4() {
        // create a variety of private/public addresses; sometimes return in private ranges
        int a = rng.nextInt(256);
        int b = rng.nextInt(256);
        int c = rng.nextInt(256);
        int d = rng.nextInt(256);
        return String.format("%d.%d.%d.%d", a, b, c, d);
    }

    private String randomPayload(boolean malicious) {
        if (malicious) {
            String[] mal = {"DROP TABLE", "<script>", "malware", "UNION SELECT"};
            return mal[rng.nextInt(mal.length)];
        }
        // benign payloads
        String[] benign = {"hello", "ping", "GET /index.html", "user-agent: demo"};
        return benign[rng.nextInt(benign.length)];
    }

    /**
     * Run a small demo simulation of N clients.
     */
    public void runDemo(int iterations) throws Exception {
        int blocked = 0, detected = 0, success = 0, attempts = 0;
        String[] guesses = {"alpha", "bravo", "secret123", "wrong"};

        for (int i = 0; i < iterations; i++) {
            String ip = randomIPv4();
            boolean mal = rng.nextDouble() < 0.15; // 15% malicious payloads
            String payload = randomPayload(mal);

            System.out.println("Client #" + (i+1) + " from " + ip + " payload='" + payload + "'");

            if (blacklist.matches(ip)) {
                System.out.println("  -> blocked by CIDR blacklist");
                blocked++;
                kv.put("last_blocked", ip);
                continue;
            }

            // scan payload
            var matches = ac.search(payload.toUpperCase());
            if (!matches.isEmpty()) {
                System.out.println("  -> intrusion detected: " + matches);
                detected++;
                kv.put("last_intrusion", matches.toString());
                continue;
            }

            // simulate a passcode guess from the client
            String guess = guesses[rng.nextInt(guesses.length)];
            attempts++;
            String stored = passTable.get(guess);
            if (stored != null) {
                System.out.println("  -> successful login (guess='" + guess + "')");
                success++;
                kv.put("last_success", guess);
            } else {
                System.out.println("  -> failed passcode (guess='" + guess + "')");
            }
        }

        // summary
        kv.put("sim_attempts", Integer.toString(attempts));
        kv.put("sim_blocked", Integer.toString(blocked));
        kv.put("sim_detected", Integer.toString(detected));
        kv.put("sim_success", Integer.toString(success));

        System.out.println("\nSimulation finished: attempts=" + attempts + " blocked=" + blocked + " detected=" + detected + " success=" + success);
    }
}
