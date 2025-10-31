package cybsec.tests;

import cybsec.datastructs.HashTable;
import cybsec.datastructs.TrieIPFilter;
import cybsec.aho.AhoCorasick;
import cybsec.crypto.SecureKVStore;

import java.util.List;

public class TestRunner {
    public static void main(String[] args) throws Exception {
        System.out.println("Running quick tests...");

        HashTable<String, String> ht = new HashTable<>();
        ht.put("k1", "v1");
        ht.put("k2", "v2");
        assert "v1".equals(ht.get("k1"));
        assert "v2".equals(ht.get("k2"));
        ht.remove("k2");
        assert ht.get("k2") == null;
        System.out.println("HashTable tests passed");

        TrieIPFilter trie = new TrieIPFilter();
        trie.insert("10.0.");
        assert trie.matchesPrefix("10.0.1.5");
        assert !trie.matchesPrefix("192.168.0.1");
        System.out.println("TrieIPFilter tests passed");

        AhoCorasick ac = new AhoCorasick();
        ac.addPattern("abc");
        ac.addPattern("bc");
        ac.build();
        List<AhoCorasick.Match> m = ac.search("zabcx");
        assert m.size() >= 1;
        System.out.println("Aho-Corasick tests passed");

        byte[] salt = "testsalt123456789".getBytes("UTF-8");
        SecureKVStore kv = new SecureKVStore("tpass", salt);
        kv.put("a", "hello");
        assert "hello".equals(kv.get("a"));
        kv.remove("a");
        assert kv.get("a") == null;
        System.out.println("SecureKVStore tests passed");

        System.out.println("All quick tests passed.");
    }
}
