package cybsec.crypto;

import javax.crypto.Cipher;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.SecureRandom;
import java.util.Base64;

/**
 * Simple secure key-value store backed by a linked list. Values are encrypted with AES-128-CBC
 * using a key derived from a passphrase (PBKDF2). Stored format: base64(iv|ciphertext).
 * This is an educational implementation.
 */
public class SecureKVStore {
    private static class Node {
        final String key;
        String encryptedValue; // base64(iv + ciphertext)
        Node next;
        Node(String k, String v) { key = k; encryptedValue = v; }
    }

    private Node head = null;
    private final SecretKeySpec aesKey;
    private final SecureRandom rng = new SecureRandom();

    public SecureKVStore(String passphrase, byte[] salt) throws Exception {
        // Derive 128-bit AES key using PBKDF2
        PBEKeySpec spec = new PBEKeySpec(passphrase.toCharArray(), salt, 10000, 128);
        SecretKeyFactory f = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
        byte[] keyBytes = f.generateSecret(spec).getEncoded();
        aesKey = new SecretKeySpec(keyBytes, "AES");
    }

    public void put(String key, String plaintext) throws Exception {
        byte[] iv = new byte[16]; rng.nextBytes(iv);
        Cipher c = Cipher.getInstance("AES/CBC/PKCS5Padding");
        c.init(Cipher.ENCRYPT_MODE, aesKey, new IvParameterSpec(iv));
        byte[] ct = c.doFinal(plaintext.getBytes("UTF-8"));
        byte[] combined = new byte[iv.length + ct.length];
        System.arraycopy(iv, 0, combined, 0, iv.length);
        System.arraycopy(ct, 0, combined, iv.length, ct.length);
        String stored = Base64.getEncoder().encodeToString(combined);
        // insert/update head-linked list
        Node cur = head;
        while (cur != null) {
            if (cur.key.equals(key)) { cur.encryptedValue = stored; return; }
            cur = cur.next;
        }
        Node n = new Node(key, stored); n.next = head; head = n;
    }

    public String get(String key) throws Exception {
        Node cur = head;
        while (cur != null) {
            if (cur.key.equals(key)) {
                byte[] combined = Base64.getDecoder().decode(cur.encryptedValue);
                byte[] iv = new byte[16];
                System.arraycopy(combined, 0, iv, 0, 16);
                byte[] ct = new byte[combined.length - 16];
                System.arraycopy(combined, 16, ct, 0, ct.length);
                Cipher c = Cipher.getInstance("AES/CBC/PKCS5Padding");
                c.init(Cipher.DECRYPT_MODE, aesKey, new IvParameterSpec(iv));
                byte[] pt = c.doFinal(ct);
                return new String(pt, "UTF-8");
            }
            cur = cur.next;
        }
        return null;
    }

    public boolean remove(String key) {
        Node cur = head, prev = null;
        while (cur != null) {
            if (cur.key.equals(key)) {
                if (prev == null) head = cur.next; else prev.next = cur.next;
                return true;
            }
            prev = cur; cur = cur.next;
        }
        return false;
    }
}
