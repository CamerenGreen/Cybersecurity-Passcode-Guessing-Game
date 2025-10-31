package cybsec.datastructs;

import java.util.LinkedList;
import java.util.Objects;

/**
 * Simple generic hash table with chaining. Average O(1) put/get/remove.
 * Collisions are resolved by chaining (linked lists). Resizes when load factor exceeded.
 */
public class HashTable<K, V> {
    private static final int DEFAULT_CAPACITY = 16;
    private static final float LOAD_FACTOR = 0.75f;

    private LinkedList<Node<K, V>>[] buckets;
    private int size = 0;

    @SuppressWarnings("unchecked")
    public HashTable() {
        buckets = (LinkedList<Node<K, V>>[]) new LinkedList[DEFAULT_CAPACITY];
    }

    private static class Node<K, V> {
        final K key;
        V value;

        Node(K k, V v) { key = k; value = v; }
    }

    private int indexFor(Object key, int length) {
        return (key == null) ? 0 : (Objects.hashCode(key) & 0x7fffffff) % length;
    }

    public synchronized void put(K key, V value) {
        if (size + 1 > buckets.length * LOAD_FACTOR) {
            resize(buckets.length * 2);
        }
        int idx = indexFor(key, buckets.length);
        if (buckets[idx] == null) buckets[idx] = new LinkedList<>();

        for (Node<K, V> n : buckets[idx]) {
            if (Objects.equals(n.key, key)) {
                n.value = value;
                return;
            }
        }
        buckets[idx].add(new Node<>(key, value));
        size++;
    }

    public synchronized V get(K key) {
        int idx = indexFor(key, buckets.length);
        LinkedList<Node<K, V>> list = buckets[idx];
        if (list == null) return null;
        for (Node<K, V> n : list) if (Objects.equals(n.key, key)) return n.value;
        return null;
    }

    public synchronized V remove(K key) {
        int idx = indexFor(key, buckets.length);
        LinkedList<Node<K, V>> list = buckets[idx];
        if (list == null) return null;
        for (Node<K, V> n : list) {
            if (Objects.equals(n.key, key)) {
                V val = n.value;
                list.remove(n);
                size--;
                return val;
            }
        }
        return null;
    }

    public int size() { return size; }

    @SuppressWarnings("unchecked")
    private synchronized void resize(int newCapacity) {
        LinkedList<Node<K, V>>[] old = buckets;
        buckets = (LinkedList<Node<K, V>>[]) new LinkedList[newCapacity];
        size = 0;
        for (LinkedList<Node<K, V>> list : old) {
            if (list == null) continue;
            for (Node<K, V> n : list) put(n.key, n.value);
        }
    }
}
