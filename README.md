# Cybersecurity Passcode Guessing Game (Java)

This small project demonstrates several data structures and algorithms useful in cybersecurity tools, packaged as a simple passcode-guessing demo.

Features
- Custom generic HashTable with chaining for O(1) average storage/retrieval (handles collisions via chaining and resizing).
- Prefix tree (Trie) for IP address whitelist/blacklist filtering.
- Aho-Corasick implementation for multi-pattern matching (intrusion signature scanning).
- Secure key-value storage using a linked list with AES encryption safeguards (values encrypted with a derived AES key).

How to compile (Windows PowerShell)

Navigate to the project root (the folder that contains `src`) and run:

```powershell
javac -d out -sourcepath src src/Main.java src/cybsec/tests/TestRunner.java
```

Run the demo:

```powershell
java -cp out Main
```

Or run the quick tests:

```powershell
java -cp out cybsec.tests.TestRunner
```

Notes
- Requires a standard Java SDK (8+). The demo uses built-in javax.crypto APIs.
- This project is educational — take care when adapting encryption code to production.
