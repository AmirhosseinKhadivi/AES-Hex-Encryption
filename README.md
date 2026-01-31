# HexCipher 🔐

A cross-platform desktop tool for **encrypting and decrypting text** using modern symmetric cryptography, with full support for **Unicode (Persian / English)** and **HEX-only output** for maximum compatibility with restrictive systems.

---

## ✨ Features

- **AES-256-GCM** encryption (authenticated & secure)
- **Key-dependent byte permutation** (additional obfuscation layer)
- Full **Unicode support** (Persian, English, numbers, symbols)
- Output encoded as **HEX only** (`0–9`, `A–F`)
- Simple **GUI (Tkinter)**
- **Cross-platform shortcuts** (Ctrl / Cmd + A, C, V)
- No pop-ups for copy actions (status bar feedback)
- Designed to work with systems that **do not accept Base64 or special characters**

---

## 🔐 Cryptographic Design (High-level)
```
Encryption pipeline:
Plaintext (Unicode text)
↓ UTF-8 encoding
Bytes
↓ Key-dependent byte permutation
Permuted bytes
↓ AES-256-GCM encryption
Cipher bytes
↓ HEX encoding
HEX Ciphertext
```
Decryption reverses the process and verifies integrity using AES-GCM authentication.

