# CipherDrop

![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![Platform](https://img.shields.io/badge/platform-Windows-lightgrey)

A lightweight drag-and-drop tool for file encryption, decryption, and best-effort secure deletion.

Built for simple, local, offline use with modern cryptographic primitives.

---

## ✨ Features

- Drag-and-drop files or folders onto the executable (Windows)
- AES-256-GCM authenticated encryption
- Memory-hard key derivation using scrypt
- Per-file random salt and nonce
- Bulk processing of files and directories
- Crypto-shred mode (encrypt → destroy key → delete all data)
- Best-effort secure deletion
- Atomic file writes (prevents corruption)
- Simple GUI (Tkinter)

---

## 🎯 Why CipherDrop?

CipherDrop is designed for users who want:

- A simple, local encryption tool
- No cloud dependency
- Batch file handling
- Transparent and predictable behavior

It prioritizes **practical privacy** without unnecessary complexity.

---

## 🚀 Usage

### Windows (Drag & Drop)

1. Build the executable:

```bash
pyinstaller --onefile --noconsole cipherdrop.py
