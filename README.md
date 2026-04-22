# CipherDrop

A simple drag-and-drop encryption, decryption, and best-effort secure deletion app with bulk file handling.

## Features

* Drag-and-drop files or folders onto the executable
* AES-GCM authenticated encryption
* Scrypt-based key derivation
* File decryption with password verification
* Bulk processing of multiple files
* Best-effort secure deletion
* Crypto-shred mode (encrypt with random key, destroy key, delete both plaintext and ciphertext)
* Atomic output writes using temporary files
* Simple desktop GUI built with Tkinter

---

## Why CipherDrop?

CipherDrop is designed for people who want a lightweight local tool for protecting files without command-line complexity.

It focuses on:

* Simplicity
* Offline use
* Batch file handling
* Practical privacy
* Transparent behavior

---

## How It Works

## Encrypt

* Select **Encrypt**
* Enter and confirm a password
* Files are encrypted and saved with the `.enc` extension
* Original files are removed using best-effort deletion

## Decrypt

* Select **Decrypt**
* Enter your password
* Files are restored to their original names
* Encrypted files are removed using best-effort deletion

## Erase (Crypto-Shred)

* Each file is encrypted using a random one-time key
* The key is never stored
* The original file is deleted
* The temporary ciphertext is also deleted

If remnants remain on storage media, they should be unrecoverable ciphertext.

---

## Security Notes

CipherDrop uses modern authenticated encryption:

* AES-GCM for confidentiality + integrity
* Scrypt for password-based key derivation
* Random salts and nonces per file

### Important Limitation

Best-effort deletion cannot guarantee physical erasure on all devices.

Modern SSDs, wear leveling, journaling filesystems, snapshots, backups, cloud sync, and system caches may preserve traces beyond the control of normal software.

For highest assurance:

* Use full-disk encryption
* Keep backups under your control
* Securely erase entire drives when retiring hardware

---

## File Format

Encrypted files use a custom container format including:

* Header
* Versioning
* Salt
* Nonce
* Original filename metadata
* Ciphertext
* Authentication tag

---

## Requirements

* Python 3.10+
* `cryptography`

Install dependency:

```bash
pip install cryptography
```

---

## Running from Source

```bash
python cipherdrop.py <file_or_folder>
```

Or drag and drop files/folders onto the executable.

---

## Warning

If you forget your password, encrypted files cannot be recovered.

Use carefully and test with non-critical files first.

---

## License

MIT License
