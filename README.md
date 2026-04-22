# CipherDrop

A lightweight, offline desktop tool for AES-GCM file encryption, decryption, and cryptographic erasure — with drag-and-drop simplicity and bulk file support.

---

## Overview

CipherDrop is a single-file Python application that brings strong, authenticated encryption to everyday use without requiring a terminal or technical background. Drop files or folders onto the executable, choose an action, and CipherDrop handles the rest — including cleaning up originals after processing.

It was built around three core values: **correctness** (modern authenticated cryptography, no shortcuts), **transparency** (honest about what secure deletion can and cannot do on modern hardware), and **simplicity** (no accounts, no cloud, no configuration files).

---

## Features

- **Drag-and-drop interface** — drop files or entire folder trees onto the compiled executable
- **Bulk processing** — encrypts, decrypts, or erases every file in a directory tree in one pass
- **AES-256-GCM encryption** — authenticated encryption with associated data (AEAD); any tampering or wrong password is detected before decryption produces output
- **Scrypt key derivation** — memory-hard KDF (n=2¹⁵, r=8, p=1, ~32 MiB work factor) resists brute-force and GPU attacks
- **Per-file random salt and nonce** — no two files share key material, even when encrypted with the same password
- **Versioned, self-describing file format** — encrypted files carry a structured header with all parameters needed for decryption; no external metadata required
- **Atomic output writes** — output is written to a `.tmp` file and renamed only after `fsync`, preventing partial or corrupt output if interrupted
- **Original filename preservation** — the original filename is stored inside the encrypted container and restored on decryption
- **Overwrite protection** — prompts before overwriting any existing output file
- **Restrictive output permissions** — output files are created with mode `0o600` (owner read/write only) on POSIX systems
- **Best-effort secure deletion** — originals are overwritten with random bytes, fsynced, truncated, and unlinked after processing
- **Crypto-shred mode** — encrypts each file with a randomly generated key that is never stored, then destroys both the plaintext and the ciphertext; any remnants on storage media are unrecoverable ciphertext
- **Cancellable operations** — a Cancel button signals a threading event; all crypto loops check it between chunks
- **Real-time progress UI** — per-file progress bar and scrolling log built with Tkinter; switches between indeterminate and determinate mode as file sizes become known
- **Threaded worker** — all I/O and cryptography run on a background thread; the UI remains responsive throughout

---

## Security Design

### Encryption

Files are encrypted with **AES-256-GCM** using the Python `cryptography` library (OpenSSL backend). GCM provides both confidentiality and integrity — a wrong password or any modification to the ciphertext causes decryption to fail with an authentication error before any plaintext is written.

### Key Derivation

Passwords are stretched with **Scrypt** (RFC 7914). Parameters are tuned to require approximately 32 MiB of memory per derivation attempt, making offline dictionary attacks significantly more expensive than with PBKDF2 or bcrypt.

### File Format (v1)

```
[3B  magic "ED2"]
[1B  version = 1]
[16B salt]
[12B nonce]
[2B  original filename length, big-endian]
[N B original filename (UTF-8)]
[... AES-GCM ciphertext ...]
[16B GCM authentication tag]
```

The entire header (magic through filename) is used as **Additional Authenticated Data (AAD)** in GCM. This means the header itself is authenticated — an attacker cannot alter the version, salt, nonce, or embedded filename without causing decryption to fail.

The file format is versioned and includes a backward-compatibility path for legacy files.

### Streaming I/O

Files are processed in 4 MiB chunks. There is no requirement to load an entire file into memory, making CipherDrop suitable for large files.

### Secure Deletion — Honest Limitations

CipherDrop's best-effort deletion overwrites file contents with `os.urandom()` data, calls `fsync`, truncates to zero, and unlinks. This is meaningful on traditional HDDs with direct file-to-sector mappings.

**On modern storage, this cannot be guaranteed:**
- SSDs use wear leveling and may write overwrite data to new sectors, leaving originals intact
- Copy-on-write filesystems (APFS, Btrfs, ZFS snapshots) preserve old blocks by design
- Journaling filesystems may log file contents before the overwrite completes
- Cloud sync services, OS caches, and backups may have already copied the file

**Crypto-shred mode** is the recommended answer to this limitation. By encrypting with a random key that is immediately discarded, any remnants left by the storage layer are ciphertext that cannot be decrypted by anyone.

For the highest assurance, full-disk encryption should be considered the foundation, with CipherDrop providing an additional layer for specific files in transit or at rest.

---

## Usage

### Running from Source

```bash
pip install cryptography
python cipherdrop.py <file_or_folder> [more files or folders ...]
```

### Compiled Executable

Download the compiled release for your platform from the [Releases](../../releases) page. Drag one or more files or folders onto the executable. A menu will appear with three options:

**Encrypt**
- Enter and confirm a password
- Each file is encrypted to `<filename>.enc`
- The original is securely deleted (best-effort)

**Decrypt**
- Enter the password used during encryption
- Each `.enc` file is decrypted and restored to its original filename
- The encrypted file is securely deleted (best-effort)

**Erase (Crypto-Shred)**
- No password required
- Each file is encrypted with a random, unrecorded key
- Both the original and the temporary ciphertext are destroyed
- Any remnants on disk are undecryptable

### Folder Processing

Entire directory trees are supported. CipherDrop walks subdirectories recursively, processing every regular file. After an Erase operation, emptied directories are removed.

---

## Building from Source

CipherDrop is distributed as a compiled executable using [PyInstaller](https://pyinstaller.org/). The source file and requirements are available for review; compilation bundles the Python interpreter and all dependencies into a single standalone executable.

### Requirements

- Python 3.10+
- `cryptography==44.0.0`
- `pyinstaller==6.13.0` (build only)

### Install Dependencies

```bash
pip install -r requirements.txt
```

### Compile

**Windows:**
```bash
pyinstaller --onefile --windowed --name CipherDrop cipherdrop.py
```

**macOS:**
```bash
pyinstaller --onefile --windowed --name CipherDrop cipherdrop.py
```

**Linux:**
```bash
pyinstaller --onefile --name CipherDrop cipherdrop.py
```

The compiled executable will appear in the `dist/` directory. On Windows and macOS, files and folders can be dragged directly onto the `.exe` or app bundle. On Linux, pass paths as command-line arguments or configure a file manager association.

Pre-compiled releases are planned for Windows, macOS, and Linux and will be made available on the Releases page.

---

## Dependencies

| Package | Version | Purpose |
|---|---|---|
| `cryptography` | 44.0.0 | AES-GCM encryption, Scrypt KDF (OpenSSL backend) |
| `pyinstaller` | 6.13.0 | Build-time: compiling to standalone executable |

The standard library covers all UI (`tkinter`, `tkinter.ttk`) and supporting logic (`os`, `threading`, `queue`, `secrets`, `struct`, `stat`).

---

## Warnings

- **There is no password recovery.** If you forget your password, encrypted files cannot be recovered by anyone. Test with non-critical files before relying on CipherDrop for important data.
- **Secure deletion has hardware limits.** See the [Secure Deletion section](#secure-deletion--honest-limitations) above. On SSDs, prefer crypto-shred mode.
- **The compiled executable bundles a Python interpreter.** Verify the source before compiling, or verify the checksum of a downloaded release.

---

## License

MIT License

---

## Acknowledgments

Built with the [cryptography](https://cryptography.io/) library, which provides the OpenSSL-backed AES-GCM and Scrypt primitives. UI built with the Python standard library's Tkinter.
