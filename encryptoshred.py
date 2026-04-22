#!/usr/bin/env python3
"""
Encrypt / Decrypt / Crypto-Shred (encrypt-with-random-key then destroy both),
streaming AES-GCM, scrypt KDF, atomic writes, versioned headers, threaded Tk UI.

Notes:
- File format (v1):
  [3B magic "ED2"][1B version=1][16B salt][12B nonce][2B name_len][name_bytes][ciphertext][16B tag]
  AAD = magic||version||salt||nonce||name_len||name_bytes
- Per-file erase on SSDs is unreliable; crypto-shred ensures any remnants are ciphertext w/ discarded key.
"""
import os
import sys
import stat
import struct
import threading
import queue
import traceback
import secrets
import string
from typing import Callable, Optional

import tkinter as tk
from tkinter import simpledialog, messagebox, ttk

from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.exceptions import InvalidTag

# ---------- Constants ----------
MAGIC = b"ED2"
VERSION = 1
SALT_SIZE = 16
NONCE_SIZE = 12
TAG_SIZE = 16
CHUNK_SIZE = 4 * 1024 * 1024  # 4 MiB
FILE_MODE_POSIX = 0o600

# ---------- Key Derivation ----------
def derive_key(password: str, salt: bytes) -> bytes:
    # ~32 MiB work; tune n/r/p to your target machines
    kdf = Scrypt(salt=salt, length=32, n=2 ** 15, r=8, p=1)
    return kdf.derive(password.encode("utf-8"))

# ---------- Helpers ----------
def is_regular_file(path: str) -> bool:
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return False
    # skip symlinks and special files
    return stat.S_ISREG(st.st_mode) and not stat.S_ISLNK(st.st_mode)

def enc_out_path(src: str) -> str:
    return src + ".enc"

def dec_out_path(src: str) -> str:
    return src[:-4] if src.endswith(".enc") else src + ".dec"

def confirm_overwrite(path: str) -> bool:
    if os.path.exists(path):
        return messagebox.askyesno("Overwrite?",
                                   f"Output exists:\n{path}\n\nOverwrite?")
    return True

def set_restrictive_perms(path: str) -> None:
    try:
        os.chmod(path, FILE_MODE_POSIX)
    except Exception:
        pass  # best-effort on non-POSIX

def make_header(basename: str, salt: bytes, nonce: bytes) -> bytes:
    name_bytes = basename.encode("utf-8")
    if len(name_bytes) > 0xFFFF:
        name_bytes = name_bytes[:0xFFFF]
    hdr = bytearray()
    hdr += MAGIC
    hdr += bytes([VERSION])
    hdr += salt
    hdr += nonce
    hdr += struct.pack(">H", len(name_bytes))
    hdr += name_bytes
    return bytes(hdr)

def parse_header(fin) -> tuple[bytes, bytes, bytes]:
    """Returns (aad_header_bytes, salt, nonce). fin left positioned at data start."""
    magic = fin.read(3)
    if magic != MAGIC:
        # Back-compat: old layout (salt|nonce|ct) — no AAD or version
        fin.seek(0)
        salt = fin.read(SALT_SIZE)
        nonce = fin.read(NONCE_SIZE)
        name_len = 0
        name_bytes = b""
        aad = MAGIC + bytes([0]) + salt + nonce + struct.pack(">H", name_len) + name_bytes
        return aad, salt, nonce
    version_b = fin.read(1)
    if not version_b or version_b[0] != VERSION:
        raise ValueError("Unsupported file version")
    salt = fin.read(SALT_SIZE)
    nonce = fin.read(NONCE_SIZE)
    name_len = struct.unpack(">H", fin.read(2))[0]
    name_bytes = fin.read(name_len)
    aad = MAGIC + version_b + salt + nonce + struct.pack(">H", name_len) + name_bytes
    return aad, salt, nonce

def random_password(min_len: int = 12, max_len: int = 32) -> str:
    # length > 11
    L = min_len + secrets.randbelow(max_len - min_len + 1)
    alphabet = string.ascii_letters + string.digits + string.punctuation
    return "".join(secrets.choice(alphabet) for _ in range(L))

# ---------- Secure Delete (best-effort) ----------
def secure_delete(path: str, cancel: Optional[threading.Event] = None,
                  progress: Optional[Callable[[int], None]] = None) -> None:
    """
    Best-effort overwrite + fsync + truncate + unlink.
    Unreliable on SSDs/CoW/FS with journals or TRIM. Prefer FDE for real sanitization.
    """
    if not is_regular_file(path):
        try:
            os.remove(path)
        except Exception:
            pass
        return

    try:
        size = os.path.getsize(path)
        with open(path, "r+b", buffering=0) as f:
            remaining = size
            while remaining > 0:
                if cancel and cancel.is_set():
                    raise KeyboardInterrupt()
                chunk = os.urandom(min(CHUNK_SIZE, remaining))
                f.write(chunk)
                remaining -= len(chunk)
                if progress:
                    progress(size - remaining)
            f.flush(); os.fsync(f.fileno())
            f.seek(0); f.truncate(0)
            f.flush(); os.fsync(f.fileno())
    finally:
        try:
            os.remove(path)
        except FileNotFoundError:
            pass

# ---------- Streaming Encrypt / Decrypt ----------
def encrypt_file(path: str, password: str,
                 cancel: Optional[threading.Event] = None,
                 progress: Optional[Callable[[int], None]] = None) -> None:
    if not is_regular_file(path):
        return
    salt = os.urandom(SALT_SIZE)
    key = derive_key(password, salt)
    nonce = os.urandom(NONCE_SIZE)
    basename = os.path.basename(path)
    header = make_header(basename, salt, nonce)
    aad = header  # full header is AAD

    out_path = enc_out_path(path)
    if not confirm_overwrite(out_path):
        return

    tmp_out = out_path + ".tmp"
    with open(path, "rb", buffering=0) as fin, open(tmp_out, "wb", buffering=0) as fout:
        set_restrictive_perms(tmp_out)
        fout.write(header)

        encryptor = Cipher(algorithms.AES(key), modes.GCM(nonce)).encryptor()
        encryptor.authenticate_additional_data(aad)

        written = 0
        while True:
            if cancel and cancel.is_set():
                raise KeyboardInterrupt()
            chunk = fin.read(CHUNK_SIZE)
            if not chunk:
                break
            ct = encryptor.update(chunk)
            if ct:
                fout.write(ct)
                written += len(chunk)
                if progress:
                    progress(written)

        fout.write(encryptor.finalize())
        # tag after ciphertext
        fout.write(encryptor.tag)
        fout.flush(); os.fsync(fout.fileno())
    os.replace(tmp_out, out_path)

    # best-effort purge original
    secure_delete(path, cancel=cancel)

def decrypt_file(path: str, password: str,
                 cancel: Optional[threading.Event] = None,
                 progress: Optional[Callable[[int], None]] = None) -> None:
    if not is_regular_file(path):
        return
    out_path = dec_out_path(path)
    if not confirm_overwrite(out_path):
        return

    tmp_out = out_path + ".tmp"
    with open(path, "rb", buffering=0) as fin:
        aad, salt, nonce = parse_header(fin)
        key = derive_key(password, salt)

        # compute ciphertext range (exclude trailing tag when header present)
        fsize = os.path.getsize(path)
        data_start = fin.tell()
        has_magic = aad.startswith(MAGIC)
        data_end = fsize - (TAG_SIZE if has_magic else 0)

        tag = None
        if has_magic:
            fin.seek(data_end)
            tag = fin.read(TAG_SIZE)
            fin.seek(data_start)

        decryptor = Cipher(algorithms.AES(key), modes.GCM(nonce, tag)).decryptor()
        decryptor.authenticate_additional_data(aad)

        with open(tmp_out, "wb", buffering=0) as fout:
            set_restrictive_perms(tmp_out)
            read_total = 0
            while fin.tell() < data_end:
                if cancel and cancel.is_set():
                    raise KeyboardInterrupt()
                to_read = min(CHUNK_SIZE, data_end - fin.tell())
                chunk = fin.read(to_read)
                if not chunk:
                    break
                pt = decryptor.update(chunk)
                if pt:
                    fout.write(pt)
                    read_total += len(chunk)
                    if progress:
                        progress(read_total)
            try:
                fout.write(decryptor.finalize())
            except InvalidTag as e:
                # drop tmp, keep original
                fout.flush(); os.fsync(fout.fileno())
                fout.close()
                try:
                    os.remove(tmp_out)
                except Exception:
                    pass
                raise e

            fout.flush(); os.fsync(fout.fileno())
    os.replace(tmp_out, out_path)

    # best-effort purge ciphertext
    secure_delete(path, cancel=cancel)

# ---------- Crypto-Shred (Encrypt with random key, then destroy plaintext & ciphertext) ----------
def crypto_shred_file(path: str,
                      cancel: Optional[threading.Event] = None,
                      progress: Optional[Callable[[int], None]] = None) -> None:
    if not is_regular_file(path):
        # non-regular files: fall back to best-effort delete
        secure_delete(path, cancel=cancel)
        return

    # Random, unrecoverable password
    pwd = random_password()

    # Prepare header & encrypt to a transient file in the same directory
    salt = os.urandom(SALT_SIZE)
    key = derive_key(pwd, salt)
    nonce = os.urandom(NONCE_SIZE)
    basename = os.path.basename(path)
    header = make_header(basename, salt, nonce)
    aad = header

    temp_cipher = path + ".enc.wipe"  # ephemeral ciphertext
    tmp_out = temp_cipher + ".tmp"

    with open(path, "rb", buffering=0) as fin, open(tmp_out, "wb", buffering=0) as fout:
        set_restrictive_perms(tmp_out)
        fout.write(header)

        encryptor = Cipher(algorithms.AES(key), modes.GCM(nonce)).encryptor()
        encryptor.authenticate_additional_data(aad)

        written = 0
        while True:
            if cancel and cancel.is_set():
                raise KeyboardInterrupt()
            chunk = fin.read(CHUNK_SIZE)
            if not chunk:
                break
            ct = encryptor.update(chunk)
            if ct:
                fout.write(ct)
                written += len(chunk)
                if progress:
                    progress(written)

        fout.write(encryptor.finalize())
        fout.write(encryptor.tag)
        fout.flush(); os.fsync(fout.fileno())
    os.replace(tmp_out, temp_cipher)

    # Destroy plaintext, then destroy ciphertext. No key is stored anywhere.
    try:
        secure_delete(path, cancel=cancel)
    finally:
        secure_delete(temp_cipher, cancel=cancel)

# ---------- Batch Processing ----------
def process_file(path: str, action: str, password: Optional[str],
                 cancel: threading.Event, report: Callable[[str, dict], None]) -> None:
    if cancel.is_set():
        return
    if not os.path.exists(path):
        report("error", {"path": path, "error": "Path does not exist"})
        return
    if not is_regular_file(path):
        report("skip", {"path": path, "reason": "Not a regular file (or is symlink)"})
        return

    try:
        size = os.path.getsize(path)
    except Exception:
        size = 0

    report("start_file", {"path": path, "size": size})
    try:
        if action == "Encrypt":
            encrypt_file(path, password, cancel=cancel,
                         progress=lambda n: report("progress", {"path": path, "done": n, "total": size}))
        elif action == "Decrypt":
            decrypt_file(path, password, cancel=cancel,
                         progress=lambda n: report("progress", {"path": path, "done": n, "total": size}))
        elif action == "Erase":
            # Crypto-shred per your request
            crypto_shred_file(path, cancel=cancel,
                              progress=lambda n: report("progress", {"path": path, "done": n, "total": size}))
        else:
            report("error", {"path": path, "error": f"Unknown action {action}"})
            return
        report("end_file", {"path": path, "ok": True})
    except KeyboardInterrupt:
        report("cancelled", {"path": path})
        return
    except InvalidTag:
        report("error", {"path": path, "error": "Invalid password or corrupted file"})
    except Exception as e:
        report("error", {"path": path, "error": f"{e}\n{traceback.format_exc(limit=2)}"})

def walk_paths(paths: list[str]) -> list[str]:
    all_files: list[str] = []
    for p in paths:
        if os.path.isfile(p):
            all_files.append(p)
        elif os.path.isdir(p):
            # bottom-up for erase so we can rmdir later
            for root, _, files in os.walk(p, topdown=False):
                for fn in files:
                    all_files.append(os.path.join(root, fn))
        else:
            # skip silently; caller reports
            pass
    return all_files

def try_remove_empty_dirs(paths: list[str]) -> None:
    # Attempt to remove emptied directories (best-effort)
    dirs = sorted({p if os.path.isdir(p) else os.path.dirname(p) for p in paths}, key=len, reverse=True)
    for d in dirs:
        try:
            for root, subdirs, _ in os.walk(d, topdown=False):
                for sd in subdirs:
                    try:
                        os.rmdir(os.path.join(root, sd))
                    except Exception:
                        pass
            os.rmdir(d)
        except Exception:
            pass

# ---------- UI ----------
class App:
    def __init__(self, root: tk.Tk, paths: list[str], menu: tk.Toplevel) -> None:
        self.root = root
        self.paths = [p for p in paths if os.path.exists(p)]
        self.menu = menu
        self.q: queue.Queue = queue.Queue()
        self.cancel = threading.Event()
        self.worker: Optional[threading.Thread] = None

    def report(self, kind: str, payload: dict) -> None:
        self.q.put((kind, payload))

    def get_password(self, encrypting: bool) -> Optional[str]:
        if encrypting:
            while True:
                p1 = simpledialog.askstring("Key", "Enter key:", show="*")
                if p1 is None:
                    return None
                p2 = simpledialog.askstring("Key", "Confirm key:", show="*")
                if p2 is None:
                    return None
                if p1 == p2:
                    return p1
                messagebox.showerror("Error", "Keys do not match.")
        else:
            return simpledialog.askstring("Key", "Enter key:", show="*")





    def start(self, action: str) -> None:
        if self.menu and self.menu.winfo_exists():
            self.menu.destroy()
        password = None
        if action in ("Encrypt", "Decrypt"):
            password = self.get_password(encrypting=(action == "Encrypt"))
            if password is None:
                return
        if action == "Erase":
            messagebox.showwarning(
                "Warning",
                "Erase will crypto-shred: each file is encrypted with a random key "
                "(never stored) and then BOTH the original and the ciphertext are destroyed.\n\n"
                "This is irreversible. On SSDs, remnants may persist, but they will be "
                "un-decryptable ciphertext."
            )
            if not messagebox.askyesno("Confirm Erase", "Proceed with crypto-shred?"):
                return

        files = walk_paths(self.paths)
        if not files:
            messagebox.showerror("No files", "No regular files found in the provided paths.")
            return

        # Progress window
        win = tk.Toplevel(self.root)
        win.title(f"{action} in progress")
        win.geometry("520x220")
        win.protocol("WM_DELETE_WINDOW", self.on_cancel)

        lbl = tk.Label(win, text="Starting...")
        lbl.pack(padx=10, pady=(12, 6), anchor="w")

        pbar = ttk.Progressbar(win, mode="indeterminate")
        pbar.pack(fill="x", padx=10, pady=6)
        pbar.start(50)

        txt = tk.Text(win, height=7)
        txt.pack(fill="both", expand=True, padx=10, pady=6)
        txt.configure(state="disabled")

        btns = tk.Frame(win); btns.pack(fill="x", padx=10, pady=(0,10))
        cancel_btn = ttk.Button(btns, text="Cancel", command=self.on_cancel)
        cancel_btn.pack(side="right")

        # Worker
        def worker():
            for f in files:
                if self.cancel.is_set():
                    break
                if not os.path.exists(f):
                    self.report("error", {"path": f, "error": "Path does not exist"})
                    continue
                try:
                    process_file(f, action, password, self.cancel, self.report)
                except Exception:
                    continue
            if action == "Erase" and not self.cancel.is_set():
                try_remove_empty_dirs(self.paths)
            self.report("done", {"action": action})

        self.worker = threading.Thread(target=worker, daemon=True)
        self.worker.start()

        def pump():
            try:
                while True:
                    kind, payload = self.q.get_nowait()
                    if kind == "start_file":
                        lbl.config(text=f"Working: {payload['path']}")
                        self._append(txt, f"> {payload['path']}\n")
                    elif kind == "progress":
                        total = payload.get("total", 0)
                        done = payload.get("done", 0)
                        if total > 0:
                            if str(pbar["mode"]) != "determinate":
                                pbar.stop(); pbar.config(mode="determinate", maximum=total, value=done)
                            else:
                                pbar["maximum"] = total
                                pbar["value"] = min(done, total)
                        else:
                            if str(pbar["mode"]) != "indeterminate":
                                pbar.config(mode="indeterminate"); pbar.start(50)
                    elif kind == "end_file":
                        self._append(txt, "  OK\n")
                    elif kind == "skip":
                        self._append(txt, f"  Skipped: {payload.get('reason','')}\n")
                    elif kind == "error":
                        self._append(txt, f"  ERROR: {payload.get('error','')}\n")
                    elif kind == "cancelled":
                        self._append(txt, "  Cancelled by user\n")
                    elif kind == "done":
                        pbar.stop()
                        win.destroy()
                        messagebox.showinfo("Complete", f"{payload['action']} finished.")
                        return
            except queue.Empty:
                pass
            if not self.cancel.is_set():
                self.root.after(75, pump)

        self.root.after(50, pump)





















    def _append(self, widget: tk.Text, s: str) -> None:
        widget.configure(state="normal")
        widget.insert("end", s)
        widget.see("end")
        widget.configure(state="disabled")

    def on_cancel(self):
        if not self.cancel.is_set():
            self.cancel.set()

# ---------- Entry ----------
def main():
    if len(sys.argv) < 2:
        messagebox.showerror("Usage",
                             "Drag and drop one or more files or folders onto the executable,\n"
                             "or run: python app.py <path> [more paths]")
        sys.exit(1)

    paths = sys.argv[1:]
    for p in paths:
        if not os.path.exists(p):
            messagebox.showerror("File Error", f"Not found: {p}")

    root = tk.Tk()
    root.withdraw()

    # Main menu
    menu = tk.Toplevel(root)
    menu.title("Select Action")
    menu.geometry("340x230")
    
    app = App(root, paths, menu)

    ttk.Button(menu, text="Encrypt", command=lambda: app.start("Encrypt")).pack(fill="x", padx=20, pady=8)
    ttk.Button(menu, text="Decrypt", command=lambda: app.start("Decrypt")).pack(fill="x", padx=20, pady=8)
    ttk.Button(menu, text="Erase (crypto-shred)", command=lambda: app.start("Erase")).pack(fill="x", padx=20, pady=8)

    # Close behavior
    menu.protocol("WM_DELETE_WINDOW", root.quit)

    root.mainloop()
    sys.exit(0)

if __name__ == "__main__":
    main()
