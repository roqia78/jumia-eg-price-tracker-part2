#!/usr/bin/env python3
"""enc2.py — ENC1 envelope encryption for the Amazon Project 2 tracker.

Implements the assistant's HMAC .enc format (channel msg 1643, approved
msg 1644), verbatim from the assistant's ENC1 design
(~/workspace/amazon-eg-backup/tools/enc1.py):

  ENC1 envelope: MAGIC "ENC1" (4B) + version byte 0x01 + salt 16B + IV 16B
                 + AES-256-CBC ciphertext + HMAC-SHA256 (32B) over
                 everything before the tag.
  Keys: separate enc/mac keys from ONE passphrase via PBKDF2-HMAC-SHA256
        (600,000 iters) with "enc"/"mac" tags (salt + b"|enc|" / b"|mac|").
  AES runs through the openssl CLI; everything else is Python stdlib.

Decrypt tries the NEW format first, then the LEGACY format with a
warning (spec msg 1643):
  legacy = OpenSSL salted file, aes-256-cbc, PBKDF2 100k SHA-256,
           base64-armored ("Salted__" header) — the live scheme used by
           scripts/*.sh and .github/workflows/check.yml.
  HMAC failure = abort + NO output written, never write over live data.

Passphrase: env TRACKER_ENCRYPTION_KEY, else PRODUCTS_ENCRYPTION_KEY
from the tracker .env (--env-file, default
~/workspace/amazon-eg-tracker-4000/.env). The key is NEVER printed or
logged. The passphrase bytes are the UTF-8 bytes of the key string —
the same bytes openssl -pass env:PRODUCTS_ENCRYPTION_KEY uses.

Also implements the spec's quick check (record count + SHA-256) that
must pass before swapping ANY live file, plus the baselines hash used
to prove the store's original prices are unchanged.

Usage:
  enc2.py encrypt [--legacy] <plain> <out.enc>
  enc2.py decrypt <in.enc> <out>            # dual-format, warns on legacy
  enc2.py verify <in.enc> [--expect-count N] [--expect-sha256 HEX]
                          [--expect-baselines HEX]
  enc2.py quick-check <plain.json> [--expect-count N]
                      [--expect-sha256 HEX] [--expect-baselines HEX]
  enc2.py baselines-hash <store.json>       # prints slug->baseline sha256
  enc2.py info <in.enc>                     # format + sizes, no decrypt
"""
import base64
import hashlib
import hmac as hmac_mod
import json
import os
import subprocess
import sys

MAGIC = b"ENC1"
VERSION = 0x01
ITERS = 600_000
LEGACY_ITERS = 100_000
DEFAULT_ENV_FILE = os.path.expanduser(
    "~/workspace/amazon-eg-tracker-4000/.env")


def _passphrase(env_file=None):
    pw = os.environ.get("TRACKER_ENCRYPTION_KEY")
    if pw:
        return pw.encode()
    pw = os.environ.get("PRODUCTS_ENCRYPTION_KEY")
    if pw:
        return pw.encode()
    path = env_file or DEFAULT_ENV_FILE
    try:
        with open(path, "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("PRODUCTS_ENCRYPTION_KEY="):
                    return line.strip().split("=", 1)[1].strip().encode()
    except OSError:
        pass
    raise RuntimeError(
        "no passphrase: set TRACKER_ENCRYPTION_KEY or pass --env-file")


def _keys(salt: bytes, passphrase: bytes):
    enc_key = hashlib.pbkdf2_hmac(
        "sha256", passphrase, salt + b"|enc|", ITERS, 32)
    mac_key = hashlib.pbkdf2_hmac(
        "sha256", passphrase, salt + b"|mac|", ITERS, 32)
    return enc_key, mac_key


def _aes(crypt_in: bytes, key: bytes, iv: bytes, decrypt: bool) -> bytes:
    cmd = ["openssl", "enc", "-aes-256-cbc", "-K", key.hex(), "-iv", iv.hex()]
    if decrypt:
        cmd.append("-d")
    p = subprocess.run(cmd, input=crypt_in, capture_output=True)
    if p.returncode != 0:
        raise RuntimeError(
            "openssl failed: " + p.stderr.decode(errors="replace")[:200])
    return p.stdout


def encrypt_bytes(plain: bytes, passphrase: bytes) -> bytes:
    """Produce the ENC1 envelope (version 0x01)."""
    salt = os.urandom(16)
    iv = os.urandom(16)
    enc_key, mac_key = _keys(salt, passphrase)
    ct = _aes(plain, enc_key, iv, decrypt=False)
    body = MAGIC + bytes([VERSION]) + salt + iv + ct
    tag = hmac_mod.new(mac_key, body, hashlib.sha256).digest()
    return body + tag


def encrypt_legacy_bytes(plain: bytes, passphrase: bytes) -> bytes:
    """Produce the legacy OpenSSL salted base64 format (transition only)."""
    env = dict(os.environ)
    env["PRODUCTS_ENCRYPTION_KEY"] = passphrase.decode()
    cmd = ["openssl", "enc", "-aes-256-cbc", "-salt", "-pbkdf2",
           "-iter", str(LEGACY_ITERS), "-a", "-pass", "env:PRODUCTS_ENCRYPTION_KEY"]
    p = subprocess.run(cmd, input=plain, capture_output=True, env=env)
    if p.returncode != 0:
        raise RuntimeError(
            "openssl legacy encrypt failed: "
            + p.stderr.decode(errors="replace")[:200])
    return p.stdout


def _decrypt_legacy_raw(raw: bytes, passphrase: bytes) -> bytes:
    """Decrypt raw (de-armored) OpenSSL salted bytes. Raises on failure."""
    if raw[:8] != b"Salted__":
        raise ValueError("not an OpenSSL salted file")
    salt = raw[8:16]
    derived = hashlib.pbkdf2_hmac(
        "sha256", passphrase, salt, LEGACY_ITERS, 48)
    return _aes(raw[16:], derived[:32], derived[32:48], decrypt=True)


def decrypt_bytes(blob: bytes, passphrase: bytes):
    """Dual-format decrypt. Returns (plaintext, format) where format is
    'enc1' or 'legacy'. Prints a WARNING to stderr for legacy files.
    HMAC failure raises ValueError and no plaintext is returned.
    Accepts four wire shapes: raw ENC1, base64-armored ENC1 (the repo
    .enc convention — armor is presentation, the envelope is the format),
    raw OpenSSL salted, base64-armored OpenSSL salted."""
    if len(blob) >= 4 and blob[:4] == MAGIC:
        return _decrypt_enc1(blob, passphrase)
    # Maybe base64-armored: decode once, then re-dispatch.
    try:
        decoded = base64.b64decode(blob.strip(), validate=False)
    except Exception:
        decoded = b""
    if len(decoded) >= 4 and decoded[:4] == MAGIC:
        return _decrypt_enc1(decoded, passphrase)
    if decoded[:8] == b"Salted__":
        print("WARNING: legacy OpenSSL format — decrypting with warning "
              "(spec msg 1643: new format first, legacy with warning)",
              file=sys.stderr)
        return _decrypt_legacy_raw(decoded, passphrase), "legacy"
    if blob[:8] == b"Salted__":
        print("WARNING: legacy OpenSSL format — decrypting with warning "
              "(spec msg 1643: new format first, legacy with warning)",
              file=sys.stderr)
        return _decrypt_legacy_raw(blob, passphrase), "legacy"
    raise ValueError("unrecognized file format (not ENC1, not OpenSSL salted)")


def _decrypt_enc1(blob: bytes, passphrase: bytes):
    if len(blob) < 4 + 1 + 16 + 16 + 32:
        raise ValueError("ENC1 file too short")
    version = blob[4]
    if version == 0x00:
        raise ValueError(
            "ENC1 version 0x00 is a marker only — no such files exist; "
            "use the legacy path")
    if version != VERSION:
        raise ValueError(f"unsupported ENC1 version {version}")
    salt = blob[5:21]
    iv = blob[21:37]
    ct = blob[37:-32]
    tag = blob[-32:]
    enc_key, mac_key = _keys(salt, passphrase)
    expected = hmac_mod.new(mac_key, blob[:-32], hashlib.sha256).digest()
    if not hmac_mod.compare_digest(tag, expected):
        raise ValueError(
            "HMAC verification FAILED — aborting, no output written")
    return _aes(ct, enc_key, iv, decrypt=True), "enc1"


def detect_format(blob: bytes) -> str:
    if len(blob) >= 4 and blob[:4] == MAGIC:
        return f"enc1 v{blob[4]}" if len(blob) > 4 else "enc1 (truncated)"
    try:
        decoded = base64.b64decode(blob.strip(), validate=False)
    except Exception:
        decoded = b""
    if len(decoded) >= 4 and decoded[:4] == MAGIC:
        return f"enc1 v{decoded[4]} (base64-armored)"
    if decoded[:8] == b"Salted__":
        return "legacy (openssl salted, base64)"
    if blob[:8] == b"Salted__":
        return "legacy (openssl salted, raw)"
    return "unknown"


def baselines_hash(store_obj) -> str:
    """sha256 of json.dumps of {slug: baselineEgp}, sorted keys.
    The comparison that proves original prices are unchanged."""
    products = store_obj.get("products", {})
    base = {slug: rec["baselineEgp"]
            for slug, rec in products.items()
            if isinstance(rec, dict) and "baselineEgp" in rec}
    return hashlib.sha256(
        json.dumps(base, sort_keys=True).encode()).hexdigest()


def record_count(obj) -> int:
    """Number of tracked products in a store/products document."""
    if isinstance(obj, dict):
        if isinstance(obj.get("products"), dict):
            return len(obj["products"])
        if isinstance(obj.get("products"), list):
            return len(obj["products"])
        return len(obj)
    if isinstance(obj, list):
        return len(obj)
    return -1


def quick_check(plain: bytes, expect_count=None, expect_sha256=None,
                expect_baselines=None):
    """Spec quick check: record count + SHA-256 (+ baselines hash for a
    store) before swapping any live file. Returns (ok, details dict)."""
    details = {"sha256": hashlib.sha256(plain).hexdigest(),
               "size": len(plain)}
    try:
        obj = json.loads(plain.decode("utf-8"))
    except Exception as e:
        return False, {**details, "error": f"not valid JSON: {e}"}
    details["count"] = record_count(obj)
    if isinstance(obj, dict) and isinstance(obj.get("products"), dict):
        details["baselines_sha256"] = baselines_hash(obj)
        details["baselines_n"] = sum(
            1 for r in obj["products"].values()
            if isinstance(r, dict) and "baselineEgp" in r)
    ok = True
    if expect_count is not None and details["count"] != expect_count:
        ok = False
        details["count_mismatch"] = (details["count"], expect_count)
    if expect_sha256 is not None and details["sha256"] != expect_sha256:
        ok = False
        details["sha256_mismatch"] = True
    if (expect_baselines is not None
            and details.get("baselines_sha256") != expect_baselines):
        ok = False
        details["baselines_mismatch"] = True
    return ok, details


def _atomic_write(path: str, data: bytes) -> None:
    tmp = f"{path}.tmp-{os.getpid()}"
    with open(tmp, "wb") as f:
        f.write(data)
    os.replace(tmp, path)


def _read(path: str) -> bytes:
    with open(path, "rb") as f:
        return f.read()


def main(argv):
    if len(argv) < 2:
        print(__doc__)
        return 2
    cmd, args = argv[1], argv[2:]
    env_file = None
    while args and args[0] == "--env-file":
        env_file = args[1]
        args = args[2:]
    if cmd == "encrypt":
        legacy = False
        armor = False
        while args and args[0] in ("--legacy", "--armor"):
            if args[0] == "--legacy":
                legacy = True
            else:
                armor = True
            args = args[1:]
        if len(args) != 2:
            print("usage: enc2.py encrypt [--legacy] [--armor] "
                  "<plain> <out.enc>")
            return 2
        pw = _passphrase(env_file)
        plain = _read(args[0])
        blob = (encrypt_legacy_bytes(plain, pw) if legacy
                else encrypt_bytes(plain, pw))
        if armor and not legacy:
            # Repo .enc convention: base64-armored text (same file type as
            # the legacy .enc files). The envelope bytes are unchanged.
            blob = base64.encodebytes(blob)
        _atomic_write(args[1], blob)
        print(f"OK: {'legacy' if legacy else 'enc1'}"
              f"{' (armored)' if armor and not legacy else ''} encrypted "
              f"{args[0]} ({len(plain)} B) -> {args[1]} ({len(blob)} B)")
        return 0
    if cmd == "decrypt":
        if len(args) != 2:
            print("usage: enc2.py decrypt <in.enc> <out>")
            return 2
        pw = _passphrase(env_file)
        blob = _read(args[0])
        try:
            plain, fmt = decrypt_bytes(blob, pw)
        except ValueError as e:
            print(f"ABORT: {e}", file=sys.stderr)
            return 1
        _atomic_write(args[1], plain)
        print(f"OK: decrypted {args[0]} ({len(blob)} B, format={fmt}) -> "
              f"{args[1]} ({len(plain)} B)")
        return 0
    if cmd in ("verify", "quick-check"):
        if cmd == "verify":
            if len(args) < 1:
                print("usage: enc2.py verify <in.enc> [--expect-count N] "
                      "[--expect-sha256 HEX] [--expect-baselines HEX]")
                return 2
            pw = _passphrase(env_file)
            blob = _read(args[0])
            try:
                plain, fmt = decrypt_bytes(blob, pw)
            except ValueError as e:
                print(f"ABORT: {e}", file=sys.stderr)
                return 1
            rest = args[1:]
            print(f"format: {fmt}")
        else:
            if len(args) < 1:
                print("usage: enc2.py quick-check <plain.json> "
                      "[--expect-count N] [--expect-sha256 HEX] "
                      "[--expect-baselines HEX]")
                return 2
            plain = _read(args[0])
            rest = args[1:]
        exp_count = exp_sha = exp_base = None
        i = 0
        while i < len(rest):
            if rest[i] == "--expect-count":
                exp_count = int(rest[i + 1])
                i += 2
            elif rest[i] == "--expect-sha256":
                exp_sha = rest[i + 1]
                i += 2
            elif rest[i] == "--expect-baselines":
                exp_base = rest[i + 1]
                i += 2
            else:
                print(f"unknown option {rest[i]}")
                return 2
        ok, details = quick_check(plain, exp_count, exp_sha, exp_base)
        print(json.dumps(details, indent=2))
        print("QUICK CHECK:", "PASS" if ok else "FAIL")
        return 0 if ok else 1
    if cmd == "baselines-hash":
        if len(args) != 1:
            print("usage: enc2.py baselines-hash <store.json>")
            return 2
        obj = json.loads(_read(args[0]).decode("utf-8"))
        print(baselines_hash(obj))
        return 0
    if cmd == "info":
        if len(args) != 1:
            print("usage: enc2.py info <in.enc>")
            return 2
        blob = _read(args[0])
        print(f"file: {args[0]}")
        print(f"size: {len(blob)} bytes")
        print(f"format: {detect_format(blob)}")
        return 0
    print(f"unknown command: {cmd}")
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
