"""
Lab 5 - Hashes & Anti-Tampering Mechanisms
Author:  Nejla Ayvazoglu
Course:  MCSC 6002 - Cybersecurity Architecture, Design, and Secure Software Development

Scenario
--------
A healthcare application must protect stored data and its own files. An
attacker may (1) modify stored data, (2) tamper with application files, or
(3) replay a request that was valid earlier. This module holds the building
blocks that detect or stop those attacks. demo.py calls them and prints the
results for the screenshots.

What is in this file
--------------------
  4.1 Hashing of strings        -> sha256_hex
  4.2 Message Authentication    -> load_or_create_key, make_mac, verify_mac
  4.3 NONCE replay protection   -> ReplayGuard (with signed requests)
  4.4 File tampering detection  -> sha256_file, FileIntegrityMonitor

Key idea of the lab
-------------------
  * A HASH proves that data did not change - but anyone can recompute a hash,
    so an attacker who changes the data can also change the stored hash.
  * A MAC (HMAC) mixes a SECRET KEY into the hash. Without the key an attacker
    cannot produce a valid MAC for modified data.
  * A NONCE ("number used once") makes every request unique, so a copied
    request cannot be sent again (replay attack).
  * All of these DETECT tampering; none of them can stop someone from
    changing a file. Prevention needs access control, backups, signing, etc.
"""

import hashlib          # SHA-256
import hmac             # HMAC and constant-time comparison
import json             # store hashes and used nonces in small JSON files
import os               # file paths, environment variables
import secrets          # cryptographically secure keys and nonces
import time             # timestamps for request freshness
from datetime import datetime

# Folder where this lab keeps its state (key, manifest, used nonces).
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
STATE_DIR = os.path.join(BASE_DIR, "lab5_state")
KEY_FILE = os.path.join(STATE_DIR, "hmac.key")
NONCE_FILE = os.path.join(STATE_DIR, "used_nonces.json")
MANIFEST_FILE = os.path.join(STATE_DIR, "file_hashes.json")


def now():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


# ===========================================================================
# 4.1 HASHING OF STRINGS
# ===========================================================================
def sha256_hex(text):
    """Return the SHA-256 hash of a string as 64 hex characters.

    A hash function turns any input into a fixed-size "fingerprint":
      - the same input always gives the same hash (deterministic)
      - a tiny change in the input gives a completely different hash
        (avalanche effect - see the Patient123 / Patient124 demo)
      - you cannot get the input back from the hash (one-way)
    Strings must be turned into bytes first; UTF-8 is used so that
    non-English characters (e.g. Turkish letters) hash correctly.
    """
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def bits_different(hex_a, hex_b):
    """Count how many of the 256 bits differ between two SHA-256 hashes.

    Used to show the avalanche effect: for a good hash about half of the
    bits (~128) change even when the input changes by one character.
    """
    return bin(int(hex_a, 16) ^ int(hex_b, 16)).count("1")


# ===========================================================================
# 4.2 MESSAGE AUTHENTICATION CODE (HMAC)
# ===========================================================================
def load_or_create_key():
    """Get the secret HMAC key without hard-coding it in the source code.

    Order:
      1. Environment variable LAB5_HMAC_KEY (hex) - how a real deployment
         would pass a secret (or from a key vault).
      2. The key file in lab5_state/ - created on the first run with
         secrets.token_bytes(32) = a random 256-bit key.
    The key file permissions are set to owner-only (works fully on
    Linux/macOS; limited on Windows).
    """
    env_key = os.environ.get("LAB5_HMAC_KEY")
    if env_key:
        return bytes.fromhex(env_key)
    os.makedirs(STATE_DIR, exist_ok=True)
    if not os.path.exists(KEY_FILE):
        with open(KEY_FILE, "wb") as f:
            f.write(secrets.token_bytes(32))
        try:
            os.chmod(KEY_FILE, 0o600)
        except OSError:
            pass
    with open(KEY_FILE, "rb") as f:
        return f.read()


def make_mac(message, key):
    """HMAC-SHA256 of a message.

    HMAC = hash(key + hash(key + message)) with special padding (RFC 2104).
    The result depends on BOTH the message and the secret key, so only
    someone who holds the key can create or check it.
    """
    return hmac.new(key, message.encode("utf-8"), hashlib.sha256).hexdigest()


def verify_mac(message, received_mac, key):
    """Recompute the MAC and compare it with the one that was received.

    hmac.compare_digest() takes the same time whether the first or the last
    character differs. A normal == stops at the first difference, and the
    time difference can leak how many characters were correct (timing attack).
    """
    expected = make_mac(message, key)
    return hmac.compare_digest(expected, received_mac)


# ===========================================================================
# 4.3 NONCE FOR REPLAY PROTECTION
# ===========================================================================
class ReplayGuard:
    """Server-side replay protection.

    Every request carries:
      - a NONCE: a random value used only once (secrets.token_hex)
      - a TIMESTAMP: when the request was created
      - a MAC over method + path + body + nonce + timestamp
    The server accepts a request only if:
      1. the MAC is valid       -> nobody changed the request or its nonce
      2. it is fresh            -> not older than max_age seconds
      3. the nonce is new       -> it was never seen before
    Used nonces are saved to used_nonces.json, so a restart of the server
    does not "forget" them. Old nonces (older than max_age) are cleaned up,
    because a request that old is rejected by rule 2 anyway.
    """

    def __init__(self, key, max_age=300, store_file=NONCE_FILE):
        self.key = key
        self.max_age = max_age
        self.store_file = store_file
        self.used = self._load()

    # ----- storage of used nonces -----
    def _load(self):
        if os.path.exists(self.store_file):
            with open(self.store_file) as f:
                return json.load(f)          # {nonce: timestamp}
        return {}

    def _save(self):
        os.makedirs(os.path.dirname(self.store_file), exist_ok=True)
        with open(self.store_file, "w") as f:
            json.dump(self.used, f, indent=2)

    def _cleanup(self, now_ts):
        self.used = {n: ts for n, ts in self.used.items() if now_ts - ts <= self.max_age}

    # ----- client side: build a signed request -----
    @staticmethod
    def new_nonce():
        """128-bit random nonce. A short counter or a 6-digit number could
        be guessed or repeat; 128 random bits practically never repeat."""
        return secrets.token_hex(16)

    def build_request(self, method, path, body, nonce=None, timestamp=None):
        nonce = nonce or self.new_nonce()
        timestamp = int(timestamp if timestamp is not None else time.time())
        signed_part = f"{method}|{path}|{body}|{nonce}|{timestamp}"
        return {"method": method, "path": path, "body": body,
                "nonce": nonce, "timestamp": timestamp,
                "mac": make_mac(signed_part, self.key)}

    # ----- server side: check a request -----
    def check_request(self, req):
        """Return (accepted: bool, reason: str)."""
        now_ts = int(time.time())
        self._cleanup(now_ts)

        # 1. Integrity of the request (includes the nonce and timestamp,
        #    so an attacker cannot just swap in a fresh nonce).
        signed_part = f"{req['method']}|{req['path']}|{req['body']}|{req['nonce']}|{req['timestamp']}"
        if not verify_mac(signed_part, req["mac"], self.key):
            return False, "REJECTED (invalid MAC - request was modified)"

        # 2. Freshness: too old (or from the future) -> reject.
        if abs(now_ts - req["timestamp"]) > self.max_age:
            return False, f"REJECTED (expired - older than {self.max_age} s)"

        # 3. Uniqueness: the nonce must not have been used before.
        if req["nonce"] in self.used:
            return False, "REJECTED (Duplicate NONCE - replay attack)"

        # All checks passed: remember the nonce, then accept.
        self.used[req["nonce"]] = req["timestamp"]
        self._save()
        return True, "ACCEPTED"


# ===========================================================================
# 4.4 FILE / SOFTWARE TAMPERING DETECTION
# ===========================================================================
def sha256_file(path, chunk_size=65536):
    """SHA-256 of a file, read in 64 KB chunks so even very large files
    do not have to fit in memory. Files are read in binary mode, so the
    hash covers the exact bytes on disk."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(chunk_size), b""):
            h.update(chunk)
    return h.hexdigest()


class FileIntegrityMonitor:
    """Stores a baseline hash for each watched file and checks it later.

    The baseline (file_hashes.json) is itself protected with an HMAC.
    Otherwise an attacker who changes app.py could simply recompute its
    SHA-256 and update the stored hash, and the check would pass.
    """

    def __init__(self, key, manifest_file=MANIFEST_FILE):
        self.key = key
        self.manifest_file = manifest_file

    def _sign(self, entries):
        return make_mac(json.dumps(entries, sort_keys=True), self.key)

    def create_baseline(self, paths):
        entries = {}
        for p in paths:
            entries[os.path.basename(p)] = {"path": os.path.abspath(p),
                                            "sha256": sha256_file(p),
                                            "size": os.path.getsize(p),
                                            "recorded_at": now()}
        os.makedirs(os.path.dirname(self.manifest_file), exist_ok=True)
        with open(self.manifest_file, "w") as f:
            json.dump({"files": entries, "hmac": self._sign(entries)}, f, indent=2)
        return entries

    def load_baseline(self):
        """Return (entries, manifest_ok). manifest_ok is False if someone
        edited the stored hashes."""
        with open(self.manifest_file) as f:
            data = json.load(f)
        ok = hmac.compare_digest(self._sign(data["files"]), data["hmac"])
        return data["files"], ok

    def check(self):
        """Recompute every hash. Returns a list of
        (name, original_hash, new_hash, status)."""
        entries, manifest_ok = self.load_baseline()
        results = []
        for name, e in entries.items():
            if not os.path.exists(e["path"]):
                results.append((name, e["sha256"], None, "MISSING"))
                continue
            new = sha256_file(e["path"])
            status = "OK" if hmac.compare_digest(new, e["sha256"]) else "TAMPERED"
            results.append((name, e["sha256"], new, status))
        return results, manifest_ok
