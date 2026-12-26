"""
Lab 3 - Secure File System Simulator (healthcare analytics platform)
Author: Nejla Ayvazoglu
Course: MCSC 6002 - Cybersecurity Architecture, Design, and Secure Software Development

Components
  4.1 RBAC with role hierarchy  (Admin > Doctor > Nurse > Guest) + authentication (bcrypt)
  4.2 Unix-style file permissions (owner rwx + per-role octal ACL)
  4.3 Secure file operations      (create / read / write / delete / execute)
  4.4 File integrity              (SHA-256 per file, HMAC-signed metadata store)
  4.5 Audit logging               (encrypted, hash-chained log)
  4.6 Unauthorized access detection (alerts + lock after 3 failed attempts)
"""

import hashlib
import hmac
import json
import os
import re
import secrets
from datetime import datetime

import bcrypt
from cryptography.fernet import Fernet, InvalidToken

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
BASE_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "secure_storage")
FILES_DIR = os.path.join(BASE_DIR, "files")
USERS_FILE = os.path.join(BASE_DIR, "users.json")
METADATA_FILE = os.path.join(BASE_DIR, "metadata.json")
AUDIT_FILE = os.path.join(BASE_DIR, "audit.log.enc")
HMAC_KEY_FILE = os.path.join(BASE_DIR, ".hmac.key")
LOG_KEY_FILE = os.path.join(BASE_DIR, ".log.key")

MAX_FAILED_ATTEMPTS = 3
SECURE_DELETE_PASSES = 3
SAFE_NAME = re.compile(r"^[A-Za-z0-9_\-]{1,50}\.[A-Za-z0-9]{1,8}$")

# ---------------------------------------------------------------------------
# 4.1 RBAC: roles, hierarchy, permissions
# ---------------------------------------------------------------------------
# Hierarchy from lowest to highest. Each role inherits everything below it.
ROLE_HIERARCHY = ["Guest", "Nurse", "Doctor", "Admin"]

# Permissions each role ADDS on top of the role below it.
ROLE_OWN_PERMISSIONS = {
    "Guest":  {"READ"},
    "Nurse":  {"WRITE"},
    "Doctor": {"CREATE", "EXECUTE"},
    "Admin":  {"DELETE", "VIEW_AUDIT", "UNLOCK_USER"},
}


def role_permissions(role):
    """Return the full permission set of a role, including inherited ones."""
    perms = set()
    for r in ROLE_HIERARCHY[: ROLE_HIERARCHY.index(role) + 1]:
        perms |= ROLE_OWN_PERMISSIONS[r]
    return perms


def role_rank(role):
    return ROLE_HIERARCHY.index(role)


# Default per-role ACL for a new file, in octal (like the board in class):
# 7 = rwx, 6 = rw-, 5 = r-x, 4 = r--, 0 = ---
DEFAULT_ROLE_ACL = {"Admin": 6, "Doctor": 6, "Nurse": 4, "Guest": 0}

# Demo users: username -> (role, password). Passwords are hashed on first setup.
DEMO_USERS = {
    "admin1":  ("Admin",  "Adm!n#2026"),
    "doctor1": ("Doctor", "D0ctor#2026"),
    "nurse1":  ("Nurse",  "Nur$e#2026"),
    "guest1":  ("Guest",  "Gu3st#2026"),
}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
class SecurityError(Exception):
    """Raised when a security rule blocks an operation."""


def now():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def octal_to_rwx(value):
    return ("r" if value & 4 else "-") + ("w" if value & 2 else "-") + ("x" if value & 1 else "-")


def rwx_to_octal(text):
    return (4 if text[0] == "r" else 0) + (2 if text[1] == "w" else 0) + (1 if text[2] == "x" else 0)


def restrict_permissions(path):
    """chmod 600 on key files. Works fully on Linux/macOS; limited on Windows."""
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def alert(message):
    print(f"\n  !!! SECURITY ALERT [{now()}] {message}\n")


# ---------------------------------------------------------------------------
# 4.5 Audit logger: encrypted + hash-chained
# ---------------------------------------------------------------------------
class AuditLogger:
    """Each entry is chained to the previous one with SHA-256 and the whole
    line is encrypted with Fernet (AES-128-CBC + HMAC-SHA256)."""

    GENESIS = "0" * 64

    def __init__(self):
        self.fernet = Fernet(self._load_key())

    def _load_key(self):
        if not os.path.exists(LOG_KEY_FILE):
            with open(LOG_KEY_FILE, "wb") as f:
                f.write(Fernet.generate_key())
            restrict_permissions(LOG_KEY_FILE)
        with open(LOG_KEY_FILE, "rb") as f:
            return f.read()

    def _last_hash(self):
        entries = self._read_entries()
        return entries[-1]["entry_hash"] if entries else self.GENESIS

    def log(self, user, action, filename, result, detail=""):
        entry = {
            "timestamp": now(),
            "user": user or "-",
            "action": action,
            "file": filename or "-",
            "result": result,
            "detail": detail,
            "prev_hash": self._last_hash(),
        }
        entry["entry_hash"] = sha256_bytes(json.dumps(entry, sort_keys=True).encode())
        token = self.fernet.encrypt(json.dumps(entry).encode())
        with open(AUDIT_FILE, "ab") as f:
            f.write(token + b"\n")
        print("  LOG -> " + self.format(entry))

    @staticmethod
    def format(e):
        line = (f"[{e['timestamp']}] User: {e['user']} | Action: {e['action']} | "
                f"File: {e['file']} | Result: {e['result']}")
        return line + (f" | {e['detail']}" if e.get("detail") else "")

    def _read_entries(self):
        if not os.path.exists(AUDIT_FILE):
            return []
        entries = []
        with open(AUDIT_FILE, "rb") as f:
            for line in f:
                line = line.strip()
                if line:
                    entries.append(json.loads(self.fernet.decrypt(line)))
        return entries

    def raw_lines(self, n=3):
        with open(AUDIT_FILE, "rb") as f:
            return [l.strip().decode() for l in f.readlines()[:n]]

    def entries(self):
        return self._read_entries()

    def verify_chain(self):
        """Return (True, None) if intact, else (False, index_of_first_bad_entry)."""
        try:
            entries = self._read_entries()
        except InvalidToken:
            return False, "decrypt"
        prev = self.GENESIS
        for i, e in enumerate(entries):
            body = {k: v for k, v in e.items() if k != "entry_hash"}
            if e["prev_hash"] != prev or sha256_bytes(json.dumps(body, sort_keys=True).encode()) != e["entry_hash"]:
                return False, i
            prev = e["entry_hash"]
        return True, None


# ---------------------------------------------------------------------------
# Secure File System
# ---------------------------------------------------------------------------
class SecureFileSystem:

    def __init__(self):
        os.makedirs(FILES_DIR, exist_ok=True)
        self.hmac_key = self._load_hmac_key()
        self.audit = AuditLogger()
        self.users = self._load_users()
        self.metadata = self._load_metadata()
        self.current_user = None

    # ---------------- setup / storage ----------------
    def _load_hmac_key(self):
        if not os.path.exists(HMAC_KEY_FILE):
            with open(HMAC_KEY_FILE, "wb") as f:
                f.write(secrets.token_bytes(32))
            restrict_permissions(HMAC_KEY_FILE)
        with open(HMAC_KEY_FILE, "rb") as f:
            return f.read()

    def _load_users(self):
        if not os.path.exists(USERS_FILE):
            users = {}
            for name, (role, pw) in DEMO_USERS.items():
                users[name] = {
                    "role": role,
                    "password_hash": bcrypt.hashpw(pw.encode(), bcrypt.gensalt(rounds=12)).decode(),
                    "failed_attempts": 0,
                    "locked": False,
                }
            self._write_json(USERS_FILE, users)
        with open(USERS_FILE) as f:
            return json.load(f)

    def _save_users(self):
        self._write_json(USERS_FILE, self.users)

    def _sign(self, files):
        payload = json.dumps(files, sort_keys=True).encode()
        return hmac.new(self.hmac_key, payload, hashlib.sha256).hexdigest()

    def _load_metadata(self):
        if not os.path.exists(METADATA_FILE):
            data = {"files": {}, "hmac_signature": self._sign({})}
            self._write_json(METADATA_FILE, data)
        with open(METADATA_FILE) as f:
            data = json.load(f)
        if not hmac.compare_digest(self._sign(data["files"]), data["hmac_signature"]):
            alert("metadata.json HMAC signature is INVALID - the hash store was tampered with!")
            self.audit.log("SYSTEM", "METADATA_CHECK", "metadata.json", "FAILURE",
                           "integrity breach: hash store modified")
        return data["files"]

    def _save_metadata(self):
        self._write_json(METADATA_FILE, {"files": self.metadata,
                                         "hmac_signature": self._sign(self.metadata)})

    @staticmethod
    def _write_json(path, data):
        with open(path, "w") as f:
            json.dump(data, f, indent=2)

    def _safe_path(self, filename):
        """Block path traversal such as ../../etc/passwd."""
        if not filename or not SAFE_NAME.match(filename):
            raise SecurityError(f"invalid file name '{filename}'")
        path = os.path.realpath(os.path.join(FILES_DIR, filename))
        if os.path.dirname(path) != os.path.realpath(FILES_DIR):
            raise SecurityError("path traversal attempt")
        return path

    # ---------------- 4.1 authentication ----------------
    def login(self, username, password):
        user = self.users.get(username)
        if user is None:
            # Same message for unknown user and wrong password (no user enumeration).
            print(f"  LOGIN FAILED for '{username}'")
            self.audit.log(username, "LOGIN", None, "FAILURE", "unknown user")
            return False
        if user["locked"]:
            alert(f"login attempt on LOCKED account '{username}'")
            self.audit.log(username, "LOGIN", None, "DENIED", "account locked")
            return False
        if bcrypt.checkpw(password.encode(), user["password_hash"].encode()):
            user["failed_attempts"] = 0
            self._save_users()
            self.current_user = username
            print(f"  LOGIN OK: {username} (role: {user['role']})")
            self.audit.log(username, "LOGIN", None, "SUCCESS")
            return True
        print(f"  LOGIN FAILED for '{username}'")
        self._register_failure(username, "LOGIN", None, "wrong password")
        return False

    def logout(self):
        if self.current_user:
            self.audit.log(self.current_user, "LOGOUT", None, "SUCCESS")
            print(f"  LOGOUT: {self.current_user}")
        self.current_user = None

    # ---------------- 4.6 failure counting + lock ----------------
    def _register_failure(self, username, action, filename, reason):
        user = self.users[username]
        user["failed_attempts"] += 1
        count = user["failed_attempts"]
        self.audit.log(username, action, filename, "DENIED",
                       f"{reason} (failed attempts {count}/{MAX_FAILED_ATTEMPTS})")
        alert(f"{reason}: user={username} action={action} file={filename or '-'} "
              f"[{count}/{MAX_FAILED_ATTEMPTS}]")
        if count >= MAX_FAILED_ATTEMPTS:
            user["locked"] = True
            alert(f"ACCOUNT LOCKED: '{username}' reached {MAX_FAILED_ATTEMPTS} failed attempts")
            self.audit.log(username, "LOCK_ACCOUNT", None, "SUCCESS", "auto-lock after 3 failures")
        self._save_users()

    def unlock_user(self, target):
        self._require_session()
        if "UNLOCK_USER" not in role_permissions(self._role()):
            self._deny("UNLOCK_USER", None, "RBAC: role lacks UNLOCK_USER")
        self.users[target]["locked"] = False
        self.users[target]["failed_attempts"] = 0
        self._save_users()
        print(f"  {self.current_user} unlocked account '{target}'")
        self.audit.log(self.current_user, "UNLOCK_USER", target, "SUCCESS")

    # ---------------- 4.2 / 4.3 permission checks ----------------
    def _role(self):
        return self.users[self.current_user]["role"]

    def _require_session(self):
        if not self.current_user:
            raise SecurityError("no authenticated user")
        if self.users[self.current_user]["locked"]:
            alert(f"request from LOCKED account '{self.current_user}' rejected")
            self.audit.log(self.current_user, "REQUEST", None, "DENIED", "account locked")
            raise SecurityError("account is locked")

    def _deny(self, action, filename, reason):
        user = self.current_user
        self._register_failure(user, action, filename, reason)
        raise SecurityError(reason)

    def effective_bits(self, username, meta):
        """Owner gets the owner rwx bits; everyone else gets their role's octal ACL."""
        if meta["owner"] == username:
            return meta["owner_perms"], "owner"
        role = self.users[username]["role"]
        return octal_to_rwx(meta["role_acl"].get(role, 0)), f"role {role}"

    def check_access(self, action, filename, needed_bit):
        """Two checks before EVERY operation: (1) RBAC  (2) file permission bit."""
        self._require_session()
        user, role = self.current_user, self._role()

        # (1) RBAC
        rbac_ok = action in role_permissions(role)
        print(f"  CHECK 1 (RBAC)  {user}/{role} -> {action}: {'ALLOWED' if rbac_ok else 'DENIED'}")
        if not rbac_ok:
            self._deny(action, filename, f"RBAC violation: role {role} cannot {action}")

        # (2) Unix-style file permission
        if filename in self.metadata:
            bits, source = self.effective_bits(user, self.metadata[filename])
            idx = {"r": 0, "w": 1, "x": 2}[needed_bit]
            file_ok = bits[idx] == needed_bit
            print(f"  CHECK 2 (FILE)  {filename} needs '{needed_bit}', {user} has '{bits}' via {source}: "
                  f"{'ALLOWED' if file_ok else 'DENIED'}")
            if not file_ok:
                self._deny(action, filename,
                           f"permission violation: '{needed_bit}' missing on {filename}")

    # ---------------- 4.3 file operations ----------------
    def create_file(self, filename, content, owner_perms="rw-", role_acl=None):
        try:
            path = self._safe_path(filename)
        except SecurityError as e:
            self._require_session()
            self._deny("CREATE", filename, str(e))
        self.check_access("CREATE", filename, "w")
        if filename in self.metadata:
            raise SecurityError(f"{filename} already exists")
        data = content.encode()
        with open(path, "wb") as f:
            f.write(data)
        digest = sha256_bytes(data)
        self.metadata[filename] = {
            "owner": self.current_user,
            "owner_perms": owner_perms,
            "role_acl": dict(role_acl or DEFAULT_ROLE_ACL),
            "sha256": digest,
            "created_at": now(),
            "modified_at": now(),
            "modified_by": self.current_user,
        }
        self._save_metadata()
        print(f"  CREATED {filename}  owner={self.current_user}  mode={self.mode_string(filename)}")
        print(f"  HASH -> SHA-256({filename}) = {digest}")
        self.audit.log(self.current_user, "CREATE", filename, "SUCCESS")

    def read_file(self, filename):
        path = self._safe_path(filename)
        if filename not in self.metadata:
            raise SecurityError(f"{filename} does not exist")
        self.check_access("READ", filename, "r")
        with open(path, "rb") as f:
            data = f.read()
        # 4.4 verify integrity on every read
        stored = self.metadata[filename]["sha256"]
        current = sha256_bytes(data)
        print(f"  INTEGRITY stored  = {stored}")
        print(f"  INTEGRITY current = {current}")
        if not hmac.compare_digest(stored, current):
            print("  INTEGRITY: MISMATCH")
            alert(f"INTEGRITY BREACH: {filename} was modified outside the system!")
            self.audit.log(self.current_user, "READ", filename, "FAILURE",
                           "integrity breach: SHA-256 mismatch")
            raise SecurityError("integrity check failed")
        print("  INTEGRITY: MATCH")
        self.audit.log(self.current_user, "READ", filename, "SUCCESS")
        return data.decode()

    def write_file(self, filename, content):
        path = self._safe_path(filename)
        if filename not in self.metadata:
            raise SecurityError(f"{filename} does not exist")
        self.check_access("WRITE", filename, "w")
        data = content.encode()
        with open(path, "wb") as f:
            f.write(data)
        old = self.metadata[filename]["sha256"]
        new = sha256_bytes(data)
        self.metadata[filename].update(sha256=new, modified_at=now(), modified_by=self.current_user)
        self._save_metadata()
        print(f"  WROTE {filename}")
        print(f"  HASH -> old {old}")
        print(f"  HASH -> new {new}")
        self.audit.log(self.current_user, "WRITE", filename, "SUCCESS")

    def delete_file(self, filename):
        path = self._safe_path(filename)
        if filename not in self.metadata:
            raise SecurityError(f"{filename} does not exist")
        self.check_access("DELETE", filename, "w")
        # Secure delete: overwrite with random bytes several times, then remove.
        size = os.path.getsize(path)
        with open(path, "r+b") as f:
            for i in range(SECURE_DELETE_PASSES):
                f.seek(0)
                f.write(os.urandom(max(size, 1)))
                f.flush()
                os.fsync(f.fileno())
                print(f"  SECURE DELETE pass {i + 1}/{SECURE_DELETE_PASSES}: overwritten with random data")
        os.remove(path)
        del self.metadata[filename]
        self._save_metadata()
        print(f"  DELETED {filename}  (exists on disk: {os.path.exists(path)})")
        self.audit.log(self.current_user, "DELETE", filename, "SUCCESS", "secure delete, 3 passes")

    def execute_file(self, filename):
        """Simulated execute: only checks the 'x' bit; nothing is actually run."""
        self._safe_path(filename)
        if filename not in self.metadata:
            raise SecurityError(f"{filename} does not exist")
        self.check_access("EXECUTE", filename, "x")
        print(f"  EXECUTE {filename}: simulated run (no code executed)")
        self.audit.log(self.current_user, "EXECUTE", filename, "SUCCESS")

    # ---------------- reports ----------------
    def mode_string(self, filename):
        m = self.metadata[filename]
        acl = m["role_acl"]
        octal = "".join(str(acl[r]) for r in ["Admin", "Doctor", "Nurse", "Guest"])
        return f"owner:{m['owner_perms']}  roles A/D/N/G:{octal}"

    def list_files(self):
        print(f"  {'File':<20}{'Owner':<10}{'Owner':<7}{'Admin':<7}{'Doctor':<8}{'Nurse':<7}{'Guest':<7}")
        for name, m in self.metadata.items():
            a = m["role_acl"]
            print(f"  {name:<20}{m['owner']:<10}{m['owner_perms']:<7}"
                  f"{a['Admin']}={octal_to_rwx(a['Admin']):<5}{a['Doctor']}={octal_to_rwx(a['Doctor']):<6}"
                  f"{a['Nurse']}={octal_to_rwx(a['Nurse']):<5}{a['Guest']}={octal_to_rwx(a['Guest']):<5}")

    def recently_modified(self, limit=5):
        rows = sorted(self.metadata.items(), key=lambda kv: kv[1]["modified_at"], reverse=True)
        print(f"  {'File':<20}{'Modified at':<22}{'By':<10}")
        for name, m in rows[:limit]:
            print(f"  {name:<20}{m['modified_at']:<22}{m['modified_by']:<10}")

    def view_audit(self):
        self._require_session()
        if "VIEW_AUDIT" not in role_permissions(self._role()):
            self._deny("VIEW_AUDIT", "audit.log.enc", f"RBAC violation: role {self._role()} cannot VIEW_AUDIT")
        print("  --- decrypted audit log (Admin view) ---")
        for e in self.audit.entries():
            print("  " + AuditLogger.format(e))
        ok, where = self.audit.verify_chain()
        print(f"  HASH CHAIN: {'INTACT' if ok else f'BROKEN at entry {where}'}")
        self.audit.log(self.current_user, "VIEW_AUDIT", "audit.log.enc", "SUCCESS")
