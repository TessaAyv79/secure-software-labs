"""
Lab 1 - DevSecOps Fundamentals & SDLC Security Integration
Secure data storage and integrity verification for users.json

Author: Nejla Ayvazoglu
Course: MCSC 6002 - Cybersecurity Architecture, Design, and Secure Software Development
"""

import hashlib
import json
import os
import shutil

from cryptography.fernet import Fernet, InvalidToken

USERS_FILE = "users.json"
BACKUP_FILE = "users_original.json"
TAMPERED_FILE = "users_tampered.json"
KEY_FILE = "secret.key"
FIELDS = ("username", "password", "email")


# ---------------------------------------------------------------
# Step 1: File handling and user input (Task 2a)
# ---------------------------------------------------------------

def load_users(path):
    """Read a list of user records from a JSON file."""
    if not os.path.exists(path):
        print(f"[!] File not found: {path}")
        return []
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def save_users(path, users):
    """Write a list of user records to a JSON file."""
    with open(path, "w", encoding="utf-8") as f:
        json.dump(users, f, indent=4)


def backup_original(src, dst):
    """Keep an untouched copy of the original file before changing it."""
    if not os.path.exists(dst):
        shutil.copy(src, dst)
        print(f"[+] Backup created: {dst}")


def get_user_input():
    """Ask the user for a new account and return it as a record."""
    username = input("Username: ").strip()
    password = input("Password: ").strip()
    email = input("Email: ").strip()
    return {"username": username, "password": password, "email": email}


# ---------------------------------------------------------------
# Step 2: Integrity values (Task 2c)
# ---------------------------------------------------------------

def compute_record_hash(user):
    """Return the SHA-256 hash of a whole record (plaintext fields)."""
    data = {field: user[field] for field in FIELDS}
    text = json.dumps(data, sort_keys=True)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def compute_field_hashes(user):
    """Return a SHA-256 hash for each field, to find what changed."""
    return {
        field: hashlib.sha256(user[field].encode("utf-8")).hexdigest()
        for field in FIELDS
    }


# ---------------------------------------------------------------
# Step 3: Encryption of sensitive data (Task 2b)
# ---------------------------------------------------------------

def load_or_create_key(path=KEY_FILE):
    """Load the Fernet key, or create one the first time."""
    if os.path.exists(path):
        with open(path, "rb") as f:
            return f.read()
    key = Fernet.generate_key()
    with open(path, "wb") as f:
        f.write(key)
    print(f"[+] New encryption key created: {path}")
    return key


def encrypt_password(fernet, password):
    """Encrypt a plaintext password and return it as text."""
    return fernet.encrypt(password.encode("utf-8")).decode("utf-8")


def decrypt_password(fernet, token):
    """Decrypt an encrypted password back to plaintext."""
    return fernet.decrypt(token.encode("utf-8")).decode("utf-8")


def secure_record(fernet, user):
    """Hash the plaintext record FIRST, then encrypt the password."""
    secured = dict(user)
    secured["hash"] = compute_record_hash(user)
    secured["field_hashes"] = compute_field_hashes(user)
    secured["password"] = encrypt_password(fernet, user["password"])
    return secured


def secure_store(fernet, users):
    """Secure every record that is not secured yet."""
    result = []
    for user in users:
        if "hash" in user:          # already secured, skip
            result.append(user)
        else:
            result.append(secure_record(fernet, user))
    return result


# ---------------------------------------------------------------
# Step 4: Integrity verification (Task 2d and Task 4)
# ---------------------------------------------------------------

def to_plaintext(fernet, stored):
    """Rebuild the plaintext record; flag a password that cannot be decrypted."""
    plain = {field: stored[field] for field in FIELDS}
    try:
        plain["password"] = decrypt_password(fernet, stored["password"])
    except InvalidToken:
        plain["password"] = "<cannot be decrypted>"
    return plain


def find_changed_fields(stored, candidate):
    """Compare field hashes and return the names of changed fields."""
    new_hashes = compute_field_hashes(candidate)
    return [f"{f} changed" for f in FIELDS
            if new_hashes[f] != stored["field_hashes"][f]]


def check_record(stored, candidate):
    """Return (ok, changed_fields) for one record."""
    if compute_record_hash(candidate) == stored["hash"]:
        return True, []
    return False, find_changed_fields(stored, candidate)


def verify_stored_file(fernet, stored_users):
    """Task 2d: verify users.json itself when it is read."""
    results = {}
    for stored in stored_users:
        candidate = to_plaintext(fernet, stored)
        results[stored["username"]] = check_record(stored, candidate)
    return results


def verify_against(stored_users, candidate_users):
    """Task 4: compare another dataset with the stored hashes."""
    candidates = {u["username"]: u for u in candidate_users}
    results = {}
    for stored in stored_users:
        name = stored["username"]
        if name not in candidates:
            results[name] = (False, ["record deleted"])
        else:
            results[name] = check_record(stored, candidates[name])
    for name in candidates.keys() - {s["username"] for s in stored_users}:
        results[name] = (False, ["record added"])
    return results


def print_report(title, results):
    """Print OK / FAILED for every record and a short summary."""
    print(f"\n=== {title} ===")
    for name, (ok, changes) in results.items():
        status = "OK" if ok else f"FAILED -> {', '.join(changes)}"
        print(f"  {name:8} {status}")
    failed = sum(1 for ok, _ in results.values() if not ok)
    print(f"  Summary: {len(results) - failed} OK, {failed} tampered")


# ---------------------------------------------------------------
# Step 5: Adding a new user and the main menu
# ---------------------------------------------------------------

def is_valid_user(user):
    """Basic input validation for a new account."""
    if not all(user[field] for field in FIELDS):
        print("[!] All fields are required.")
        return False
    if "@" not in user["email"] or len(user["password"]) < 8:
        print("[!] Invalid email or password shorter than 8 characters.")
        return False
    return True


def add_new_user(fernet, users):
    """Task 2a: take user input and store it securely."""
    user = get_user_input()
    if any(u["username"] == user["username"] for u in users):
        print("[!] Username already exists.")
        return users
    if is_valid_user(user):
        users.append(secure_record(fernet, user))
        print(f"[+] User '{user['username']}' stored securely.")
    return users


def show_menu():
    """Print the menu options."""
    print("\n--- Lab 1: Secure Storage Menu ---")
    print("1. Secure users.json (encrypt + hash)")
    print("2. Add a new user")
    print("3. Verify integrity of users.json")
    print("4. Verify users_tampered.json")
    print("0. Exit")


def action_secure(fernet, users):
    """Menu 1: back up the original, then encrypt and hash."""
    backup_original(USERS_FILE, BACKUP_FILE)
    save_users(USERS_FILE, secure_store(fernet, users))
    print("[+] users.json encrypted and hashed.")


def action_add(fernet, users):
    """Menu 2: add a new user from input."""
    save_users(USERS_FILE, add_new_user(fernet, users))


def action_verify_stored(fernet, users):
    """Menu 3: verify users.json itself."""
    print_report("Integrity check: users.json",
                 verify_stored_file(fernet, users))


def action_verify_tampered(fernet, users):
    """Menu 4: verify users_tampered.json against stored hashes."""
    tampered = load_users(TAMPERED_FILE)
    print_report("Integrity check: users_tampered.json",
                 verify_against(users, tampered))


ACTIONS = {
    "1": action_secure,
    "2": action_add,
    "3": action_verify_stored,
    "4": action_verify_tampered,
}


def is_secured(users):
    """Check that every record has been secured with option 1."""
    return bool(users) and all(
        "hash" in u and "field_hashes" in u for u in users
    )


def handle_choice(choice, fernet):
    """Run the action that matches the menu choice."""
    action = ACTIONS.get(choice)
    if action is None:
        print("[!] Invalid option.")
        return
    users = load_users(USERS_FILE)
    if choice in ("3", "4") and not is_secured(users):
        print("[!] users.json is not secured yet. Run option 1 first.")
        return
    action(fernet, users)


def main():
    """Program entry point."""
    fernet = Fernet(load_or_create_key())
    while True:
        show_menu()
        choice = input("Choose an option: ").strip()
        if choice == "0":
            print("Goodbye.")
            break
        handle_choice(choice, fernet)


if __name__ == "__main__":
    main()
