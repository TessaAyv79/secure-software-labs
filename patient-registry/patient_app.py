# patient_app.py
# ---------------------------------------------------------------------------
# MCSC 6002 - Assignment 5 - Part B: Secure Mini Application
# Student: Nejla Ayvazoglu
#
# A console-based patient registry that applies the secure coding lessons
# from Part A. The user can:
#   1. Register a patient (numeric ID + name)
#   2. Search for a patient by ID
#   3. View the stored records exactly as they are saved on disk (encrypted)
#   4. Verify the integrity of every record
#   5. Exit
#
# Security requirements covered (CIA triad + secure coding):
#   Confidentiality -> patient names are encrypted with Fernet (AES-128-CBC +
#                      HMAC-SHA256) and decrypted ONLY when displayed.
#   Integrity       -> a SHA-256 hash is stored for each record and checked
#                      every time the record is read.
#   Input validation-> only numeric IDs are accepted; names are checked
#                      against an allow-list of safe characters.
#   Availability    -> expected input, file and encryption errors are handled
#                      gracefully; a damaged data file is never overwritten, and
#                      unexpected runtime errors are caught at the menu level.
#   Secure coding   -> no os.system, no subprocess, no eval, no pickle, no MD5,
#                      no hardcoded secrets (Bandit reports zero issues).
# ---------------------------------------------------------------------------

import hashlib                      # SHA-256 for record integrity
import hmac                         # compare_digest() for safe hash comparison
import json                         # Safe, human-readable data format (unlike pickle)
import re                           # Regular expression for name validation
from pathlib import Path            # Safe file path handling

from cryptography.fernet import Fernet, InvalidToken  # Authenticated encryption

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
DATA_FILE = Path("patients.json")   # Where the (encrypted) patient records are saved
KEY_FILE = Path("secret.key")       # Where the encryption key is saved (NOT in the code)

MAX_ID_LENGTH = 10                  # Longest allowed patient ID (prevents abuse)
MAX_NAME_LENGTH = 100               # Longest allowed patient name

# Allow-list for names: letters (including accented letters such as e, o, s),
# spaces, hyphens, apostrophes and dots. Everything else is rejected.
# Example valid names: "John Doe", "Mary-Jane O'Neil", "Nejla Ayvazoglu"
NAME_PATTERN = re.compile(r"^[A-Za-zÀ-ÖØ-öø-ÿĞğİıŞş .'\-]+$")


# ---------------------------------------------------------------------------
# Custom errors (used to stop an action safely without losing data)
# ---------------------------------------------------------------------------
class DataFileError(Exception):
    """Raised when patients.json exists but cannot be read safely."""


class MissingKeyError(Exception):
    """Raised when patient records exist but their encryption key is missing."""


# ---------------------------------------------------------------------------
# 1. CONFIDENTIALITY - Encryption key management
# ---------------------------------------------------------------------------
def load_or_create_key(key_file: Path = KEY_FILE, data_file: Path = DATA_FILE) -> bytes:
    """
    Return the encryption key.

    - If secret.key exists, load it.
    - If secret.key is missing AND there are no saved records yet, create a new
      random key (first run).
    - If secret.key is missing but patients.json already contains records, STOP.
      A new key could never decrypt the existing names, so silently creating one
      would make the data unreadable. The user must restore the original key.

    Why: Part A showed that a secret written in the source code (SECRET_KEY =
    "12345") is a vulnerability (Bandit B105). Here the key is generated
    randomly by Fernet and kept in a separate file, never in the code.
    """
    if key_file.exists():
        return key_file.read_bytes()

    if data_file.exists() and data_file.stat().st_size > 0:
        raise MissingKeyError(
            "secret.key was not found, but patient records already exist. "
            "A new key cannot decrypt them. Please restore the original secret.key."
        )

    key = Fernet.generate_key()     # 32 random bytes from a secure random source
    key_file.write_bytes(key)
    return key


def encrypt_name(name: str, fernet: Fernet) -> str:
    """Encrypt a patient name and return it as text that can be saved in JSON."""
    return fernet.encrypt(name.encode("utf-8")).decode("utf-8")


def decrypt_name(token: str, fernet: Fernet) -> str:
    """Decrypt an encrypted name. Only called when a name must be displayed."""
    return fernet.decrypt(token.encode("utf-8")).decode("utf-8")


# ---------------------------------------------------------------------------
# 2. INTEGRITY - SHA-256 hash for each record
# ---------------------------------------------------------------------------
def compute_record_hash(patient_id: str, encrypted_name: str) -> str:
    """
    Create a SHA-256 hash from the patient ID and the encrypted name.

    Why: If someone edits patients.json by hand (for example, changes the ID or
    swaps an encrypted name), the stored hash will no longer match the newly
    computed hash, and the program will detect the change.
    Part A replaced weak MD5 (Bandit B324) - here we use SHA-256 from the start.
    """
    record_text = f"{patient_id}|{encrypted_name}"
    return hashlib.sha256(record_text.encode("utf-8")).hexdigest()


def is_record_intact(patient_id: str, record: dict) -> bool:
    """Return True if the stored hash matches a freshly computed hash."""
    expected = compute_record_hash(patient_id, record.get("name", ""))
    # compare_digest() compares in constant time (no timing leaks), as in Part A.
    return hmac.compare_digest(expected, record.get("hash", ""))


# ---------------------------------------------------------------------------
# 3. INPUT VALIDATION
# ---------------------------------------------------------------------------
def validate_patient_id(patient_id: str) -> bool:
    """
    Accept ONLY numeric IDs with 1 to MAX_ID_LENGTH digits.

    Examples:  "101" -> True     "abc" -> False    "" -> False
               "-5"  -> False    "1; whoami" -> False    "12.5" -> False
    isascii() blocks non-English digits such as Arabic-Indic numerals.
    """
    return (
        isinstance(patient_id, str)
        and patient_id.isascii()
        and patient_id.isdigit()
        and 1 <= len(patient_id) <= MAX_ID_LENGTH
    )


def validate_name(name: str) -> bool:
    """
    Accept only names made of safe characters (max 100 chars) that contain at
    least one letter. "..." or "--" are rejected even though the characters
    themselves are allowed.
    """
    return (
        isinstance(name, str)
        and 0 < len(name.strip()) <= MAX_NAME_LENGTH
        and bool(NAME_PATTERN.match(name.strip()))
        and any(ch.isalpha() for ch in name)
    )


# ---------------------------------------------------------------------------
# 4. AVAILABILITY - Safe file reading and writing
# ---------------------------------------------------------------------------
def load_records(data_file: Path = DATA_FILE) -> dict:
    """
    Load all records from the JSON file.

      - If the file does not exist yet -> start with an empty registry.
      - If the file exists but is damaged or unreadable -> raise DataFileError.
        The caller stops the current action and shows a safe message.

    Why: returning an empty registry for a damaged file would let the next
    registration OVERWRITE the damaged file and lose every existing record.
    Availability means the data must stay available, not only the program.
    """
    if not data_file.exists():
        return {}
    try:
        with open(data_file, "r", encoding="utf-8") as file:
            data = json.load(file)
    except json.JSONDecodeError as exc:
        raise DataFileError("Patient data file is damaged. Existing data has been preserved.") from exc
    except OSError as exc:
        raise DataFileError("Patient data file could not be read. Please try again.") from exc

    if not isinstance(data, dict):
        raise DataFileError("Patient data file has an unexpected format. Existing data has been preserved.")
    return data


def save_records(records: dict, data_file: Path = DATA_FILE) -> bool:
    """
    Save all records to the JSON file. Returns True on success.

    The data is first written to a temporary file and then renamed. This
    reduces the risk of leaving a half-written, corrupted file if the program
    is interrupted while saving.
    """
    temp_file = data_file.with_suffix(".tmp")
    try:
        with open(temp_file, "w", encoding="utf-8") as file:
            json.dump(records, file, indent=4)
        temp_file.replace(data_file)
        return True
    except OSError:
        print("Error: could not save the data. Please try again.")
        return False


# ---------------------------------------------------------------------------
# Core features: register and search
# ---------------------------------------------------------------------------
def register_patient(patient_id: str, name: str, fernet: Fernet,
                     data_file: Path = DATA_FILE) -> str:
    """Validate, encrypt, hash and save a new patient. Returns a status message."""
    patient_id = patient_id.strip()
    name = name.strip()

    if not validate_patient_id(patient_id):
        return "Invalid patient ID. Only numbers (1-10 digits) are allowed."
    if not validate_name(name):
        return "Invalid name. Use letters, spaces, hyphens, apostrophes or dots only."

    try:
        records = load_records(data_file)
    except DataFileError as error:
        return f"{error} Registration cancelled."

    if patient_id in records:
        return f"Patient ID {patient_id} already exists. Registration cancelled."

    encrypted = encrypt_name(name, fernet)                     # Confidentiality
    records[patient_id] = {
        "name": encrypted,
        "hash": compute_record_hash(patient_id, encrypted),    # Integrity
    }

    if save_records(records, data_file):
        return f"Patient {patient_id} registered successfully."
    return "Registration failed. Please try again."


def search_patient(patient_id: str, fernet: Fernet,
                   data_file: Path = DATA_FILE) -> str:
    """Find a patient by ID, check integrity, then decrypt and return the name."""
    patient_id = patient_id.strip()

    if not validate_patient_id(patient_id):
        return "Invalid patient ID. Only numbers (1-10 digits) are allowed."

    try:
        records = load_records(data_file)
    except DataFileError as error:
        return str(error)

    record = records.get(patient_id)
    if record is None:
        return "Patient not found."

    # Integrity check BEFORE showing anything to the user.
    if not is_record_intact(patient_id, record):
        return "Integrity check FAILED: this record has been modified. Data not shown."

    try:
        name = decrypt_name(record["name"], fernet)            # Decrypt only to display
    except (InvalidToken, KeyError, TypeError):
        return "Could not decrypt this record (wrong key or damaged data)."

    return f"Patient ID: {patient_id} | Name: {name}"


def show_stored_records(data_file: Path = DATA_FILE) -> None:
    """Print the records exactly as stored on disk, to prove names are encrypted."""
    try:
        records = load_records(data_file)
    except DataFileError as error:
        print(error)
        return
    if not records:
        print("No records stored yet.")
        return
    print("\n--- Stored records (as saved in patients.json) ---")
    for patient_id, record in records.items():
        print(f"ID: {patient_id}")
        print(f"  Encrypted name : {record.get('name', '')[:60]}...")
        print(f"  SHA-256 hash   : {record.get('hash', '')}")


def verify_all_records(data_file: Path = DATA_FILE) -> None:
    """Check the SHA-256 hash of every record and report the result."""
    try:
        records = load_records(data_file)
    except DataFileError as error:
        print(error)
        return
    if not records:
        print("No records stored yet.")
        return
    print("\n--- Integrity verification (SHA-256) ---")
    for patient_id, record in records.items():
        status = "OK" if is_record_intact(patient_id, record) else "TAMPERED"
        print(f"ID {patient_id}: {status}")


# ---------------------------------------------------------------------------
# Console menu
# ---------------------------------------------------------------------------
MENU = """
========= Secure Patient Registry =========
1. Register a new patient
2. Search for a patient by ID
3. View stored records (encrypted form)
4. Verify integrity of all records
5. Exit
==========================================="""


def main() -> None:
    """Run the menu loop. Expected errors are handled; unexpected ones are caught at menu level."""
    try:
        fernet = Fernet(load_or_create_key())
    except MissingKeyError as error:
        print(f"Error: {error} The program will close safely.")
        return
    except (OSError, ValueError):
        print("Error: the encryption key could not be loaded. The program will close safely.")
        return

    while True:
        try:
            print(MENU)
            choice = input("Choose an option (1-5): ").strip()

            if choice == "1":
                pid = input("Enter patient ID (numbers only): ")
                name = input("Enter patient name: ")
                print(register_patient(pid, name, fernet))
            elif choice == "2":
                pid = input("Enter patient ID to search: ")
                print(search_patient(pid, fernet))
            elif choice == "3":
                show_stored_records()
            elif choice == "4":
                verify_all_records()
            elif choice == "5":
                print("Goodbye.")
                break
            else:
                print("Invalid option. Please enter a number from 1 to 5.")

        except (KeyboardInterrupt, EOFError):
            # Ctrl+C or closed input: exit cleanly without a crash trace.
            print("\nProgram stopped by user. Goodbye.")
            break
        except Exception:  # Last safety net: show a generic message, keep running.
            print("An unexpected error occurred. Returning to the menu.")


if __name__ == "__main__":
    main()
