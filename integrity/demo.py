"""
Lab 5 demo - runs each task so it can be shown with a screenshot.
Author: Nejla Ayvazoglu

How to run:

    python demo.py 4.1                 Task 1: hash a string (asks for input)
    python demo.py 4.1 "Patient123"    Task 1 with the input on the command line
    python demo.py 4.2                 Task 2: HMAC - valid vs modified message
    python demo.py 4.3                 Task 3: NONCE replay protection
    python demo.py 4.4 baseline        Task 4, step 1: create files + store hashes
         (now open lab5_files/data.txt in Notepad, change something, save)
    python demo.py 4.4 check           Task 4, step 2: recompute and compare
    python demo.py 4.4 auto            Task 4 without manual editing (all steps)
    python demo.py sample              Section 5: sample execution output

All security logic is in integrity.py; this file prepares the inputs and
prints the results in a readable way.
"""

import json
import os
import sys
import time

import integrity as ig


def title(text):
    print("\n" + "=" * 78)
    print(" " + text)
    print("=" * 78)


def step(text):
    print(f"\n--- {text}")


# Folder with the files watched in Task 4 (next to this script).
FILES_DIR = os.path.join(ig.BASE_DIR, "lab5_files")
DATA_FILE = os.path.join(FILES_DIR, "data.txt")
APP_FILE = os.path.join(FILES_DIR, "app.py")


# ===========================================================================
# 4.1 TASK 1 - HASHING OF STRINGS
# ===========================================================================
def task_4_1(args):
    title("4.1 Task 1: Hashing of strings (SHA-256)")
    # Requirement: accept a string input. Use the command-line argument if
    # one was given, otherwise ask the user to type it.
    text = args[0] if args else input("  Enter a string to hash: ")

    step("Original input and its hash")
    print(f"  Input : {text}")
    print(f"  SHA-256: {ig.sha256_hex(text)}")
    print(f"  Length : {len(ig.sha256_hex(text))} hex characters = 256 bits, whatever the input size")

    # Same input -> same hash (deterministic), needed for verification.
    step("Same input again (deterministic)")
    print(f"  Input : {text}")
    print(f"  SHA-256: {ig.sha256_hex(text)}")

    # Avalanche effect: change one character and about half the bits change.
    step("Avalanche effect: one character changed")
    a, b = "Patient123", "Patient124"
    ha, hb = ig.sha256_hex(a), ig.sha256_hex(b)
    print(f"  {a}: {ha}")
    print(f"  {b}: {hb}")
    print(f"  bits that differ: {ig.bits_different(ha, hb)} of 256 (~128 expected)")


# ===========================================================================
# 4.2 TASK 2 - MESSAGE AUTHENTICATION CODE
# ===========================================================================
def task_4_2():
    title("4.2 Task 2: Message Authentication Code (HMAC-SHA256)")
    key = ig.load_or_create_key()
    # The key is never printed - only its size and where it came from.
    source = "environment variable LAB5_HMAC_KEY" if os.environ.get("LAB5_HMAC_KEY") else "lab5_state/hmac.key"
    print(f"  Secret key: {len(key) * 8}-bit random key loaded from {source} (not printed)")

    message = "PatientID=123; BP=120/80; Medication=Metformin 500mg"
    mac = ig.make_mac(message, key)

    step("Sender: generate the MAC")
    print(f"  Message: {message}")
    print(f"  HMAC   : {mac}")

    step("Receiver: valid message -> verification succeeds")
    print(f"  Message: {message}")
    print(f"  MAC Verified: {ig.verify_mac(message, mac, key)}")

    # An attacker changes the dose but cannot produce a new MAC without the key.
    step("Receiver: modified message -> verification fails")
    tampered = message.replace("500mg", "5000mg")
    print(f"  Message: {tampered}")
    print(f"  MAC Verified: {ig.verify_mac(tampered, mac, key)}")

    # Why a plain hash is not enough: the attacker recomputes the hash.
    step("Why a plain hash is not enough")
    attacker_hash = ig.sha256_hex(tampered)          # anyone can do this
    print(f"  Attacker sends tampered message + its new SHA-256: {attacker_hash[:32]}...")
    print(f"  Hash check passes : {ig.sha256_hex(tampered) == attacker_hash}   <- tampering NOT detected")
    attacker_mac = ig.make_mac(tampered, b"attacker-guessed-key")
    print(f"  Attacker's MAC with a guessed key -> MAC Verified: {ig.verify_mac(tampered, attacker_mac, key)}   <- detected")


# ===========================================================================
# 4.3 TASK 3 - NONCE FOR REPLAY PROTECTION
# ===========================================================================
def task_4_3():
    title("4.3 Task 3: NONCE for replay protection")
    key = ig.load_or_create_key()
    # Start with an empty nonce store so the demo gives the same result every run.
    if os.path.exists(ig.NONCE_FILE):
        os.remove(ig.NONCE_FILE)
    server = ig.ReplayGuard(key, max_age=300)

    step("Client sends Request 1 (new random NONCE)")
    req1 = server.build_request("POST", "/prescriptions", "patient=123&drug=Metformin&dose=500mg")
    print(f"  Nonce: {req1['nonce']}  timestamp: {req1['timestamp']}")
    ok, reason = server.check_request(req1)
    print(f"  Request 1 -> {reason}")

    # The attacker captured Request 1 and sends exactly the same thing again.
    step("Attacker replays the captured Request 1")
    ok, reason = server.check_request(dict(req1))
    print(f"  Request 1 -> {reason}")

    step("Client sends Request 2 (a new NONCE is generated per request)")
    req2 = server.build_request("POST", "/prescriptions", "patient=123&drug=Metformin&dose=500mg")
    print(f"  Nonce: {req2['nonce']}")
    ok, reason = server.check_request(req2)
    print(f"  Request 2 -> {reason}")

    # The attacker tries to get around the check by putting a fresh nonce in.
    step("Attacker replays Request 1 with a new NONCE swapped in")
    forged = dict(req1, nonce=ig.ReplayGuard.new_nonce())
    print(f"  Nonce: {forged['nonce']}")
    ok, reason = server.check_request(forged)
    print(f"  Request 1' -> {reason}")

    # A request signed 10 minutes ago: correct MAC, unused nonce, but too old.
    step("Old request sent 10 minutes later")
    old = server.build_request("POST", "/prescriptions", "patient=123&drug=Metformin&dose=500mg",
                               timestamp=time.time() - 600)
    ok, reason = server.check_request(old)
    print(f"  Old request -> {reason}")

    # Used nonces are saved to disk, so a server restart does not reset them.
    step("Server restarts, attacker replays Request 1 again")
    restarted = ig.ReplayGuard(key, max_age=300)
    ok, reason = restarted.check_request(dict(req1))
    print(f"  Request 1 -> {reason}")
    print(f"  Stored used nonces: {len(restarted.used)} (in lab5_state/used_nonces.json)")


# ===========================================================================
# 4.4 TASK 4 - FILE / SOFTWARE TAMPERING DETECTION
# ===========================================================================
def create_sample_files():
    os.makedirs(FILES_DIR, exist_ok=True)
    with open(DATA_FILE, "w", encoding="utf-8") as f:
        f.write("PatientID,Name,BloodType,Allergy\n123,John Smith,O+,Penicillin\n")
    with open(APP_FILE, "w", encoding="utf-8") as f:
        f.write('def dose_limit_mg():\n    return 2000   # maximum daily dose\n')


def task_4_4_baseline(monitor):
    title("4.4 Task 4 (step 1): Generate and store file hashes")
    create_sample_files()
    entries = monitor.create_baseline([DATA_FILE, APP_FILE])
    for name, e in entries.items():
        print(f"  {name:<9} Original Hash: {e['sha256']}")
    print(f"\n  Baseline stored in lab5_state/file_hashes.json (protected with HMAC)")
    print(f"  Now modify the file manually, e.g. open {DATA_FILE}")
    print("  in Notepad, change 'Penicillin' to 'None', save, then run:  python demo.py 4.4 check")


def task_4_4_check(monitor):
    title("4.4 Task 4 (step 2): Recompute and compare hashes")
    results, manifest_ok = monitor.check()
    if not manifest_ok:
        print("\n  !!! ALERT: the stored hash list itself was modified - baseline cannot be trusted!")
    for name, original, new, status in results:
        print(f"\n  File: {name}")
        print(f"  Original Hash: {original}")
        print(f"  New Hash:      {new}")
        if status == "TAMPERED":
            print(f"  → ALERT: File has been tampered!   [{ig.now()}]")
        elif status == "MISSING":
            print("  → ALERT: File is missing!")
        else:
            print("  → OK: File unchanged")


def task_4_4_auto(monitor):
    """All steps in one run, for a quick check without manual editing."""
    task_4_4_baseline(monitor)
    step("Simulating an attacker: allergy removed in data.txt, dose limit changed in app.py")
    with open(DATA_FILE, "w", encoding="utf-8") as f:
        f.write("PatientID,Name,BloodType,Allergy\n123,John Smith,O+,None\n")
    with open(APP_FILE, "w", encoding="utf-8") as f:
        f.write('def dose_limit_mg():\n    return 20000   # maximum daily dose\n')
    task_4_4_check(monitor)

    # The attacker also tries to hide the change by editing the stored hash.
    step("Attacker updates the stored hash of data.txt to hide the change")
    with open(ig.MANIFEST_FILE) as f:
        data = json.load(f)
    data["files"]["data.txt"]["sha256"] = ig.sha256_file(DATA_FILE)
    with open(ig.MANIFEST_FILE, "w") as f:
        json.dump(data, f, indent=2)
    _, manifest_ok = monitor.load_baseline()
    print(f"  Hash list HMAC valid: {manifest_ok}  -> "
          f"{'ALERT: hash list was tampered with!' if not manifest_ok else 'not detected'}")


def task_4_4(args):
    monitor = ig.FileIntegrityMonitor(ig.load_or_create_key())
    mode = args[0] if args else "auto"
    if mode == "baseline":
        task_4_4_baseline(monitor)
    elif mode == "check":
        task_4_4_check(monitor)
    else:
        task_4_4_auto(monitor)


# ===========================================================================
# SECTION 5 - SAMPLE EXECUTION OUTPUT (same format as the lab sheet)
# ===========================================================================
def sample():
    title("5. Sample Execution Output")
    key = ig.load_or_create_key()

    text = "Patient123"
    print(f"Input: {text}")
    print(f"Hash: {ig.sha256_hex(text)}")

    mac = ig.make_mac(text, key)
    print(f"\nMAC Verified: {ig.verify_mac(text, mac, key)}")
    print(f"\nModified Message → MAC Verified: {ig.verify_mac('Patient124', mac, key)}")

    if os.path.exists(ig.NONCE_FILE):
        os.remove(ig.NONCE_FILE)
    guard = ig.ReplayGuard(key)
    req = guard.build_request("GET", "/patient/123", "")
    print(f"\nNonce: {req['nonce']} → {guard.check_request(req)[1]}")
    print(f"Nonce {req['nonce']} → {guard.check_request(dict(req))[1]}")

    monitor = ig.FileIntegrityMonitor(key)
    create_sample_files()
    monitor.create_baseline([DATA_FILE])
    original = ig.sha256_file(DATA_FILE)
    with open(DATA_FILE, "a", encoding="utf-8") as f:
        f.write("124,Jane Doe,A-,None\n")
    new = ig.sha256_file(DATA_FILE)
    print("\nFile Integrity Check:")
    print(f"Original Hash: {original}")
    print(f"New Hash: {new}")
    if new != original:
        print("→ ALERT: File tampered!")


if __name__ == "__main__":
    # Windows terminals sometimes cannot print the arrow character → ;
    # reconfigure stdout to UTF-8 so the output looks like the lab sheet.
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except AttributeError:
        pass
    section = sys.argv[1] if len(sys.argv) > 1 else ""
    rest = sys.argv[2:]
    if section == "4.1":
        task_4_1(rest)
    elif section == "4.2":
        task_4_2()
    elif section == "4.3":
        task_4_3()
    elif section == "4.4":
        task_4_4(rest)
    elif section == "sample":
        sample()
    elif section == "all":
        task_4_1(["Patient123"]); task_4_2(); task_4_3(); task_4_4(["auto"]); sample()
    else:
        print(__doc__)
