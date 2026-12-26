"""
Lab 3 demo - run one section at a time and take screenshots.

    python demo.py 4.1     RBAC, role hierarchy, authentication
    python demo.py 4.2     Unix-style permission checks + deny
    python demo.py 4.3     Create / read / write / delete (+ execute)
    python demo.py 4.4     SHA-256 generation, secure storage, tamper detection
    python demo.py 4.5     Encrypted, hash-chained audit log
    python demo.py 4.6     Unauthorized access detection + lock after 3 attempts
    python demo.py all     everything

Every section starts from a clean secure_storage/ folder so results are repeatable.
"""

import contextlib
import io
import json
import os
import shutil
import sys

import secure_fs as sfs
from secure_fs import SecureFileSystem, SecurityError, role_permissions, ROLE_HIERARCHY, DEMO_USERS


def pw(user):
    return DEMO_USERS[user][1]


def title(text):
    print("\n" + "=" * 78)
    print(" " + text)
    print("=" * 78)


def step(text):
    print(f"\n--- {text}")


def attempt(func, *args):
    try:
        return func(*args)
    except SecurityError as e:
        print(f"  BLOCKED: {e}")


def fresh():
    if os.path.exists(sfs.BASE_DIR):
        shutil.rmtree(sfs.BASE_DIR)
    return SecureFileSystem()


def as_user(fs, user):
    fs.logout()
    fs.login(user, pw(user))


def seed(fs):
    """Create the standard demo files as doctor1 (output hidden to keep screenshots short)."""
    with contextlib.redirect_stdout(io.StringIO()):
        _seed(fs)
    print("  (setup: doctor1 created patient_john.txt, lab_results.csv, visiting_hours.txt, report_job.sh)")


def _seed(fs):
    as_user(fs, "doctor1")
    fs.create_file("patient_john.txt", "Patient: John Smith\nDiagnosis: Hypertension\nBP: 150/95\n",
                   "rw-", {"Admin": 6, "Doctor": 6, "Nurse": 4, "Guest": 0})
    fs.create_file("lab_results.csv", "patient,test,value\nJohn,HbA1c,6.1\n",
                   "rw-", {"Admin": 6, "Doctor": 6, "Nurse": 6, "Guest": 0})
    fs.create_file("visiting_hours.txt", "Visiting hours: 10:00-20:00\n",
                   "rw-", {"Admin": 6, "Doctor": 6, "Nurse": 6, "Guest": 4})
    fs.create_file("report_job.sh", "echo 'generate weekly report'\n",
                   "rwx", {"Admin": 7, "Doctor": 5, "Nurse": 4, "Guest": 0})
    fs.logout()


# ---------------------------------------------------------------------------
def section_4_1():
    title("4.1 Role-Based Access Control: roles, hierarchy, authentication")
    fs = fresh()

    step("Role hierarchy (lowest -> highest); each role inherits the permissions below it")
    print("  " + "  <  ".join(ROLE_HIERARCHY))
    print(f"\n  {'Role':<8}{'Permissions (inherited + own)'}")
    for r in reversed(ROLE_HIERARCHY):
        print(f"  {r:<8}{', '.join(sorted(role_permissions(r)))}")

    step("Users and roles (passwords stored as bcrypt hashes, never in plain text)")
    for name, u in fs.users.items():
        print(f"  {name:<8} role={u['role']:<7} hash={u['password_hash'][:29]}...")

    step("Authentication: correct and wrong password")
    fs.login("doctor1", pw("doctor1"))
    fs.logout()
    fs.login("nurse1", "wrong-password")

    step("Each role tries the same actions -> results follow the hierarchy")
    seed(fs)
    for user in ["guest1", "nurse1", "doctor1", "admin1"]:
        as_user(fs, user)
        print(f"\n  >> {user} ({fs.users[user]['role']})")
        attempt(fs.read_file, "visiting_hours.txt")
        attempt(fs.write_file, "visiting_hours.txt", f"Visiting hours updated by {user}\n")
        attempt(fs.create_file, f"note_{user}.txt", "new note")
        # reset counters so the role comparison is not interrupted by a lock
        fs.users[user]["failed_attempts"] = 0
        fs._save_users()
    fs.logout()

    step("Summary: role x action matrix (RBAC layer only)")
    actions = ["READ", "WRITE", "CREATE", "EXECUTE", "DELETE", "VIEW_AUDIT", "UNLOCK_USER"]
    print("  " + f"{'Role':<8}" + "".join(f"{a:<12}" for a in actions))
    for r in reversed(ROLE_HIERARCHY):
        perms = role_permissions(r)
        print("  " + f"{r:<8}" + "".join(f"{('yes' if a in perms else '-'):<12}" for a in actions))


def section_4_2():
    title("4.2 Unix-style file permission model")
    fs = fresh()
    seed(fs)

    step("Every file stores an owner, owner rwx bits and an octal ACL per role")
    fs.list_files()
    print("\n  Example: patient_john.txt -> Owner: doctor1 -> Permissions: rw-")

    step("Permission checks before every operation (RBAC first, then the file bits)")
    as_user(fs, "doctor1")
    attempt(fs.read_file, "patient_john.txt")
    as_user(fs, "nurse1")
    attempt(fs.read_file, "patient_john.txt")

    step("Deny access if privileges are insufficient")
    as_user(fs, "nurse1")
    attempt(fs.write_file, "patient_john.txt", "Nurse edit")       # Nurse ACL = 4 (r--)
    as_user(fs, "guest1")
    attempt(fs.read_file, "patient_john.txt")                      # Guest ACL = 0 (---)
    as_user(fs, "doctor1")
    attempt(fs.execute_file, "patient_john.txt")                   # owner bits rw- (no x)
    fs.logout()


def section_4_3():
    title("4.3 Secure file operations: create / read / write / delete")
    fs = fresh()
    seed(fs)

    step("(a) CREATE - doctor1 allowed, nurse1 denied by RBAC")
    as_user(fs, "doctor1")
    attempt(fs.create_file, "discharge_mary.txt", "Patient: Mary Lee\nStatus: discharged\n")
    as_user(fs, "nurse1")
    attempt(fs.create_file, "nurse_note.txt", "note")

    step("(b) READ - nurse1 allowed on lab_results.csv, guest1 denied")
    as_user(fs, "nurse1")
    attempt(fs.read_file, "lab_results.csv")
    as_user(fs, "guest1")
    attempt(fs.read_file, "lab_results.csv")

    step("(c) WRITE - nurse1 allowed on lab_results.csv (ACL 6), denied on patient_john.txt (ACL 4)")
    as_user(fs, "nurse1")
    attempt(fs.write_file, "lab_results.csv", "patient,test,value\nJohn,HbA1c,6.3\n")
    attempt(fs.write_file, "patient_john.txt", "tampered by nurse")

    step("(d) DELETE - doctor1 denied by RBAC, admin1 allowed (secure delete)")
    as_user(fs, "doctor1")
    attempt(fs.delete_file, "discharge_mary.txt")
    as_user(fs, "admin1")
    attempt(fs.delete_file, "discharge_mary.txt")

    step("Extra: EXECUTE bit - doctor1 owns report_job.sh (rwx), nurse1 has r-- only")
    as_user(fs, "doctor1")
    attempt(fs.execute_file, "report_job.sh")
    as_user(fs, "nurse1")
    attempt(fs.execute_file, "report_job.sh")

    step("Extra: path traversal is blocked")
    as_user(fs, "doctor1")
    attempt(fs.create_file, "../../etc/passwd", "x")
    fs.logout()


def section_4_4():
    title("4.4 File integrity verification (SHA-256)")
    fs = fresh()

    step("HASH generation on creation and modification")
    as_user(fs, "doctor1")
    fs.create_file("patient_john.txt", "Patient: John Smith\nBP: 150/95\n")
    fs.write_file("patient_john.txt", "Patient: John Smith\nBP: 135/85\n")

    step("Secure hash storage: metadata.json is signed with HMAC-SHA256")
    with open(sfs.METADATA_FILE) as f:
        print("  " + f.read().replace("\n", "\n  "))

    step("Integrity verified on every READ -> MATCH")
    fs.read_file("patient_john.txt")

    step("Attacker edits the file directly on disk (outside the system)")
    with open(os.path.join(sfs.FILES_DIR, "patient_john.txt"), "a") as f:
        f.write("Diagnosis: NONE (falsified)\n")
    print("  file modified on disk")
    attempt(fs.read_file, "patient_john.txt")

    step("Recently modified files report")
    fs.recently_modified()

    step("Attacker edits the hash store (metadata.json) to hide the change")
    with open(sfs.METADATA_FILE) as f:
        data = json.load(f)
    data["files"]["patient_john.txt"]["sha256"] = "0" * 64
    with open(sfs.METADATA_FILE, "w") as f:
        json.dump(data, f, indent=2)
    print("  metadata.json modified; restarting the system...")
    SecureFileSystem()


def section_4_5():
    title("4.5 Audit logging (encrypted + hash-chained)")
    fs = fresh()
    seed(fs)
    as_user(fs, "nurse1")
    attempt(fs.read_file, "patient_john.txt")
    attempt(fs.write_file, "patient_john.txt", "x")
    as_user(fs, "guest1")
    attempt(fs.read_file, "patient_john.txt")

    step("What is on disk: audit.log.enc (encrypted, unreadable)")
    for line in fs.audit.raw_lines(3):
        print("  " + line[:90] + "...")

    step("Non-admin tries to read the log -> denied")
    as_user(fs, "doctor1")
    attempt(fs.view_audit)

    step("Admin view: decrypted log (timestamp | user | action | file | result)")
    as_user(fs, "admin1")
    fs.view_audit()

    step("Attacker deletes one log line to hide activity")
    with open(sfs.AUDIT_FILE, "rb") as f:
        lines = f.readlines()
    del lines[5]
    with open(sfs.AUDIT_FILE, "wb") as f:
        f.writelines(lines)
    ok, where = fs.audit.verify_chain()
    print(f"  HASH CHAIN: {'INTACT' if ok else f'BROKEN at entry {where} -> log tampering detected'}")


def section_4_6():
    title("4.6 Unauthorized access detection + lock after 3 failed attempts")
    fs = fresh()
    seed(fs)

    step("Permission violations by nurse1 (1/3, 2/3, 3/3 -> LOCKED)")
    as_user(fs, "nurse1")
    attempt(fs.write_file, "patient_john.txt", "x")
    attempt(fs.delete_file, "lab_results.csv")
    attempt(fs.create_file, "fake.txt", "x")
    step("Locked nurse1 tries a request that would normally be allowed")
    attempt(fs.read_file, "lab_results.csv")
    fs.login("nurse1", pw("nurse1"))

    step("Brute-force login on guest1 (3 wrong passwords -> LOCKED)")
    for guess in ["123456", "password", "guest"]:
        fs.login("guest1", guess)
    fs.login("guest1", pw("guest1"))

    step("Integrity breach detection")
    as_user(fs, "doctor1")
    with open(os.path.join(sfs.FILES_DIR, "lab_results.csv"), "a") as f:
        f.write("John,HbA1c,4.0\n")
    attempt(fs.read_file, "lab_results.csv")

    step("Only Admin can unlock accounts")
    attempt(fs.unlock_user, "nurse1")
    as_user(fs, "admin1")
    fs.unlock_user("nurse1")
    fs.unlock_user("guest1")
    as_user(fs, "nurse1")
    attempt(fs.read_file, "patient_john.txt")
    fs.logout()


SECTIONS = {"4.1": section_4_1, "4.2": section_4_2, "4.3": section_4_3,
            "4.4": section_4_4, "4.5": section_4_5, "4.6": section_4_6}

if __name__ == "__main__":
    choice = sys.argv[1] if len(sys.argv) > 1 else "all"
    if choice == "all":
        for f in SECTIONS.values():
            f()
    elif choice in SECTIONS:
        SECTIONS[choice]()
    else:
        print(__doc__)
