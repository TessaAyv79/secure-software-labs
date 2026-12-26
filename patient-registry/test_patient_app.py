# test_patient_app.py
# ---------------------------------------------------------------------------
# MCSC 6002 - Assignment 5 - Part B: Testing Requirement (pytest)
# Student: Nejla Ayvazoglu
#
# How to run (from the same folder as patient_app.py):
#     python -m pytest -v test_patient_app.py
#
# Each test uses pytest's "tmp_path" fixture: a fresh, empty temporary folder.
# This means the tests NEVER touch the real patients.json / secret.key files.
# ---------------------------------------------------------------------------

import json

import pytest
from cryptography.fernet import Fernet

import patient_app as app


@pytest.fixture
def fernet():
    """A fresh encryption object with a random key for each test."""
    return Fernet(Fernet.generate_key())


@pytest.fixture
def data_file(tmp_path):
    """Path to a temporary patients.json used only by the test."""
    return tmp_path / "patients.json"


# ---------------------------------------------------------------------------
# REQUIRED TEST 1 - Valid input
# ---------------------------------------------------------------------------
def test_valid_input_register_and_search(fernet, data_file):
    """A valid numeric ID and name are accepted, saved and found again."""
    result = app.register_patient("101", "John Doe", fernet, data_file)
    assert result == "Patient 101 registered successfully."

    found = app.search_patient("101", fernet, data_file)
    assert found == "Patient ID: 101 | Name: John Doe"


# ---------------------------------------------------------------------------
# REQUIRED TEST 2 - Invalid input (several bad IDs tested at once)
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("bad_id", ["abc", "", "-5", "12.5", "1; whoami", "../101", "12345678901"])
def test_invalid_patient_id_is_rejected(fernet, data_file, bad_id):
    """Non-numeric, empty, negative, injection-style or too-long IDs are rejected."""
    result = app.register_patient(bad_id, "John Doe", fernet, data_file)
    assert result.startswith("Invalid patient ID")
    assert not data_file.exists()      # Nothing was saved


@pytest.mark.parametrize("bad_name", ["", "   ", "...", "<script>alert(1)</script>", "Robert'); DROP TABLE--"])
def test_invalid_name_is_rejected(fernet, data_file, bad_name):
    """Empty names, names without letters, or names with unsafe characters are rejected."""
    result = app.register_patient("200", bad_name, fernet, data_file)
    assert result.startswith("Invalid name")


# ---------------------------------------------------------------------------
# EXTRA TESTS - prove the security requirements
# ---------------------------------------------------------------------------
def test_confidentiality_name_is_encrypted_on_disk(fernet, data_file):
    """The plain-text name must NOT appear anywhere in the saved file."""
    app.register_patient("102", "Jane Smith", fernet, data_file)
    raw_text = data_file.read_text(encoding="utf-8")
    assert "Jane Smith" not in raw_text


def test_integrity_tampering_is_detected(fernet, data_file):
    """If someone edits the saved file, the SHA-256 check must catch it."""
    app.register_patient("103", "Ali Veli", fernet, data_file)

    records = json.loads(data_file.read_text(encoding="utf-8"))
    records["103"]["hash"] = "0" * 64          # Simulate an attacker changing the record
    data_file.write_text(json.dumps(records), encoding="utf-8")

    result = app.search_patient("103", fernet, data_file)
    assert result.startswith("Integrity check FAILED")


def test_availability_damaged_file_does_not_crash(fernet, data_file):
    """A corrupted data file must not crash the program; a safe message is returned."""
    data_file.write_text("{ this is not valid json", encoding="utf-8")
    result = app.search_patient("101", fernet, data_file)
    assert result.startswith("Patient data file is damaged")


def test_availability_damaged_file_is_not_overwritten(fernet, data_file):
    """Registering a patient must NOT overwrite a damaged data file (no data loss)."""
    damaged = "{ this is not valid json"
    data_file.write_text(damaged, encoding="utf-8")

    result = app.register_patient("106", "New Patient", fernet, data_file)

    assert "Registration cancelled" in result
    assert data_file.read_text(encoding="utf-8") == damaged   # original file preserved


def test_duplicate_id_is_rejected(fernet, data_file):
    """The same patient ID cannot be registered twice."""
    app.register_patient("104", "Mary Major", fernet, data_file)
    result = app.register_patient("104", "Someone Else", fernet, data_file)
    assert "already exists" in result


def test_invalid_id_during_search_is_rejected(fernet, data_file):
    """Input validation also protects the search function."""
    result = app.search_patient("12a", fernet, data_file)
    assert result.startswith("Invalid patient ID")


def test_nonexistent_patient_returns_safe_message(fernet, data_file):
    """Searching for an ID that does not exist returns a clear message."""
    app.register_patient("107", "Ada Lovelace", fernet, data_file)
    assert app.search_patient("999", fernet, data_file) == "Patient not found."


def test_integrity_modified_encrypted_name_is_detected(fernet, data_file):
    """Changing the encrypted name itself (not only the hash) is detected by SHA-256."""
    app.register_patient("108", "Alan Turing", fernet, data_file)

    records = json.loads(data_file.read_text(encoding="utf-8"))
    token = records["108"]["name"]
    records["108"]["name"] = token[:-5] + ("A" if token[-5] != "A" else "B") + token[-4:]
    data_file.write_text(json.dumps(records), encoding="utf-8")

    result = app.search_patient("108", fernet, data_file)
    assert result.startswith("Integrity check FAILED")


def test_confidentiality_wrong_key_cannot_decrypt(fernet, data_file):
    """A different key cannot read the stored names (Fernet authenticates the key)."""
    app.register_patient("109", "Grace Hopper", fernet, data_file)
    other_key = Fernet(Fernet.generate_key())

    result = app.search_patient("109", other_key, data_file)
    assert result.startswith("Could not decrypt")


def test_missing_key_with_existing_records_is_refused(fernet, data_file, tmp_path):
    """If records exist but secret.key is missing, no new key is silently created."""
    app.register_patient("110", "Katherine Johnson", fernet, data_file)
    key_file = tmp_path / "secret.key"          # does not exist

    with pytest.raises(app.MissingKeyError):
        app.load_or_create_key(key_file, data_file)
    assert not key_file.exists()


def test_first_run_creates_key(tmp_path):
    """On the very first run (no records yet) a new key file is created."""
    key_file = tmp_path / "secret.key"
    key = app.load_or_create_key(key_file, tmp_path / "patients.json")
    assert key_file.exists()
    Fernet(key)                                   # raises if the key is not valid
