# Secure Software Labs

**Small Python projects that each demonstrate a core application security control.**

> Coursework for *Cybersecurity Architecture, Design, and Secure Software Development*, Humber Polytechnic, 2026.

| Folder | What it demonstrates |
|---|---|
| `secure-storage/` | Protected storage and integrity checks for user records |
| `secure-file-system/` | Role-based access, Unix-style permissions, encrypted audit log, lockout after failed attempts |
| `integrity/` | SHA-256, HMAC, nonce-based replay protection and file tamper detection |
| `patient-registry/` | Patient registry with encrypted names, record hashes and strict input validation |

## Getting started

```bash
git clone https://github.com/TessaAyv79/secure-software-labs.git
cd secure-software-labs
pip install -r requirements.txt

cd patient-registry && python -m pytest       # 24 tests
cd ../integrity && python demo.py 4.4 auto    # tamper detection demo
```

## Limitations

These are teaching examples. Keys are created on the local machine at first run. A production
system would keep them in a key vault or HSM.

## Author

**Tessa Nejla Ayvazoglu** · Waterloo, ON
[LinkedIn](https://linkedin.com/in/tessa-nejla-ayvazoglu) · [GitHub](https://github.com/TessaAyv79)
