# CryptoVault AI

**Secure Digital Credential Management and Encryption Platform Using AES-256, RSA-2048, and SHA-256**

A production-grade cryptography project for final-year CSE students demonstrating secure credential management, hybrid encryption, integrity verification, and security monitoring.

---

## Features

| Module | Description |
|--------|-------------|
| **Authentication** | PBKDF2 password hashing, session management, account lockout |
| **Credential Vault** | AES-256-GCM encrypted storage with SHA-256 integrity |
| **AES Engine** | Encrypt/decrypt with 256-bit keys |
| **RSA Hybrid** | RSA-2048 key exchange + AES data encryption |
| **SHA-256 Integrity** | Hash generation and tamper detection |
| **Password Intelligence** | Strength scoring, entropy, AI suggestions |
| **Security Monitor** | Activity logs, failed login alerts, audit trail |
| **Encrypted Backup** | Create, export, and restore encrypted vault backups |
| **Admin Center** | User monitoring, security analytics, reports |

---

## Technology Stack

- **Frontend:** HTML5, CSS3, Bootstrap 5, JavaScript, Chart.js
- **Backend:** Python Flask
- **Database:** SQLite
- **Cryptography:** AES-256-GCM, RSA-2048-OAEP, SHA-256, PBKDF2-HMAC-SHA256

---

## Quick Start

### Prerequisites

- Python 3.10+
- pip

### Installation

```bash
cd cryptovault-ai
python -m venv venv

# Windows
venv\Scripts\activate

# Linux/macOS
source venv/bin/activate

pip install -r requirements.txt
python run.py
```

Open **http://localhost:5000** in your browser.

### Default Admin Credentials

| Field | Value |
|-------|-------|
| Username | `admin` |
| Password | `Admin@123` |

> Change the default password after first login in production deployments.

---

## Project Structure

```
cryptovault-ai/
├── app/
│   ├── __init__.py          # Flask app factory
│   ├── config.py            # Configuration
│   ├── crypto/              # Cryptographic engines
│   │   ├── aes_engine.py
│   │   ├── rsa_engine.py
│   │   ├── hash_engine.py
│   │   ├── key_manager.py
│   │   └── password_intel.py
│   ├── models/
│   │   └── database.py      # SQLite schema & repositories
│   ├── routes/              # Flask blueprints
│   ├── services/            # Business logic
│   └── utils/               # Helpers
├── static/                  # CSS, JS
├── templates/               # HTML templates
├── tests/                   # pytest test suite
├── docs/                    # Documentation & diagrams
├── data/                    # SQLite database (auto-created)
├── requirements.txt
└── run.py
```

---

## Running Tests

```bash
pytest tests/ -v
```

---

## Security Architecture

1. **Passwords** — Hashed with PBKDF2-HMAC-SHA256 (600,000 iterations)
2. **Credentials** — Encrypted with AES-256-GCM using a key derived from the user's master password
3. **RSA Private Keys** — Encrypted with the user's AES-derived key before storage
4. **Integrity** — SHA-256 hashes detect credential tampering
5. **Sessions** — Encryption keys stored in server-side session (Base64 encoded)
6. **Account Lockout** — 5 failed attempts triggers 15-minute lockout

---

## Documentation

| Document | Location |
|----------|----------|
| IEEE Report | `docs/IEEE_REPORT.md` |
| Presentation (20 slides) | `docs/PRESENTATION.md` |
| Viva Q&A (50 questions) | `docs/VIVA_QA.md` |
| Diagrams | `docs/diagrams/` |
| Deployment Guide | `docs/DEPLOYMENT.md` |
| Screenshots Guide | `docs/SCREENSHOTS_GUIDE.md` |
| Database Design | `docs/DATABASE_DESIGN.md` |

---

## License

Academic project — CryptoVault AI © 2025
