# Digital Evidence Chain of Custody System (DECCS)

Tamper-evident digital forensics vault and custody ledger aligned with **ISO/IEC 27037** and **Cameroon Law No. 2010/012 on Cybersecurity and Cybercriminality**.

## Core Capabilities

1. **Role-Based Access Control (RBAC) & VAPT Hardening**
   - Four strict roles (`ADMIN`, `INVESTIGATOR`, `ANALYST`, `AUDITOR`) authenticated via HS256 JWT with per-request database status verification, timing-safe bcrypt verification, security headers, and brute-force login rate limiting (`HTTP 429`).
2. **Single-Pass Streaming Intake & AES-256-GCM Encrypted Vault**
   - Computes `SHA-256` and `MD5` of the original evidence file while streaming directly into `AES-256-GCM` authenticated ciphertext on disk (`O(1)` memory for multi-GB disk images and mobile extractions).
3. **Triple-Layer Tamper Detection & Automatic Quarantine**
   - **Layer 1 (Disk Vault):** Re-verifies encrypted ciphertext `SHA-256`, 128-bit GCM authentication tag, and stream-decrypted original `SHA-256` without writing plaintext to disk. Corrupted items are quarantined (`HTTP 409`) from raw export.
   - **Layer 2 (HMAC-SHA256 Custody Chain):** Every action (`COLLECTED`, `TRANSFERRED`, `ANALYZED`, `VERIFIED`, `EXPORTED`) stores `prev_hash` and `HMAC-SHA256(secret_key, canonical_entry)`. Row-level PostgreSQL `FOR UPDATE` locking prevents concurrent chain forks.
   - **Layer 3 (Append-Only PostgreSQL Trigger & Chain Anchors):** `custody_log` revokes `UPDATE`/`DELETE` from `custody_app`, blocks mutations via a PL/pgSQL trigger even for the table owner, cross-checks `evidence.sha256` against Genesis Block `#1`, and records checkpoints in `chain_anchors`.
4. **Court-Ready ISO/IEC 27037 PDF Certificates, QR Tags & Bilingual UI (EN / FR)**
   - One-click official Chain-of-Custody PDF export with embedded QR verification label, cryptographic fingerprints, custody timeline, and physical court signature blocks.
5. **Zero-Login Public Courtroom Verifier & SHA-256 Merkle Tree Anchoring**
   - Judges, magistrates, and defense counsel can drop any file into the public verifier (hashed 100% locally in-browser via WebCrypto `SHA-256`) to prove court admissibility and verify its Merkle Inclusion Proof against the Global Forensic Merkle Root — without police credentials.
6. **Dual-Party Countersigned Custody Handovers (Pre-Transfer Integrity Gate)**
   - Custodians initiate handovers with unique challenge codes (`HND-XXXXXX`); recipients must verify vault integrity and countersign receipt before custody transfers. Any tampered exhibit is automatically blocked (`HTTP 409`).
7. **Interactive Red-Team Attack Lab & Portable Proof Bundles (`.deccs.json`)**
   - Built-in live breach simulator lets authorized officers trigger Disk Bit-Flip, Insider DBA Log Forgery, and Stealth Hash Swap attacks in one click during a defense, watch the visual hash chain snap in real time, verify quarantine, and restore a clean snapshot instantly.

---

## Quick Start (Local Full-Stack)

```bash
# 1. Seed demo officers, case, and sealed evidence
cd backend
npm run seed-demo

# 2. Start the full-stack server (serves both React UI and API on port 4000)
npm start
```

Open **http://localhost:4000** in your browser.

### Demo Accounts (Password for all: `CyberDefense2026!`)
| Role | Email | Capabilities |
|---|---|---|
| **Investigator** | `investigator@cyber.cm` | Create cases, upload & seal evidence, transfer custody, export PDF |
| **Analyst** | `analyst@cyber.cm` | Receive custody, log forensic examination findings, download & export PDF |
| **Auditor** | `auditor@cyber.cm` | Read-only system-wide cryptographic audit, live integrity checks, PDF certificates |
| **Admin** | `admin@cyber.cm` | Manage officer accounts & roles, full administrative oversight |

### Development Mode (Hot Reload)
- Backend: `cd backend && npm run dev` (`http://localhost:4000`)
- Frontend: `cd frontend && npm run dev` (`http://localhost:5173`)

### Automated Test Suite (55 Tests)
```bash
cd backend
npm test
```

---

## Live Defense Tamper-Detection Demo

Run these commands from `backend/` during the live presentation while watching the React dashboard:

```bash
# Attack 1: Flip 1 byte in the encrypted evidence file on disk -> Layer 1 catches it & quarantines export
node ../scripts/simulateAttack.js file EV-2026-0001

# Attack 2: Insider DBA bypasses DB trigger and edits a custody_log row -> Layer 2 HMAC chain pinpoints the exact row
node ../scripts/simulateAttack.js db-log EV-2026-0001

# Restore clean state after demo
node ../scripts/simulateAttack.js restore EV-2026-0001
```
