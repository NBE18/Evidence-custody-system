# Defense & Architecture Reference Guide

## 1. Standards & Legal Alignment

### ISO/IEC 27037 (Guidelines for Identification, Collection, Acquisition and Preservation of Digital Evidence)
- **Identification & Collection:** Every intake requires physical/logical context (`collection_place`, `collection_method`, `device_info`, `acquisition_notes`, `collected_by`, `collected_at`).
- **Acquisition:** Original files are streamed once (`O(1)` memory) through `SHA-256` and `MD5` before sealing into `AES-256-GCM` authenticated storage.
- **Preservation:** Raw evidence files are never stored in plaintext on disk, and `custody_log` records every custody handover, analysis step, verification check, and export.

### Cameroon Law No. 2010/012 of 21 December 2010 (Cybersecurity and Cybercriminality)
- Digital evidence admissibility before Cameroonian courts requires demonstrating unbroken custody and mathematical certainty that the exhibit presented in court is bit-for-bit identical to the exhibit seized during investigation.
- DECCS replaces paper handover sheets with cryptographic proof and produces a bilingual-compatible, court-printable PDF Chain-of-Custody Certificate with physical signature blocks and a scannable QR verification seal.

---

## 2. Five Threat Scenarios & How DECCS Defeats Them

| Attack Scenario | Defense Layer | Exact Result Shown in Demo |
|---|---|---|
| **1. Attacker alters 1 bit of the evidence file on disk** | Layer 1 (`AES-256-GCM` auth tag + ciphertext `SHA-256` + plaintext `SHA-256`) | Flagged `TAMPERED (CIPHERTEXT_HASH_MISMATCH / GCM_AUTH_TAG_FAILED)`; raw file export is quarantined (`HTTP 409`). |
| **2. Attacker edits a `custody_log` row via app user** | PostgreSQL RBAC (`REVOKE UPDATE, DELETE`) + `custody_log_no_update` trigger | Blocked immediately by PostgreSQL before any change occurs. |
| **3. Rogue DBA disables trigger and edits a log row** | Layer 2 (`HMAC-SHA256` hash chain using external `CHAIN_HMAC_KEY`) | Flagged `TAMPERED (CHAIN_ENTRY_MODIFIED at Block #N)` and highlighted in red on the timeline. |
| **4. Rogue DBA overwrites `evidence.sha256` in the `evidence` table** | Layer 3 (Genesis cross-check against `COLLECTED` Block `#1`) | Flagged `EVIDENCE_RECORD_SHA256_ALTERED_VS_GENESIS_LOG`. |
| **5. Full chain rewrite with both DB access and HMAC key** | Layer 3 (`chain_anchors` + previously exported PDF anchor hashes) | Flagged `ANCHOR_MISMATCH`. |

---

## 3. Four-Minute Live Jury Demo Script

1. **Start the server:**
   ```bash
   cd backend
   npm run seed-demo
   npm start
   ```
   Open `http://localhost:4000`. Show the **EN / FR** language switch in the top-right corner.

2. **Normal Forensic Workflow (2 mins):**
   - Sign in as **Inspector Njume Brian (`INVESTIGATOR`)**.
   - Show the green **Audit & Integrity** banner (`ALL VAULTS & HASH CHAINS VERIFIED INTACT`).
   - Upload any sample file under **+ Seal New Evidence** -> point out the instant `SHA-256`, `MD5`, `AES-256-GCM` vault hash, QR code tag, and **Block #1 (`COLLECTED`)**.
   - Click **Transfer Custody** -> transfer to **Forensic Analyst Ndifor** -> show **Block #2 (`TRANSFERRED`)** linked to Block #1's hash.
   - Click **Official Court PDF** -> open the downloaded PDF certificate showing the QR label, fingerprints, and custody blocks.

3. **Live Tamper Attacks (2 mins):**
   - Run disk attack in terminal:
     ```bash
     node ../scripts/simulateAttack.js file EV-2026-0001
     ```
     Click **Verify Integrity Now** in the UI -> Layer 1 turns red (`TAMPERED`), and clicking **Download Original File** blocks export (`409 Quarantine`).
   - Restore, then run insider DBA attack:
     ```bash
     node ../scripts/simulateAttack.js restore EV-2026-0001
     node ../scripts/simulateAttack.js db-log EV-2026-0001
     ```
     Click **Verify Integrity Now** -> Layer 2 turns red and pinpoints the exact altered database block on the timeline!
   - Restore clean state:
     ```bash
     node ../scripts/simulateAttack.js restore EV-2026-0001
     ```
