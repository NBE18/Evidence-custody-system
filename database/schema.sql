-- Digital Evidence Chain of Custody System - database schema (PostgreSQL)

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- ---------------------------------------------------------------
-- Multi-Sector Organizations / Tenant Workspaces
-- ---------------------------------------------------------------
CREATE TYPE sector_mode AS ENUM ('JUDICIAL_LAW_ENFORCEMENT', 'ENTERPRISE_PRIVATE');

CREATE TYPE sector_subtype AS ENUM (
    'POLICE_GENDARMERIE',
    'JUDICIARY_MAGISTRACY',
    'ANTIC_CIRT',
    'BANKING_FINTECH',
    'TELECOM_ISP',
    'CORPORATE_SOC',
    'LAW_FIRM'
);

CREATE TABLE organizations (
    id             UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    slug           TEXT           NOT NULL UNIQUE,
    name           TEXT           NOT NULL,
    sector_mode    sector_mode    NOT NULL,
    sector_subtype sector_subtype NOT NULL,
    reg_number     TEXT,
    created_at     TIMESTAMPTZ    NOT NULL DEFAULT now()
);

INSERT INTO organizations (id, slug, name, sector_mode, sector_subtype, reg_number)
VALUES
  (
    '00000000-0000-4000-8000-000000000001',
    'cameroon-judicial-cyber',
    'Cameroon Judicial Cybercrime Division (DGSN / PJ)',
    'JUDICIAL_LAW_ENFORCEMENT',
    'POLICE_GENDARMERIE',
    'MINJUSTICE-DGSN-CM-001'
  ),
  (
    '00000000-0000-4000-8000-000000000002',
    'cameroon-fintech-bank-soc',
    'Union FinTech & Commercial Bank Cameroon — DFIR SOC',
    'ENTERPRISE_PRIVATE',
    'BANKING_FINTECH',
    'COBAC-RCCM-CM-DLA-2026-B41'
  )
ON CONFLICT (slug) DO NOTHING;

-- ---------------------------------------------------------------
-- Users and roles
-- ---------------------------------------------------------------
CREATE TYPE user_role AS ENUM ('ADMIN', 'INVESTIGATOR', 'ANALYST', 'AUDITOR');

CREATE TABLE users (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID        NOT NULL DEFAULT '00000000-0000-4000-8000-000000000001'::uuid REFERENCES organizations(id),
    full_name       TEXT        NOT NULL,
    email           TEXT        NOT NULL UNIQUE,
    password_hash   TEXT        NOT NULL,
    role            user_role   NOT NULL,
    is_active       BOOLEAN     NOT NULL DEFAULT TRUE,
    public_key_pem  TEXT,
    private_key_enc TEXT,
    key_fingerprint CHAR(64),
    accreditation_ref        TEXT,      -- OPJ qualification / court expert appointment reference
    accreditation_expires_at BIGINT,    -- Unix ms; forensic examiner validation expiry
    x509_cert_pem            TEXT,      -- ANTIC-compatible X.509 v3 Leaf Certificate (PEM)
    x509_serial              TEXT,      -- Hex serial number bound to officer X.509 cert
    x509_issued_at           BIGINT,
    x509_expires_at          BIGINT,
    x509_revoked_at          BIGINT,
    x509_revocation_reason   TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ---------------------------------------------------------------
-- Cases
-- ---------------------------------------------------------------
CREATE TYPE case_status AS ENUM ('OPEN', 'CLOSED', 'ARCHIVED');

CREATE SEQUENCE case_number_seq;

CREATE TABLE cases (
    id                   UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id      UUID        NOT NULL DEFAULT '00000000-0000-4000-8000-000000000001'::uuid REFERENCES organizations(id),
    case_number          TEXT        NOT NULL UNIQUE,       -- e.g. CASE-2026-0001
    title                TEXT        NOT NULL,
    description          TEXT,
    case_scope           TEXT        NOT NULL DEFAULT 'CRIMINAL_JUDICIAL', -- CRIMINAL_JUDICIAL | DATA_BREACH | FINANCIAL_MOMO_FRAUD | INTERNAL_CIVIL_HR | REGULATORY_REQUISITION
    cited_articles       JSONB       NOT NULL DEFAULT '[]'::jsonb,
    status               case_status NOT NULL DEFAULT 'OPEN',
    escalated_to_org_id  UUID        REFERENCES organizations(id),
    enterprise_frozen_at BIGINT,
    created_by           UUID        NOT NULL REFERENCES users(id),
    created_at           TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_cases_org ON cases (organization_id, created_at DESC);

-- ---------------------------------------------------------------
-- Evidence items
-- ---------------------------------------------------------------
CREATE TYPE evidence_status AS ENUM ('IN_CUSTODY', 'IN_ANALYSIS', 'RELEASED', 'DISPOSED');

CREATE SEQUENCE evidence_number_seq;

CREATE TABLE evidence (
    id                   TEXT PRIMARY KEY,               -- e.g. EV-2026-0001
    organization_id      UUID        NOT NULL DEFAULT '00000000-0000-4000-8000-000000000001'::uuid REFERENCES organizations(id),
    case_id              UUID        NOT NULL REFERENCES cases(id),
    description        TEXT        NOT NULL,
    original_filename  TEXT        NOT NULL,
    mime_type          TEXT        NOT NULL DEFAULT 'application/octet-stream',
    size_bytes         BIGINT      NOT NULL,
    sha256             CHAR(64)    NOT NULL,           -- SHA-256 of the ORIGINAL (unencrypted) file
    md5                CHAR(32),                       -- MD5 of the ORIGINAL file (forensic cross-tool compatibility)
    encrypted_sha256   CHAR(64)    NOT NULL,           -- SHA-256 of the AES-256-GCM ciphertext on disk
    encryption_iv      CHAR(24)    NOT NULL,           -- 12-byte GCM initialization vector (hex)
    encryption_tag     CHAR(32)    NOT NULL,           -- 16-byte GCM authentication tag (hex)
    storage_path       TEXT        NOT NULL,           -- relative path to encrypted file on disk
    device_info        TEXT,                           -- ISO/IEC 27037 source device make/model/serial
    acquisition_notes  TEXT,                           -- ISO/IEC 27037 acquisition conditions / write-blocker used
    collected_by       UUID        NOT NULL REFERENCES users(id),
    collected_at       BIGINT      NOT NULL,           -- Unix time in milliseconds
    collection_place   TEXT        NOT NULL,
    collection_method  TEXT        NOT NULL,
    current_holder     UUID        NOT NULL REFERENCES users(id),
    status             evidence_status NOT NULL DEFAULT 'IN_CUSTODY',
    retention_until    BIGINT,                         -- Law No. 2024/017 scheduled retention deadline (Unix ms)
    disposed_at        BIGINT,                         -- Unix ms when securely crypto-shredded & disposed
    disposed_by        UUID        REFERENCES users(id),
    disposal_authority TEXT,                           -- Judicial order / legal reference authorizing disposal
    seal_number        TEXT,                           -- Physical tamper-evident seal (scellé) serial number
    replica_path       TEXT,                           -- Relative path of verified redundant replica (recovery)
    external_holder    TEXT,                           -- Validated external entity currently holding the exhibit
    compromised_at       BIGINT,                         -- Unix ms when chain was formally declared unrecoverable
    compromised_reason   TEXT,
    escalated_to_org_id  UUID        REFERENCES organizations(id),
    enterprise_frozen_at BIGINT                          -- Unix ms when pre-seizure corporate custody timeline froze
);

CREATE INDEX idx_evidence_org ON evidence (organization_id, collected_at DESC);

-- ---------------------------------------------------------------
-- Custody log (hash chain) - the heart of the system
--
-- * Each evidence item has its own chain, starting from a genesis
--   value of 64 zeros.
-- * details is stored as TEXT (not JSONB) because JSONB reorders keys,
--   which would change the hash.
-- * timestamp_ms is a BIGINT so the value hashed is exactly the value
--   stored (no timezone / precision surprises).
-- ---------------------------------------------------------------
CREATE TYPE custody_action AS ENUM (
    'COLLECTED', 'TRANSFERRED', 'ACCESSED', 'ANALYZED',
    'EXPORTED', 'VERIFIED', 'STATUS_CHANGED', 'ANALYSIS_EXECUTED',
    'IMAGE_FORENSICS_EXECUTED', 'DISPOSED', 'RELEASED_EXTERNAL', 'REINTEGRATED',
    'RECOVERED', 'JUDICIAL_ESCALATION'
);

CREATE TABLE custody_log (
    id                  BIGSERIAL PRIMARY KEY,
    evidence_id         TEXT           NOT NULL REFERENCES evidence(id),
    user_id             UUID           NOT NULL REFERENCES users(id),
    action              custody_action NOT NULL,
    details             TEXT           NOT NULL,
    timestamp_ms        BIGINT         NOT NULL,
    prev_hash           CHAR(64)       NOT NULL,
    entry_hash          CHAR(64)       NOT NULL UNIQUE,
    actor_signature     TEXT,                          -- Ed25519 signature (base64) over entry_hash
    actor_public_key_fp CHAR(64)                       -- SHA-256 fingerprint of signing officer's public key
);

CREATE INDEX idx_custody_log_evidence ON custody_log (evidence_id, id);

-- Block edits and deletes on append-only audit tables, even for the table owner.
CREATE OR REPLACE FUNCTION block_log_changes() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION '% is append-only: % is not allowed', TG_TABLE_NAME, TG_OP;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER custody_log_no_update
    BEFORE UPDATE OR DELETE ON custody_log
    FOR EACH ROW EXECUTE FUNCTION block_log_changes();

-- ---------------------------------------------------------------
-- Anchors: latest chain hash saved at a point in time
-- (also printed on PDF reports)
-- ---------------------------------------------------------------
CREATE TABLE chain_anchors (
    id            BIGSERIAL PRIMARY KEY,
    evidence_id   TEXT     NOT NULL REFERENCES evidence(id),
    last_log_id   BIGINT   NOT NULL,
    entry_hash    CHAR(64) NOT NULL,
    anchored_at   BIGINT   NOT NULL
);

-- ---------------------------------------------------------------
-- Dual-party custody handovers (ISO/IEC 27037 countersignature)
-- ---------------------------------------------------------------
CREATE TYPE handover_status AS ENUM ('PENDING', 'ACCEPTED', 'REJECTED', 'CANCELLED');

CREATE TABLE custody_handovers (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id     UUID            NOT NULL DEFAULT '00000000-0000-4000-8000-000000000001'::uuid REFERENCES organizations(id),
    evidence_id         TEXT            NOT NULL REFERENCES evidence(id),
    from_user_id        UUID            NOT NULL REFERENCES users(id),
    to_user_id          UUID            NOT NULL REFERENCES users(id),
    handover_code       TEXT            NOT NULL,
    reason              TEXT            NOT NULL,
    proposed_status     evidence_status NOT NULL,
    status              handover_status NOT NULL DEFAULT 'PENDING',
    rejection_reason    TEXT,
    releaser_signature  TEXT,
    recipient_signature TEXT,
    created_at          BIGINT          NOT NULL,
    resolved_at         BIGINT
);

CREATE INDEX idx_handovers_recipient ON custody_handovers (to_user_id, status);

-- ---------------------------------------------------------------
-- RFC 3161 Trusted Timestamping tokens (append-only)
-- ---------------------------------------------------------------
CREATE TABLE trusted_timestamps (
    id             BIGSERIAL PRIMARY KEY,
    target_type    TEXT        NOT NULL,               -- 'EVIDENCE_INGESTION' | 'MERKLE_ROOT' | 'DISPOSAL'
    target_id      TEXT        NOT NULL,
    digest_sha256  CHAR(64)    NOT NULL,
    tsa_provider   TEXT        NOT NULL,
    tsa_token_b64  TEXT        NOT NULL,
    stamped_at_utc TEXT        NOT NULL,
    verified       BOOLEAN     NOT NULL DEFAULT TRUE,
    created_at     BIGINT      NOT NULL
);

CREATE INDEX idx_trusted_timestamps_target ON trusted_timestamps (target_type, target_id, id DESC);

CREATE TRIGGER trusted_timestamps_no_update
    BEFORE UPDATE OR DELETE ON trusted_timestamps
    FOR EACH ROW EXECUTE FUNCTION block_log_changes();

-- ---------------------------------------------------------------
-- Law No. 2024/017 Personal Data Protection access audit log
-- Records every read, inspect, verify, download, export, and scan.
-- ---------------------------------------------------------------
CREATE TABLE access_audit_log (
    id              BIGSERIAL PRIMARY KEY,
    organization_id UUID        NOT NULL DEFAULT '00000000-0000-4000-8000-000000000001'::uuid REFERENCES organizations(id),
    evidence_id     TEXT        REFERENCES evidence(id),
    user_id      UUID        REFERENCES users(id),
    user_role    TEXT        NOT NULL,
    action       TEXT        NOT NULL,
    ip_address   TEXT,
    user_agent   TEXT,
    reason       TEXT,
    timestamp_ms BIGINT      NOT NULL
);

CREATE INDEX idx_access_audit_evidence ON access_audit_log (evidence_id, timestamp_ms DESC);
CREATE INDEX idx_access_audit_time     ON access_audit_log (timestamp_ms DESC);

CREATE TRIGGER access_audit_log_no_update
    BEFORE UPDATE OR DELETE ON access_audit_log
    FOR EACH ROW EXECUTE FUNCTION block_log_changes();

-- ---------------------------------------------------------------
-- Continuous monitoring alerts (Detect) and incident register (Respond)
-- ---------------------------------------------------------------
CREATE TABLE security_alerts (
    id              BIGSERIAL PRIMARY KEY,
    organization_id UUID        NOT NULL DEFAULT '00000000-0000-4000-8000-000000000001'::uuid REFERENCES organizations(id),
    fingerprint     TEXT        NOT NULL,
    category     TEXT        NOT NULL,
    severity     TEXT        NOT NULL,        -- LOW | MEDIUM | HIGH | CRITICAL
    evidence_id  TEXT        REFERENCES evidence(id),
    user_id      UUID        REFERENCES users(id),
    title        TEXT        NOT NULL,
    details      TEXT        NOT NULL,
    legal_basis  TEXT,
    status       TEXT        NOT NULL DEFAULT 'OPEN',  -- OPEN | ACKNOWLEDGED | ESCALATED | CLOSED
    occurrences  INTEGER     NOT NULL DEFAULT 1,
    incident_id  UUID,
    created_at   BIGINT      NOT NULL,
    updated_at   BIGINT      NOT NULL
);

CREATE INDEX idx_security_alerts_status ON security_alerts (status, severity, updated_at DESC);
CREATE INDEX idx_security_alerts_fp     ON security_alerts (fingerprint, status);

CREATE SEQUENCE incident_number_seq;

CREATE TABLE security_incidents (
    id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id  UUID        NOT NULL DEFAULT '00000000-0000-4000-8000-000000000001'::uuid REFERENCES organizations(id),
    incident_code    TEXT        NOT NULL UNIQUE,   -- e.g. INC-2026-0001
    evidence_id      TEXT        REFERENCES evidence(id),
    category         TEXT        NOT NULL,
    severity         TEXT        NOT NULL,
    title            TEXT        NOT NULL,
    description      TEXT        NOT NULL,
    status           TEXT        NOT NULL DEFAULT 'OPEN', -- OPEN | INVESTIGATING | CONTAINED | RESOLVED
    reportable       BOOLEAN     NOT NULL DEFAULT FALSE,
    reporting_bodies TEXT        NOT NULL DEFAULT '[]',
    assigned_to      UUID        REFERENCES users(id),
    opened_by        UUID        REFERENCES users(id),
    source_alert_id  BIGINT,
    resolution_type  TEXT,       -- RECOVERED_FROM_REPLICA | DECLARED_COMPROMISED | CONTAINED | FALSE_POSITIVE
    resolution_notes TEXT,
    resolved_by      UUID        REFERENCES users(id),
    opened_at        BIGINT      NOT NULL,
    resolved_at      BIGINT
);

CREATE INDEX idx_security_incidents_status ON security_incidents (status, opened_at DESC);

-- Append-only incident timeline (forensic record of every response action)
CREATE TABLE incident_events (
    id           BIGSERIAL PRIMARY KEY,
    incident_id  UUID        NOT NULL REFERENCES security_incidents(id),
    user_id      UUID        REFERENCES users(id),
    event_type   TEXT        NOT NULL,
    notes        TEXT,
    timestamp_ms BIGINT      NOT NULL
);

CREATE INDEX idx_incident_events_incident ON incident_events (incident_id, id);

CREATE TRIGGER incident_events_no_update
    BEFORE UPDATE OR DELETE ON incident_events
    FOR EACH ROW EXECUTE FUNCTION block_log_changes();

-- ---------------------------------------------------------------
-- Enterprise-to-Law-Enforcement Judicial Escalations
-- ---------------------------------------------------------------
CREATE TABLE judicial_escalations (
    id                       UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    evidence_id              TEXT        NOT NULL REFERENCES evidence(id),
    case_id                  UUID        NOT NULL REFERENCES cases(id),
    from_org_id              UUID        NOT NULL REFERENCES organizations(id),
    target_org_id            UUID        NOT NULL REFERENCES organizations(id),
    requisition_ref          TEXT        NOT NULL,
    summary_notes            TEXT        NOT NULL,
    enterprise_freeze_log_id BIGINT      NOT NULL,
    enterprise_freeze_hash   CHAR(64)    NOT NULL,
    custodian_user_id        UUID        NOT NULL REFERENCES users(id),
    custodian_signature      TEXT,
    counsel_user_id          UUID        REFERENCES users(id),
    counsel_signature        TEXT,
    status                   TEXT        NOT NULL DEFAULT 'PENDING_COUNSEL_SIGNOFF', -- PENDING_COUNSEL_SIGNOFF | ESCALATED
    created_at               BIGINT      NOT NULL,
    escalated_at             BIGINT
);

CREATE INDEX idx_judicial_escalations_ev ON judicial_escalations (evidence_id, created_at DESC);

-- ---------------------------------------------------------------
-- Append-only ANTIC-Compatible PKI Certificate Revocation List (CRL)
-- ---------------------------------------------------------------
CREATE TABLE pki_revocations (
    id              BIGSERIAL PRIMARY KEY,
    organization_id UUID        NOT NULL DEFAULT '00000000-0000-4000-8000-000000000001'::uuid REFERENCES organizations(id),
    serial_number   TEXT        NOT NULL UNIQUE,
    user_id         UUID        REFERENCES users(id),
    revoked_by      UUID        REFERENCES users(id),
    reason          TEXT        NOT NULL,
    revoked_at      BIGINT      NOT NULL
);

CREATE INDEX idx_pki_revocations_org ON pki_revocations (organization_id, revoked_at DESC);

CREATE TRIGGER pki_revocations_no_update
    BEFORE UPDATE OR DELETE ON pki_revocations
    FOR EACH ROW EXECUTE FUNCTION block_log_changes();

-- ---------------------------------------------------------------
-- Application database user: may read and insert, never edit/delete
-- append-only audit tables.
-- ---------------------------------------------------------------
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'custody_app') THEN
        CREATE ROLE custody_app LOGIN PASSWORD 'change_me_app_password';
    END IF;
END
$$;

GRANT SELECT, INSERT, UPDATE ON organizations, users, cases, evidence, custody_handovers, security_alerts, security_incidents, judicial_escalations TO custody_app;
GRANT SELECT, INSERT ON custody_log, chain_anchors, trusted_timestamps, access_audit_log, incident_events, pki_revocations TO custody_app;
REVOKE UPDATE, DELETE, TRUNCATE ON custody_log, chain_anchors, trusted_timestamps, access_audit_log, incident_events, pki_revocations FROM custody_app;
GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO custody_app;
