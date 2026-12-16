import crypto from "crypto";
import { GENESIS_HASH, createEntry } from "../../src/services/hashChain.js";
import { generateOfficerKeyPair } from "../../src/services/ed25519Service.js";
import {
  DEFAULT_JUDICIAL_ORG_ID,
  enrichUserSectorFields,
} from "../../src/services/sectorRoleService.js";
import { SEEDED_ORGANIZATIONS } from "../../src/repositories/organizationRepo.js";

// In-memory versions of the repositories, used only by tests.

export function memoryOrganizationRepo() {
  const orgs = new Map();
  for (const seed of SEEDED_ORGANIZATIONS) {
    orgs.set(seed.id, { ...seed, createdAt: new Date() });
  }
  return {
    _map: orgs,
    async list({ sectorMode = null } = {}) {
      return [...orgs.values()]
        .filter((o) => !sectorMode || o.sectorMode === sectorMode)
        .map((o) => ({ ...o }));
    },
    async findById(id) {
      const o = orgs.get(id);
      return o ? { ...o } : null;
    },
    async findBySlug(slug) {
      const target = String(slug || "").toLowerCase();
      for (const o of orgs.values()) {
        if (o.slug === target) return { ...o };
      }
      return null;
    },
    async create({ slug, name, sectorMode, sectorSubtype, regNumber = null }) {
      const o = {
        id: crypto.randomUUID(),
        slug: slug.toLowerCase(),
        name,
        sectorMode,
        sectorSubtype,
        regNumber,
        createdAt: new Date(),
      };
      orgs.set(o.id, o);
      return { ...o };
    },
  };
}

export function memoryUserRepo({ masterKey = null, orgRepo = null } = {}) {
  const users = new Map();
  const resolveOrg = (orgId) => {
    const id = orgId || DEFAULT_JUDICIAL_ORG_ID;
    if (orgRepo?._map?.has(id)) return orgRepo._map.get(id);
    return (
      SEEDED_ORGANIZATIONS.find((o) => o.id === id) || SEEDED_ORGANIZATIONS[0]
    );
  };
  const strip = (u) => {
    if (!u) return null;
    const { passwordHash, privateKeyEnc, ...rest } = u;
    const org = resolveOrg(u.organizationId);
    return enrichUserSectorFields({
      ...rest,
      organizationId: org.id,
      organizationName: org.name,
      organizationSlug: org.slug,
      sectorMode: org.sectorMode,
      sectorSubtype: org.sectorSubtype,
    });
  };
  return {
    async findByEmailWithPassword(email) {
      for (const u of users.values()) {
        if (u.email === email.toLowerCase()) {
          const pub = strip(u);
          return { ...pub, passwordHash: u.passwordHash };
        }
      }
      return null;
    },
    async findById(id) {
      return strip(users.get(id));
    },
    async list({ organizationId = null } = {}) {
      return [...users.values()]
        .filter((u) => !organizationId || u.organizationId === organizationId)
        .map(strip);
    },
    async create({
      fullName,
      email,
      passwordHash,
      role,
      organizationId = DEFAULT_JUDICIAL_ORG_ID,
      accreditationRef = null,
      accreditationExpiresAt = null,
    }) {
      const kp = masterKey ? generateOfficerKeyPair(masterKey) : null;
      const u = {
        id: crypto.randomUUID(),
        organizationId: organizationId || DEFAULT_JUDICIAL_ORG_ID,
        fullName,
        email: email.toLowerCase(),
        passwordHash,
        role,
        isActive: true,
        publicKeyPem: kp?.publicKeyPem ?? null,
        privateKeyEnc: kp?.privateKeyEnc ?? null,
        keyFingerprint: kp?.keyFingerprint ?? null,
        accreditationRef,
        accreditationExpiresAt,
        createdAt: new Date(),
      };
      users.set(u.id, u);
      return strip(u);
    },
    async update(
      id,
      { role, isActive, accreditationRef, accreditationExpiresAt } = {}
    ) {
      const u = users.get(id);
      if (!u) return null;
      if (role !== undefined) u.role = role;
      if (isActive !== undefined) u.isActive = isActive;
      if (accreditationRef !== undefined) u.accreditationRef = accreditationRef;
      if (accreditationExpiresAt !== undefined) {
        u.accreditationExpiresAt = accreditationExpiresAt;
      }
      return strip(u);
    },
    async ensureOfficerKeyPair(id, keyOverride = null) {
      const u = users.get(id);
      if (!u) return null;
      if (u.publicKeyPem && u.privateKeyEnc && u.keyFingerprint) {
        return {
          publicKeyPem: u.publicKeyPem,
          privateKeyEnc: u.privateKeyEnc,
          keyFingerprint: u.keyFingerprint,
        };
      }
      const secret = keyOverride || masterKey;
      if (!secret) return null;
      const generated = generateOfficerKeyPair(secret);
      u.publicKeyPem = generated.publicKeyPem;
      u.privateKeyEnc = generated.privateKeyEnc;
      u.keyFingerprint = generated.keyFingerprint;
      return generated;
    },
  };
}

export function memoryCaseRepo(userRepo) {
  const cases = new Map();
  let seq = 0;
  return {
    _rawCases: cases,
    async create({
      title,
      description,
      caseScope = "CRIMINAL_JUDICIAL",
      citedArticles = [],
      createdBy,
      organizationId = null,
    }) {
      seq += 1;
      const owner = await userRepo.findById(createdBy);
      const orgId = organizationId || owner?.organizationId || DEFAULT_JUDICIAL_ORG_ID;
      const c = {
        id: crypto.randomUUID(),
        organizationId: orgId,
        organizationName: owner?.organizationName ?? null,
        sectorMode: owner?.sectorMode || "JUDICIAL_LAW_ENFORCEMENT",
        sectorSubtype: owner?.sectorSubtype || "POLICE_GENDARMERIE",
        caseNumber: `CASE-${new Date().getFullYear()}-${String(seq).padStart(4, "0")}`,
        title,
        description,
        caseScope,
        citedArticles: Array.isArray(citedArticles) ? citedArticles : [],
        status: "OPEN",
        escalatedToOrgId: null,
        enterpriseFrozenAt: null,
        createdBy,
        createdByName: owner?.fullName,
        createdAt: new Date(),
      };
      cases.set(c.id, c);
      return { ...c };
    },
    async list({ status, organizationId = null } = {}) {
      return [...cases.values()].filter(
        (c) =>
          (!status || c.status === status) &&
          (!organizationId ||
            c.organizationId === organizationId ||
            c.escalatedToOrgId === organizationId)
      );
    },
    async findById(id, { organizationId = null } = {}) {
      const c = cases.get(id);
      if (!c) return null;
      if (
        organizationId &&
        c.organizationId !== organizationId &&
        c.escalatedToOrgId !== organizationId
      ) {
        return null;
      }
      return { ...c };
    },
    async updateStatus(id, status, { organizationId = null } = {}) {
      const found = await this.findById(id, { organizationId });
      if (!found) return null;
      const c = cases.get(id);
      c.status = status;
      return { ...c };
    },
  };
}


export function memoryEvidenceRepo(userRepo, caseRepo) {
  const items = new Map();
  const logs = [];
  const anchors = [];
  let seq = 0;
  let logSeq = 0;
  let anchorSeq = 0;

  async function enrich(e) {
    if (!e) return null;
    const c = await caseRepo.findById(e.caseId);
    const cb = await userRepo.findById(e.collectedBy);
    const ch = await userRepo.findById(e.currentHolder);
    const dbu = e.disposedBy ? await userRepo.findById(e.disposedBy) : null;
    return {
      ...e,
      organizationId: e.organizationId || c?.organizationId || DEFAULT_JUDICIAL_ORG_ID,
      organizationName: c?.organizationName ?? null,
      sectorMode: c?.sectorMode || "JUDICIAL_LAW_ENFORCEMENT",
      sectorSubtype: c?.sectorSubtype || "POLICE_GENDARMERIE",
      caseNumber: c?.caseNumber,
      caseTitle: c?.title,
      caseScope: c?.caseScope || "CRIMINAL_JUDICIAL",
      caseCitedArticles: c?.citedArticles || [],
      collectedByName: cb?.fullName,
      currentHolderName: ch?.fullName,
      currentHolderRole: ch?.role,
      disposedByName: dbu?.fullName ?? null,
    };
  }

  return {
    _rawItems: items,
    _rawLogs: logs,
    _rawAnchors: anchors,

    async nextId() {
      seq += 1;
      return `EV-${new Date().getFullYear()}-${String(seq).padStart(4, "0")}`;
    },

    async findById(id, clientOrOpts = {}, maybeOpts = {}) {
      const opts =
        clientOrOpts && typeof clientOrOpts.query === "function"
          ? maybeOpts
          : clientOrOpts || {};
      const organizationId = opts.organizationId ?? null;
      const item = items.get(id);
      if (!item) return null;
      const orgId = item.organizationId || DEFAULT_JUDICIAL_ORG_ID;
      if (
        organizationId &&
        orgId !== organizationId &&
        item.escalatedToOrgId !== organizationId
      ) {
        return null;
      }
      return enrich(item);
    },

    async list({ caseId, status, organizationId = null } = {}) {
      const filtered = [...items.values()].filter((e) => {
        const orgId = e.organizationId || DEFAULT_JUDICIAL_ORG_ID;
        return (
          (!caseId || e.caseId === caseId) &&
          (!status || e.status === status) &&
          (!organizationId ||
            orgId === organizationId ||
            e.escalatedToOrgId === organizationId)
        );
      });
      return Promise.all(filtered.map(enrich));
    },

    async createWithInitialLog({ evidence, hmacKey, signFn = null }) {
      const stored = {
        ...evidence,
        organizationId: evidence.organizationId || DEFAULT_JUDICIAL_ORG_ID,
        currentHolder: evidence.collectedBy,
        status: "IN_CUSTODY",
        retentionUntil: evidence.retentionUntil ?? null,
        disposedAt: null,
        disposedBy: null,
        disposalAuthority: null,
        sealNumber: evidence.sealNumber ?? null,
        replicaPath: evidence.replicaPath ?? null,
        externalHolder: null,
        compromisedAt: null,
        compromisedReason: null,
        escalatedToOrgId: null,
        enterpriseFrozenAt: null,
      };
      items.set(stored.id, stored);

      const entry = createEntry(
        GENESIS_HASH,
        {
          evidenceId: stored.id,
          userId: stored.collectedBy,
          action: "COLLECTED",
          details: {
            sha256: stored.sha256,
            md5: stored.md5,
            encryptedSha256: stored.encryptedSha256,
            sizeBytes: stored.sizeBytes,
            originalFilename: stored.originalFilename,
            collectionPlace: stored.collectionPlace,
            collectionMethod: stored.collectionMethod,
            deviceInfo: stored.deviceInfo ?? null,
            ...(stored.sealNumber ? { sealNumber: stored.sealNumber } : {}),
          },
          timestampMs: stored.collectedAt,
        },
        hmacKey
      );
      const signed = signFn ? await signFn(entry.userId, entry.entryHash) : null;
      logSeq += 1;
      logs.push({
        id: logSeq,
        ...entry,
        actorSignature: signed?.signature ?? null,
        actorPublicKeyFp: signed?.publicKeyFp ?? null,
      });

      anchorSeq += 1;
      anchors.push({
        id: anchorSeq,
        evidenceId: stored.id,
        lastLogId: logSeq,
        entryHash: entry.entryHash,
        anchoredAt: entry.timestampMs,
      });

      return enrich(stored);
    },

    async appendLog({
      evidenceId,
      userId,
      action,
      details,
      newHolderId = null,
      newStatus = null,
      externalHolder = undefined,
      timestampMs = Date.now(),
      hmacKey,
      signFn = null,
    }) {
      const item = items.get(evidenceId);
      if (!item) return null;

      const evLogs = logs.filter((l) => l.evidenceId === evidenceId);
      const prevHash = evLogs.length > 0 ? evLogs[evLogs.length - 1].entryHash : GENESIS_HASH;

      const entry = createEntry(
        prevHash,
        { evidenceId, userId, action, details, timestampMs },
        hmacKey
      );
      const signed = signFn ? await signFn(entry.userId, entry.entryHash) : null;
      logSeq += 1;
      const savedLog = {
        id: logSeq,
        ...entry,
        actorSignature: signed?.signature ?? null,
        actorPublicKeyFp: signed?.publicKeyFp ?? null,
      };
      logs.push(savedLog);

      if (newHolderId) item.currentHolder = newHolderId;
      if (newStatus) item.status = newStatus;
      if (externalHolder !== undefined) item.externalHolder = externalHolder;

      anchorSeq += 1;
      anchors.push({
        id: anchorSeq,
        evidenceId,
        lastLogId: logSeq,
        entryHash: entry.entryHash,
        anchoredAt: entry.timestampMs,
      });

      return { evidence: await enrich(item), logEntry: savedLog };
    },

    async markDisposed({
      evidenceId,
      disposedBy,
      disposalAuthority,
      reason,
      shreddedBytes = 0,
      hmacKey,
      signFn = null,
    }) {
      const item = items.get(evidenceId);
      if (!item) return null;
      const now = Date.now();
      const evLogs = logs.filter((l) => l.evidenceId === evidenceId);
      const prevHash = evLogs.length > 0 ? evLogs[evLogs.length - 1].entryHash : GENESIS_HASH;

      const entry = createEntry(
        prevHash,
        {
          evidenceId,
          userId: disposedBy,
          action: "DISPOSED",
          details: {
            legalBasis: "Law No. 2024/017 (Personal Data Protection — Cameroon)",
            disposalAuthority,
            reason,
            cryptoShredded: true,
            bytesOverwritten: shreddedBytes,
            piiAnonymized: true,
          },
          timestampMs: now,
        },
        hmacKey
      );
      const signed = signFn ? await signFn(entry.userId, entry.entryHash) : null;
      logSeq += 1;
      const savedLog = {
        id: logSeq,
        ...entry,
        actorSignature: signed?.signature ?? null,
        actorPublicKeyFp: signed?.publicKeyFp ?? null,
      };
      logs.push(savedLog);

      item.status = "DISPOSED";
      item.disposedAt = now;
      item.disposedBy = disposedBy;
      item.disposalAuthority = disposalAuthority;
      item.encryptionIv = "0".repeat(24);
      item.encryptionTag = "0".repeat(32);
      item.originalFilename = `REDACTED_DISPOSED_${evidenceId}`;
      item.replicaPath = null;
      item.externalHolder = null;
      item.deviceInfo = "[REDACTED — LAW NO. 2024/017]";
      item.acquisitionNotes = "[REDACTED — LAW NO. 2024/017]";

      anchorSeq += 1;
      anchors.push({
        id: anchorSeq,
        evidenceId,
        lastLogId: logSeq,
        entryHash: entry.entryHash,
        anchoredAt: entry.timestampMs,
      });

      return { evidence: await enrich(item), logEntry: savedLog };
    },

    async markCompromised({
      evidenceId,
      userId,
      reason,
      hmacKey,
      signFn = null,
    }) {
      const item = items.get(evidenceId);
      if (!item) return null;
      const now = Date.now();
      item.compromisedAt = now;
      item.compromisedReason = reason;

      const evLogs = logs.filter((l) => l.evidenceId === evidenceId);
      let savedLog = null;
      if (evLogs.length > 0) {
        const prevHash = evLogs[evLogs.length - 1].entryHash;
        const entry = createEntry(
          prevHash,
          {
            evidenceId,
            userId,
            action: "STATUS_CHANGED",
            details: {
              quarantineDeclaration: "UNRECOVERABLE_CHAIN_LOSS",
              legalBasis:
                "Cameroon 2005 Criminal Procedure Code & Law No. 2010/012 §§52-59",
              reason,
              courtAdmissible: false,
            },
            timestampMs: now,
          },
          hmacKey
        );
        const signed = signFn ? await signFn(entry.userId, entry.entryHash) : null;
        logSeq += 1;
        savedLog = {
          id: logSeq,
          ...entry,
          actorSignature: signed?.signature ?? null,
          actorPublicKeyFp: signed?.publicKeyFp ?? null,
        };
        logs.push(savedLog);
        anchorSeq += 1;
        anchors.push({
          id: anchorSeq,
          evidenceId,
          lastLogId: logSeq,
          entryHash: entry.entryHash,
          anchoredAt: entry.timestampMs,
        });
      }
      return { evidence: await enrich(item), logEntry: savedLog };
    },

    async finalizeJudicialEscalation({
      evidenceId,
      caseId,
      targetOrgId,
      userId,
      details,
      hmacKey,
      signFn = null,
    }) {
      const item = items.get(evidenceId);
      if (!item) return null;
      const now = Date.now();
      const evLogs = logs.filter((l) => l.evidenceId === evidenceId);
      const prevHash = evLogs.length > 0 ? evLogs[evLogs.length - 1].entryHash : GENESIS_HASH;
      const entry = createEntry(
        prevHash,
        {
          evidenceId,
          userId,
          action: "JUDICIAL_ESCALATION",
          details,
          timestampMs: now,
        },
        hmacKey
      );
      const signed = signFn ? await signFn(entry.userId, entry.entryHash) : null;
      logSeq += 1;
      const savedLog = {
        id: logSeq,
        ...entry,
        actorSignature: signed?.signature ?? null,
        actorPublicKeyFp: signed?.publicKeyFp ?? null,
      };
      logs.push(savedLog);
      anchorSeq += 1;
      anchors.push({
        id: anchorSeq,
        evidenceId,
        lastLogId: logSeq,
        entryHash: entry.entryHash,
        anchoredAt: entry.timestampMs,
      });
      item.escalatedToOrgId = targetOrgId;
      item.enterpriseFrozenAt = now;
      item.status = "RELEASED";
      if (caseRepo?._rawCases?.has(caseId)) {
        const c = caseRepo._rawCases.get(caseId);
        c.escalatedToOrgId = targetOrgId;
        c.enterpriseFrozenAt = c.enterpriseFrozenAt || now;
      }
      return { evidence: await enrich(item), logEntry: savedLog };
    },

    async getChainAndAnchor(evidenceId) {
      const evLogs = await Promise.all(
        logs
          .filter((l) => l.evidenceId === evidenceId)
          .map(async (l) => {
            const u = await userRepo.findById(l.userId);
            return {
              ...l,
              userName: u?.fullName,
              userRole: u?.role,
              actorPublicKeyPem: u?.publicKeyPem ?? null,
            };
          })
      );
      const evAnchors = anchors.filter((a) => a.evidenceId === evidenceId);
      const latest = evAnchors.length > 0 ? { ...evAnchors[evAnchors.length - 1] } : null;
      return { logs: evLogs, latestAnchor: latest };
    },
  };
}


export function memoryHandoverRepo(userRepo, evidenceRepo) {
  const handovers = new Map();

  async function enrich(h) {
    if (!h) return null;
    const ev = await evidenceRepo.findById(h.evidenceId);
    const fu = await userRepo.findById(h.fromUserId);
    const tu = await userRepo.findById(h.toUserId);
    return {
      ...h,
      originalFilename: ev?.originalFilename,
      caseId: ev?.caseId,
      caseNumber: ev?.caseNumber,
      fromUserName: fu?.fullName,
      fromUserRole: fu?.role,
      fromUserPublicKeyPem: fu?.publicKeyPem ?? null,
      fromUserKeyFp: fu?.keyFingerprint ?? null,
      toUserName: tu?.fullName,
      toUserRole: tu?.role,
      toUserPublicKeyPem: tu?.publicKeyPem ?? null,
      toUserKeyFp: tu?.keyFingerprint ?? null,
    };
  }

  return {
    async create({
      organizationId = DEFAULT_JUDICIAL_ORG_ID,
      evidenceId,
      fromUserId,
      toUserId,
      reason,
      proposedStatus,
      handoverCode = null,
      releaserSignature = null,
    }) {
      const h = {
        id: crypto.randomUUID(),
        organizationId: organizationId || DEFAULT_JUDICIAL_ORG_ID,
        evidenceId,
        fromUserId,
        toUserId,
        handoverCode:
          handoverCode || `HND-${crypto.randomBytes(3).toString("hex").toUpperCase()}`,
        reason,
        proposedStatus,
        status: "PENDING",
        rejectionReason: null,
        releaserSignature,
        recipientSignature: null,
        createdAt: Date.now(),
        resolvedAt: null,
      };
      handovers.set(h.id, h);
      return enrich(h);
    },
    async findById(id, { organizationId = null } = {}) {
      const h = handovers.get(id);
      if (!h) return null;
      if (organizationId && (h.organizationId || DEFAULT_JUDICIAL_ORG_ID) !== organizationId) {
        return null;
      }
      return enrich(h);
    },
    async list({ userId = null, status = null, organizationId = null } = {}) {
      const filtered = [...handovers.values()].filter(
        (h) =>
          (!userId || h.fromUserId === userId || h.toUserId === userId) &&
          (!status || h.status === status) &&
          (!organizationId || (h.organizationId || DEFAULT_JUDICIAL_ORG_ID) === organizationId)
      );
      return Promise.all(filtered.map(enrich));
    },
    async hasPendingForEvidence(evidenceId) {
      return [...handovers.values()].some(
        (h) => h.evidenceId === evidenceId && h.status === "PENDING"
      );
    },
    async resolve(id, status, rejectionReason = null, recipientSignature = null) {
      const h = handovers.get(id);
      if (!h) return null;
      h.status = status;
      h.rejectionReason = rejectionReason;
      if (recipientSignature) h.recipientSignature = recipientSignature;
      h.resolvedAt = Date.now();
      return enrich(h);
    },
  };
}

export function memoryTsaRepo() {
  const rows = [];
  let seq = 0;
  return {
    async record({
      targetType,
      targetId,
      digestSha256,
      tsaProvider,
      tsaTokenB64,
      stampedAtUtc,
      verified = true,
    }) {
      seq += 1;
      const row = {
        id: seq,
        targetType,
        targetId,
        digestSha256,
        tsaProvider,
        tsaTokenB64,
        stampedAtUtc,
        verified,
        createdAt: Date.now(),
      };
      rows.push(row);
      return { ...row };
    },
    async listForTarget(targetType, targetId) {
      return rows
        .filter((r) => r.targetType === targetType && r.targetId === targetId)
        .sort((a, b) => b.id - a.id);
    },
    async listForEvidence(evidenceId) {
      return rows
        .filter((r) => r.targetId === evidenceId)
        .sort((a, b) => b.id - a.id);
    },
    async latestMerkleTimestamp() {
      const m = rows.filter((r) => r.targetType === "MERKLE_ROOT");
      return m.length ? { ...m[m.length - 1] } : null;
    },
  };
}

export function memoryAccessAuditRepo(userRepo = null) {
  const rows = [];
  let seq = 0;
  return {
    async logAccess({
      organizationId = DEFAULT_JUDICIAL_ORG_ID,
      evidenceId = null,
      userId = null,
      userRole = "UNKNOWN",
      action,
      ipAddress = null,
      userAgent = null,
      reason = null,
      timestampMs = Date.now(),
    }) {
      seq += 1;
      const row = {
        id: seq,
        organizationId: organizationId || DEFAULT_JUDICIAL_ORG_ID,
        evidenceId,
        userId,
        userRole,
        action,
        ipAddress,
        userAgent,
        reason,
        timestampMs,
      };
      rows.push(row);
      return { ...row };
    },
    async list({ evidenceId = null, organizationId = null, limit = 100 } = {}) {
      const filtered = rows
        .filter(
          (r) =>
            (!evidenceId || r.evidenceId === evidenceId) &&
            (!organizationId || r.organizationId === organizationId)
        )
        .sort((a, b) => b.timestampMs - a.timestampMs || b.id - a.id)
        .slice(0, limit);
      return Promise.all(
        filtered.map(async (r) => {
          const u = r.userId && userRepo ? await userRepo.findById(r.userId) : null;
          return { ...r, userName: u?.fullName ?? null };
        })
      );
    },
  };
}

export function memorySecurityOpsRepo(userRepo = null) {
  const alerts = [];
  const incidents = new Map();
  const events = [];
  let alertSeq = 0;
  let incSeq = 0;
  let evSeq = 0;

  return {
    async upsertAlert({
      organizationId = DEFAULT_JUDICIAL_ORG_ID,
      fingerprint,
      category,
      severity,
      evidenceId = null,
      userId = null,
      title,
      details,
      legalBasis = null,
    }) {
      const orgId = organizationId || DEFAULT_JUDICIAL_ORG_ID;
      const now = Date.now();
      const existing = alerts.find(
        (a) =>
          a.organizationId === orgId &&
          a.fingerprint === fingerprint &&
          (a.status === "OPEN" || a.status === "ACKNOWLEDGED")
      );
      if (existing) {
        existing.occurrences += 1;
        existing.details = details;
        existing.severity = severity;
        existing.updatedAt = now;
        return { alert: { ...existing }, created: false };
      }
      alertSeq += 1;
      const alert = {
        id: alertSeq,
        organizationId: orgId,
        fingerprint,
        category,
        severity,
        evidenceId,
        userId,
        title,
        details,
        legalBasis,
        status: "OPEN",
        occurrences: 1,
        incidentId: null,
        createdAt: now,
        updatedAt: now,
      };
      alerts.push(alert);
      return { alert: { ...alert }, created: true };
    },
    async findAlertById(id, { organizationId = null } = {}) {
      const a = alerts.find(
        (x) =>
          x.id === Number(id) &&
          (!organizationId || x.organizationId === organizationId)
      );
      return a ? { ...a } : null;
    },
    async listAlerts({ status = null, organizationId = null } = {}) {
      return alerts
        .filter(
          (a) =>
            (!status || a.status === status) &&
            (!organizationId || a.organizationId === organizationId)
        )
        .map((a) => ({ ...a }));
    },
    async updateAlertStatus(id, { status, incidentId = null }) {
      const a = alerts.find((x) => x.id === Number(id));
      if (!a) return null;
      a.status = status;
      if (incidentId) a.incidentId = incidentId;
      a.updatedAt = Date.now();
      return { ...a };
    },
    async createIncident({
      organizationId = DEFAULT_JUDICIAL_ORG_ID,
      evidenceId = null,
      category,
      severity,
      title,
      description,
      reportable = false,
      reportingBodies = [],
      assignedTo = null,
      openedBy = null,
      sourceAlertId = null,
    }) {
      incSeq += 1;
      const now = Date.now();
      const id = crypto.randomUUID();
      const incidentCode = `INC-${new Date().getFullYear()}-${String(incSeq).padStart(4, "0")}`;
      const inc = {
        id,
        organizationId: organizationId || DEFAULT_JUDICIAL_ORG_ID,
        incidentCode,
        evidenceId,
        category,
        severity,
        title,
        description,
        status: "OPEN",
        reportable: Boolean(reportable),
        reportingBodies: [...reportingBodies],
        assignedTo,
        openedBy,
        sourceAlertId,
        resolutionType: null,
        resolutionNotes: null,
        resolvedBy: null,
        openedAt: now,
        resolvedAt: null,
      };
      incidents.set(id, inc);
      evSeq += 1;
      events.push({
        id: evSeq,
        incidentId: id,
        userId: openedBy,
        eventType: "INCIDENT_OPENED",
        notes: `Opened ${incidentCode} (${severity}) — ${title}`,
        timestampMs: now,
      });
      if (sourceAlertId) {
        const a = alerts.find((x) => x.id === Number(sourceAlertId));
        if (a) {
          a.status = "ESCALATED";
          a.incidentId = id;
          a.updatedAt = now;
        }
      }
      return this.findIncidentById(id);
    },
    async findIncidentById(id, { organizationId = null } = {}) {
      const inc = incidents.get(id);
      if (!inc) return null;
      if (organizationId && inc.organizationId !== organizationId) return null;
      const au = inc.assignedTo && userRepo ? await userRepo.findById(inc.assignedTo) : null;
      const ou = inc.openedBy && userRepo ? await userRepo.findById(inc.openedBy) : null;
      const ru = inc.resolvedBy && userRepo ? await userRepo.findById(inc.resolvedBy) : null;
      const incEvents = await Promise.all(
        events
          .filter((e) => e.incidentId === id)
          .map(async (e) => {
            const u = e.userId && userRepo ? await userRepo.findById(e.userId) : null;
            return { ...e, userName: u?.fullName ?? null };
          })
      );
      return {
        ...inc,
        assignedToName: au?.fullName ?? null,
        openedByName: ou?.fullName ?? null,
        resolvedByName: ru?.fullName ?? null,
        events: incEvents,
      };
    },
    async listIncidents({ status = null, organizationId = null } = {}) {
      const list = [...incidents.values()].filter(
        (i) =>
          (!status || i.status === status) &&
          (!organizationId || i.organizationId === organizationId)
      );
      return Promise.all(list.map((i) => this.findIncidentById(i.id)));
    },
    async updateIncident(
      id,
      {
        status = null,
        assignedTo = undefined,
        resolutionType = null,
        resolutionNotes = null,
        resolvedBy = null,
        actorId = null,
        eventType = "STATUS_UPDATED",
        eventNotes = null,
      }
    ) {
      const inc = incidents.get(id);
      if (!inc) return null;
      const now = Date.now();
      if (status) inc.status = status;
      if (assignedTo !== undefined) inc.assignedTo = assignedTo;
      if (resolutionType) inc.resolutionType = resolutionType;
      if (resolutionNotes) inc.resolutionNotes = resolutionNotes;
      if (status === "RESOLVED") {
        inc.resolvedBy = resolvedBy || actorId;
        inc.resolvedAt = now;
      }
      evSeq += 1;
      events.push({
        id: evSeq,
        incidentId: id,
        userId: actorId,
        eventType,
        notes: eventNotes || `Incident updated to ${inc.status}`,
        timestampMs: now,
      });
      return this.findIncidentById(id);
    },
  };
}

export function memoryEscalationRepo(userRepo = null, orgRepo = null) {
  const escalations = new Map();
  async function enrich(e) {
    if (!e) return null;
    const cu = e.custodianUserId && userRepo ? await userRepo.findById(e.custodianUserId) : null;
    const lu = e.counselUserId && userRepo ? await userRepo.findById(e.counselUserId) : null;
    const fo = e.fromOrgId && orgRepo ? await orgRepo.findById(e.fromOrgId) : null;
    const to = e.targetOrgId && orgRepo ? await orgRepo.findById(e.targetOrgId) : null;
    return {
      ...e,
      fromOrgName: fo?.name ?? null,
      targetOrgName: to?.name ?? null,
      custodianName: cu?.fullName ?? null,
      custodianPublicKeyPem: cu?.publicKeyPem ?? null,
      custodianKeyFp: cu?.keyFingerprint ?? null,
      counselName: lu?.fullName ?? null,
      counselPublicKeyPem: lu?.publicKeyPem ?? null,
      counselKeyFp: lu?.keyFingerprint ?? null,
    };
  }
  return {
    async createPending(spec) {
      const row = {
        id: crypto.randomUUID(),
        ...spec,
        counselUserId: null,
        counselSignature: null,
        status: "PENDING_COUNSEL_SIGNOFF",
        createdAt: Date.now(),
        escalatedAt: null,
      };
      escalations.set(row.id, row);
      return enrich(row);
    },
    async findById(id) {
      return enrich(escalations.get(id));
    },
    async findLatestForEvidence(evidenceId) {
      const matches = [...escalations.values()]
        .filter((x) => x.evidenceId === evidenceId)
        .sort((a, b) => b.createdAt - a.createdAt);
      return enrich(matches[0]);
    },
    async markEscalated(id, { counselUserId, counselSignature }) {
      const row = escalations.get(id);
      if (!row) return null;
      row.counselUserId = counselUserId;
      row.counselSignature = counselSignature;
      row.status = "ESCALATED";
      row.escalatedAt = Date.now();
      return enrich(row);
    },
  };
}
