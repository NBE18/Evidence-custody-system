import crypto from "crypto";
import { GENESIS_HASH, createEntry } from "../../src/services/hashChain.js";

// In-memory versions of the repositories, used only by tests.

export function memoryUserRepo() {
  const users = new Map();
  const strip = (u) => {
    if (!u) return null;
    const { passwordHash, ...rest } = u;
    return { ...rest };
  };
  return {
    async findByEmailWithPassword(email) {
      for (const u of users.values()) if (u.email === email.toLowerCase()) return { ...u };
      return null;
    },
    async findById(id) {
      return strip(users.get(id));
    },
    async list() {
      return [...users.values()].map(strip);
    },
    async create({ fullName, email, passwordHash, role }) {
      const u = {
        id: crypto.randomUUID(),
        fullName,
        email: email.toLowerCase(),
        passwordHash,
        role,
        isActive: true,
        createdAt: new Date(),
      };
      users.set(u.id, u);
      return strip(u);
    },
    async update(id, { role, isActive }) {
      const u = users.get(id);
      if (!u) return null;
      if (role !== undefined) u.role = role;
      if (isActive !== undefined) u.isActive = isActive;
      return strip(u);
    },
  };
}

export function memoryCaseRepo(userRepo) {
  const cases = new Map();
  let seq = 0;
  return {
    async create({ title, description, citedArticles = [], createdBy }) {
      seq += 1;
      const owner = await userRepo.findById(createdBy);
      const c = {
        id: crypto.randomUUID(),
        caseNumber: `CASE-${new Date().getFullYear()}-${String(seq).padStart(4, "0")}`,
        title,
        description,
        citedArticles: Array.isArray(citedArticles) ? citedArticles : [],
        status: "OPEN",
        createdBy,
        createdByName: owner?.fullName,
        createdAt: new Date(),
      };
      cases.set(c.id, c);
      return { ...c };
    },
    async list({ status } = {}) {
      return [...cases.values()].filter((c) => !status || c.status === status);
    },
    async findById(id) {
      return cases.get(id) ? { ...cases.get(id) } : null;
    },
    async updateStatus(id, status) {
      const c = cases.get(id);
      if (!c) return null;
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
    return {
      ...e,
      caseNumber: c?.caseNumber,
      caseTitle: c?.title,
      caseCitedArticles: c?.citedArticles || [],
      collectedByName: cb?.fullName,
      currentHolderName: ch?.fullName,
      currentHolderRole: ch?.role,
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

    async findById(id) {
      return enrich(items.get(id));
    },

    async list({ caseId, status } = {}) {
      const filtered = [...items.values()].filter(
        (e) => (!caseId || e.caseId === caseId) && (!status || e.status === status)
      );
      return Promise.all(filtered.map(enrich));
    },

    async createWithInitialLog({ evidence, hmacKey }) {
      const stored = {
        ...evidence,
        currentHolder: evidence.collectedBy,
        status: "IN_CUSTODY",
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
          },
          timestampMs: stored.collectedAt,
        },
        hmacKey
      );
      logSeq += 1;
      logs.push({ id: logSeq, ...entry });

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
      timestampMs = Date.now(),
      hmacKey,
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
      logSeq += 1;
      const savedLog = { id: logSeq, ...entry };
      logs.push(savedLog);

      if (newHolderId) item.currentHolder = newHolderId;
      if (newStatus) item.status = newStatus;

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

    async getChainAndAnchor(evidenceId) {
      const evLogs = await Promise.all(
        logs
          .filter((l) => l.evidenceId === evidenceId)
          .map(async (l) => {
            const u = await userRepo.findById(l.userId);
            return { ...l, userName: u?.fullName, userRole: u?.role };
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
      toUserName: tu?.fullName,
      toUserRole: tu?.role,
    };
  }

  return {
    async create({ evidenceId, fromUserId, toUserId, reason, proposedStatus }) {
      const h = {
        id: crypto.randomUUID(),
        evidenceId,
        fromUserId,
        toUserId,
        handoverCode: `HND-${crypto.randomBytes(3).toString("hex").toUpperCase()}`,
        reason,
        proposedStatus,
        status: "PENDING",
        rejectionReason: null,
        createdAt: Date.now(),
        resolvedAt: null,
      };
      handovers.set(h.id, h);
      return enrich(h);
    },
    async findById(id) {
      return enrich(handovers.get(id));
    },
    async list({ userId = null, status = null } = {}) {
      const filtered = [...handovers.values()].filter(
        (h) =>
          (!userId || h.fromUserId === userId || h.toUserId === userId) &&
          (!status || h.status === status)
      );
      return Promise.all(filtered.map(enrich));
    },
    async hasPendingForEvidence(evidenceId) {
      return [...handovers.values()].some(
        (h) => h.evidenceId === evidenceId && h.status === "PENDING"
      );
    },
    async resolve(id, status, rejectionReason = null) {
      const h = handovers.get(id);
      if (!h) return null;
      h.status = status;
      h.rejectionReason = rejectionReason;
      h.resolvedAt = Date.now();
      return enrich(h);
    },
  };
}
