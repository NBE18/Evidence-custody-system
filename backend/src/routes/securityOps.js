import { Router } from "express";
import { HttpError, requireRole } from "../middleware/auth.js";
import {
  isUuid,
  optionalString,
  requireOneOf,
  requireString,
} from "../validation.js";
import {
  buildProcessComplianceReport,
  CAMEROON_CISA_LEGAL_MATRIX,
  CAMEROON_EXTERNAL_ENTITIES,
  evaluateStatutoryReportability,
  runDetectionAndGapSweep,
} from "../services/securityOpsService.js";

const ALERT_STATUSES = ["OPEN", "ACKNOWLEDGED", "ESCALATED", "CLOSED"];
const INCIDENT_STATUSES = ["OPEN", "INVESTIGATING", "CONTAINED", "RESOLVED"];
const SEVERITIES = ["LOW", "MEDIUM", "HIGH", "CRITICAL"];
const RESOLUTION_TYPES = [
  "RECOVERED_FROM_REPLICA",
  "DECLARED_COMPROMISED",
  "CONTAINED",
  "FALSE_POSITIVE",
];

export function securityOpsRoutes({
  securityOpsRepo,
  evidenceRepo,
  caseRepo = null,
  handoverRepo = null,
  userRepo = null,
  tsaRepo = null,
  accessAuditRepo = null,
  storageDir,
  fileEncryptionKey,
  chainHmacKey,
  authenticate,
}) {
  const router = Router();
  router.use(authenticate);

  // GET /api/security/entities -> Identify: Cameroon external judicial/forensic catalog + CISA legal matrix
  router.get("/entities", (req, res) => {
    res.json({
      sectorMode: req.user.sectorMode,
      sectorSubtype: req.user.sectorSubtype,
      entities: CAMEROON_EXTERNAL_ENTITIES,
      legalAlignmentMatrix: CAMEROON_CISA_LEGAL_MATRIX,
    });
  });

  // POST /api/security/sweep -> Identify + Detect: runs full continuous-monitoring & custody-gap sweep
  router.post(
    "/sweep",
    requireRole("ADMIN", "INVESTIGATOR", "AUDITOR"),
    async (req, res) => {
      const thresholds =
        req.body?.thresholds && typeof req.body.thresholds === "object"
          ? req.body.thresholds
          : undefined;
      const result = await runDetectionAndGapSweep({
        organizationId: req.user.organizationId,
        sectorMode: req.user.sectorMode,
        sectorSubtype: req.user.sectorSubtype,
        evidenceRepo,
        handoverRepo,
        userRepo,
        accessAuditRepo,
        securityOpsRepo,
        storageDir,
        fileEncryptionKey,
        chainHmacKey,
        thresholds,
      });
      res.json(result);
    }
  );

  // GET /api/security/compliance-report -> CISA "Audit Your Processes" scorecard grounded in Cameroon law
  router.get("/compliance-report", async (req, res) => {
    const report = await buildProcessComplianceReport({
      organizationId: req.user.organizationId,
      sectorMode: req.user.sectorMode,
      sectorSubtype: req.user.sectorSubtype,
      evidenceRepo,
      handoverRepo,
      userRepo,
      tsaRepo,
      accessAuditRepo,
      securityOpsRepo,
      storageDir,
      fileEncryptionKey,
      chainHmacKey,
    });
    res.json(report);
  });

  // GET /api/security/alerts?status=OPEN
  router.get("/alerts", async (req, res) => {
    const status = req.query.status ? String(req.query.status) : null;
    if (status && !ALERT_STATUSES.includes(status)) {
      throw new HttpError(400, `status must be one of: ${ALERT_STATUSES.join(", ")}`);
    }
    const alerts = securityOpsRepo
      ? await securityOpsRepo.listAlerts({
          status,
          organizationId: req.user.organizationId,
        })
      : [];
    res.json({ alerts });
  });

  // PATCH /api/security/alerts/:id  { status: "ACKNOWLEDGED" | "CLOSED" }
  router.patch(
    "/alerts/:id",
    requireRole("ADMIN", "INVESTIGATOR"),
    async (req, res) => {
      if (!securityOpsRepo) throw new HttpError(503, "Security operations store unavailable");
      const id = Number(req.params.id);
      if (!Number.isInteger(id) || id <= 0) throw new HttpError(404, "Alert not found");

      const existing = await securityOpsRepo.findAlertById(id, {
        organizationId: req.user.organizationId,
      });
      if (!existing) throw new HttpError(404, "Alert not found");

      const status = requireOneOf(req.body, "status", ["ACKNOWLEDGED", "CLOSED"]);
      const updated = await securityOpsRepo.updateAlertStatus(id, { status });
      res.json({ alert: updated });
    }
  );

  // POST /api/security/alerts/:id/escalate -> Respond: escalates a detected alert into a formal incident
  router.post(
    "/alerts/:id/escalate",
    requireRole("ADMIN", "INVESTIGATOR"),
    async (req, res) => {
      if (!securityOpsRepo) throw new HttpError(503, "Security operations store unavailable");
      const id = Number(req.params.id);
      if (!Number.isInteger(id) || id <= 0) throw new HttpError(404, "Alert not found");

      const alert = await securityOpsRepo.findAlertById(id, {
        organizationId: req.user.organizationId,
      });
      if (!alert) throw new HttpError(404, "Alert not found");
      if (alert.incidentId) {
        const existing = await securityOpsRepo.findIncidentById(alert.incidentId, {
          organizationId: req.user.organizationId,
        });
        return res.json({ incident: existing, alreadyEscalated: true });
      }

      let caseScope = "CRIMINAL_JUDICIAL";
      if (alert.evidenceId) {
        const ev = await evidenceRepo.findById(alert.evidenceId, {
          organizationId: req.user.organizationId,
        });
        if (ev?.caseScope) caseScope = ev.caseScope;
      }

      const assignedTo = req.body?.assignedTo ? String(req.body.assignedTo) : req.user.id;
      if (assignedTo && !isUuid(assignedTo)) {
        throw new HttpError(400, "assignedTo must be a valid officer UUID");
      }
      const extraNotes = optionalString(req.body, "notes", { max: 1000 });
      const reportability = evaluateStatutoryReportability({
        category: alert.category,
        severity: alert.severity,
        evidenceId: alert.evidenceId,
        sectorMode: req.user.sectorMode,
        sectorSubtype: req.user.sectorSubtype,
        caseScope,
      });

      const incident = await securityOpsRepo.createIncident({
        organizationId: req.user.organizationId,
        evidenceId: alert.evidenceId,
        category: alert.category,
        severity: alert.severity,
        title: alert.title,
        description: extraNotes
          ? `${alert.details}\n\nEscalation Notes: ${extraNotes}`
          : alert.details,
        reportable: reportability.reportable,
        reportingBodies: reportability.reportingBodies,
        assignedTo,
        openedBy: req.user.id,
        sourceAlertId: alert.id,
      });

      res.status(201).json({ incident, reportability });
    }
  );

  // GET /api/security/incidents?status=...
  router.get("/incidents", async (req, res) => {
    const status = req.query.status ? String(req.query.status) : null;
    if (status && !INCIDENT_STATUSES.includes(status)) {
      throw new HttpError(400, `status must be one of: ${INCIDENT_STATUSES.join(", ")}`);
    }
    const incidents = securityOpsRepo
      ? await securityOpsRepo.listIncidents({
          status,
          organizationId: req.user.organizationId,
        })
      : [];
    res.json({ incidents });
  });

  // GET /api/security/incidents/:id
  router.get("/incidents/:id", async (req, res) => {
    if (!securityOpsRepo || !isUuid(req.params.id)) {
      throw new HttpError(404, "Incident not found");
    }
    const incident = await securityOpsRepo.findIncidentById(req.params.id, {
      organizationId: req.user.organizationId,
    });
    if (!incident) throw new HttpError(404, "Incident not found");
    res.json({ incident });
  });

  // POST /api/security/incidents -> Respond: manually open a chain-of-custody or security incident
  router.post(
    "/incidents",
    requireRole("ADMIN", "INVESTIGATOR"),
    async (req, res) => {
      if (!securityOpsRepo) throw new HttpError(503, "Security operations store unavailable");
      const title = requireString(req.body, "title", { min: 4, max: 240 });
      const description = requireString(req.body, "description", { min: 5, max: 2000 });
      const category =
        optionalString(req.body, "category", { max: 80 }) || "CHAIN_OR_VAULT_BREACH";
      const severity =
        req.body?.severity !== undefined
          ? requireOneOf(req.body, "severity", SEVERITIES)
          : "HIGH";
      const evidenceId = optionalString(req.body, "evidenceId", { max: 40 });
      let caseScope =
        optionalString(req.body, "caseScope", { max: 60 }) ||
        (req.user.sectorMode === "ENTERPRISE_PRIVATE" ? "DATA_BREACH" : "CRIMINAL_JUDICIAL");
      if (evidenceId) {
        const ev = await evidenceRepo.findById(evidenceId, {
          organizationId: req.user.organizationId,
        });
        if (!ev) throw new HttpError(404, "Referenced exhibit not found");
        if (!req.body?.caseScope && ev.caseScope) caseScope = ev.caseScope;
      } else if (req.body?.caseId && caseRepo) {
        const c = await caseRepo.findById(req.body.caseId, {
          organizationId: req.user.organizationId,
        });
        if (c?.caseScope && !req.body?.caseScope) caseScope = c.caseScope;
      }
      const assignedTo = req.body?.assignedTo ? String(req.body.assignedTo) : req.user.id;
      if (assignedTo && !isUuid(assignedTo)) {
        throw new HttpError(400, "assignedTo must be a valid officer UUID");
      }

      const reportability = evaluateStatutoryReportability({
        category,
        severity,
        evidenceId,
        sectorMode: req.user.sectorMode,
        sectorSubtype: req.user.sectorSubtype,
        caseScope,
      });

      const incident = await securityOpsRepo.createIncident({
        organizationId: req.user.organizationId,
        evidenceId,
        category,
        severity,
        title,
        description,
        reportable: reportability.reportable,
        reportingBodies: reportability.reportingBodies,
        assignedTo,
        openedBy: req.user.id,
      });

      res.status(201).json({ incident, reportability });
    }
  );

  // PATCH /api/security/incidents/:id -> Respond: advance status, assign officer, or record resolution
  router.patch(
    "/incidents/:id",
    requireRole("ADMIN", "INVESTIGATOR"),
    async (req, res) => {
      if (!securityOpsRepo || !isUuid(req.params.id)) {
        throw new HttpError(404, "Incident not found");
      }
      const existing = await securityOpsRepo.findIncidentById(req.params.id, {
        organizationId: req.user.organizationId,
      });
      if (!existing) throw new HttpError(404, "Incident not found");

      const status =
        req.body?.status !== undefined
          ? requireOneOf(req.body, "status", INCIDENT_STATUSES)
          : null;
      const resolutionType =
        req.body?.resolutionType !== undefined && req.body?.resolutionType !== null
          ? requireOneOf(req.body, "resolutionType", RESOLUTION_TYPES)
          : null;
      const resolutionNotes = optionalString(req.body, "resolutionNotes", {
        max: 2000,
      });
      const notes = optionalString(req.body, "notes", { max: 1500 });

      let assignedTo = undefined;
      if (req.body?.assignedTo !== undefined) {
        if (req.body.assignedTo === null || req.body.assignedTo === "") {
          assignedTo = null;
        } else {
          if (!isUuid(req.body.assignedTo)) {
            throw new HttpError(400, "assignedTo must be a valid officer UUID");
          }
          assignedTo = req.body.assignedTo;
        }
      }

      const updated = await securityOpsRepo.updateIncident(existing.id, {
        status,
        assignedTo,
        resolutionType,
        resolutionNotes,
        resolvedBy: status === "RESOLVED" ? req.user.id : null,
        actorId: req.user.id,
        eventType:
          status === "RESOLVED" ? "INCIDENT_RESOLVED" : "INCIDENT_UPDATED",
        eventNotes: notes,
      });

      res.json({ incident: updated });
    }
  );

  return router;
}
