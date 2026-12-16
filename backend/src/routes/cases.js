import { Router } from "express";
import { HttpError, requireRole } from "../middleware/auth.js";
import {
  isUuid,
  optionalString,
  requireOneOf,
  requireString,
} from "../validation.js";
import { suggestLegalDescription } from "../services/legalAgentService.js";
import { CASE_SCOPES } from "../services/sectorRoleService.js";

const CASE_STATUSES = ["OPEN", "CLOSED", "ARCHIVED"];

function sanitizeCitedArticles(raw) {
  if (!Array.isArray(raw)) return [];
  return raw
    .filter(
      (item) =>
        item && typeof item === "object" && item.law_name && item.article_number
    )
    .slice(0, 8)
    .map((item) => ({
      id: String(item.id || "").slice(0, 40),
      law_name: String(item.law_name).slice(0, 200),
      short_citation: String(
        item.short_citation || `${item.law_name} ${item.article_number}`
      ).slice(0, 80),
      article_number: String(item.article_number).slice(0, 60),
      offense_title: String(item.offense_title || "").slice(0, 200),
    }));
}

export function caseRoutes({ caseRepo, authenticate }) {
  const router = Router();
  router.use(authenticate);

  // POST /api/cases/suggest-legal-description -> Cameroon Law Recognitive Agent
  router.post(
    "/suggest-legal-description",
    requireRole("ADMIN", "INVESTIGATOR"),
    async (req, res) => {
      const caseTitle = requireString(req.body, "caseTitle", { min: 4, max: 240 });
      const language = req.body?.language === "fr" ? "fr" : "en";
      const optionalContext =
        optionalString(req.body, "optionalContext", { max: 1000 }) || "";
      const variation = Number.isInteger(req.body?.variation)
        ? req.body.variation
        : 0;

      const suggestion = await suggestLegalDescription({
        caseTitle,
        language,
        optionalContext,
        variation,
      });

      res.json(suggestion);
    }
  );

  // GET /api/cases?status=OPEN - scoped to caller's organization (or escalated to caller's org)
  router.get("/", async (req, res) => {
    const status = req.query.status;
    if (status !== undefined && !CASE_STATUSES.includes(status)) {
      throw new HttpError(400, `status must be one of: ${CASE_STATUSES.join(", ")}`);
    }
    res.json({
      cases: await caseRepo.list({
        status,
        organizationId: req.user.organizationId,
      }),
    });
  });

  // GET /api/cases/:id
  router.get("/:id", async (req, res) => {
    if (!isUuid(req.params.id)) throw new HttpError(404, "Case not found");
    const found = await caseRepo.findById(req.params.id, {
      organizationId: req.user.organizationId,
    });
    if (!found) throw new HttpError(404, "Case not found");
    res.json({ case: found });
  });

  // POST /api/cases  { title, description?, caseScope?, citedArticles? }
  router.post("/", requireRole("ADMIN", "INVESTIGATOR"), async (req, res) => {
    const citedArticles = sanitizeCitedArticles(
      req.body?.citedArticles ?? req.body?.cited_articles
    );
    const defaultScope =
      req.user.sectorMode === "ENTERPRISE_PRIVATE"
        ? req.user.sectorSubtype === "BANKING_FINTECH"
          ? "FINANCIAL_MOMO_FRAUD"
          : "DATA_BREACH"
        : "CRIMINAL_JUDICIAL";
    const caseScope =
      req.body?.caseScope !== undefined
        ? requireOneOf(req.body, "caseScope", CASE_SCOPES)
        : defaultScope;

    const created = await caseRepo.create({
      title: requireString(req.body, "title", { min: 3, max: 200 }),
      description: optionalString(req.body, "description"),
      caseScope,
      citedArticles,
      createdBy: req.user.id,
      organizationId: req.user.organizationId,
    });
    res.status(201).json({ case: created });
  });

  // PATCH /api/cases/:id/status  { status }
  router.patch("/:id/status", requireRole("ADMIN", "INVESTIGATOR"), async (req, res) => {
    if (!isUuid(req.params.id)) throw new HttpError(404, "Case not found");
    const found = await caseRepo.findById(req.params.id, {
      organizationId: req.user.organizationId,
    });
    if (!found) throw new HttpError(404, "Case not found");
    if (found.enterpriseFrozenAt && found.organizationId === req.user.organizationId) {
      throw new HttpError(
        409,
        "Enterprise case timeline is frozen following formal Judicial Escalation"
      );
    }

    const status = requireOneOf(req.body, "status", CASE_STATUSES);
    const updated = await caseRepo.updateStatus(req.params.id, status, {
      organizationId: req.user.organizationId,
    });
    if (!updated) throw new HttpError(404, "Case not found");
    res.json({ case: updated });
  });

  return router;
}
