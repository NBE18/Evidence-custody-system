import { Router } from "express";
import { HttpError, requireRole } from "../middleware/auth.js";
import {
  isUuid,
  optionalString,
  requireOneOf,
  requireString,
} from "../validation.js";
import { suggestLegalDescription } from "../services/legalAgentService.js";

const CASE_STATUSES = ["OPEN", "CLOSED", "ARCHIVED"];

function sanitizeCitedArticles(raw) {
  if (!Array.isArray(raw)) return [];
  return raw
    .filter((item) => item && typeof item === "object" && item.law_name && item.article_number)
    .slice(0, 8)
    .map((item) => ({
      id: String(item.id || "").slice(0, 40),
      law_name: String(item.law_name).slice(0, 200),
      short_citation: String(item.short_citation || `${item.law_name} ${item.article_number}`).slice(0, 80),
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
      const optionalContext = optionalString(req.body, "optionalContext", { max: 1000 }) || "";
      const variation = Number.isInteger(req.body?.variation) ? req.body.variation : 0;

      const suggestion = await suggestLegalDescription({
        caseTitle,
        language,
        optionalContext,
        variation,
      });

      res.json(suggestion);
    }
  );

  // GET /api/cases?status=OPEN  - every role can view cases
  router.get("/", async (req, res) => {
    const status = req.query.status;
    if (status !== undefined && !CASE_STATUSES.includes(status)) {
      throw new HttpError(400, `status must be one of: ${CASE_STATUSES.join(", ")}`);
    }
    res.json({ cases: await caseRepo.list({ status }) });
  });

  // GET /api/cases/:id
  router.get("/:id", async (req, res) => {
    if (!isUuid(req.params.id)) throw new HttpError(404, "Case not found");
    const found = await caseRepo.findById(req.params.id);
    if (!found) throw new HttpError(404, "Case not found");
    res.json({ case: found });
  });

  // POST /api/cases  { title, description?, citedArticles? }  - Investigator or Admin
  router.post("/", requireRole("ADMIN", "INVESTIGATOR"), async (req, res) => {
    const citedArticles = sanitizeCitedArticles(
      req.body?.citedArticles ?? req.body?.cited_articles
    );
    const created = await caseRepo.create({
      title: requireString(req.body, "title", { min: 3, max: 200 }),
      description: optionalString(req.body, "description"),
      citedArticles,
      createdBy: req.user.id,
    });
    res.status(201).json({ case: created });
  });

  // PATCH /api/cases/:id/status  { status }  - Investigator or Admin
  router.patch("/:id/status", requireRole("ADMIN", "INVESTIGATOR"), async (req, res) => {
    if (!isUuid(req.params.id)) throw new HttpError(404, "Case not found");
    const status = requireOneOf(req.body, "status", CASE_STATUSES);
    const updated = await caseRepo.updateStatus(req.params.id, status);
    if (!updated) throw new HttpError(404, "Case not found");
    res.json({ case: updated });
  });

  return router;
}
