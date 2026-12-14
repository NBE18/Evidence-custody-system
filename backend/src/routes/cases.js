import { Router } from "express";
import { HttpError, requireRole } from "../middleware/auth.js";
import {
  isUuid,
  optionalString,
  requireOneOf,
  requireString,
} from "../validation.js";

const CASE_STATUSES = ["OPEN", "CLOSED", "ARCHIVED"];

export function caseRoutes({ caseRepo, authenticate }) {
  const router = Router();
  router.use(authenticate);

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

  // POST /api/cases  { title, description? }  - Investigator or Admin
  router.post("/", requireRole("ADMIN", "INVESTIGATOR"), async (req, res) => {
    const created = await caseRepo.create({
      title: requireString(req.body, "title", { min: 3, max: 200 }),
      description: optionalString(req.body, "description"),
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
