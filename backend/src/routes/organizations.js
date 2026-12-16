import { Router } from "express";
import { HttpError, requireRole } from "../middleware/auth.js";
import { optionalString, requireOneOf, requireString } from "../validation.js";
import { SEEDED_ORGANIZATIONS } from "../repositories/organizationRepo.js";
import {
  SECTOR_MODES,
  SECTOR_SUBTYPES,
} from "../services/sectorRoleService.js";

export function organizationRoutes({ organizationRepo = null, authenticate }) {
  const router = Router();

  // GET /api/organizations (public directory for login workspace picker & judicial escalation target selector)
  router.get("/", async (req, res) => {
    const sectorMode = req.query.sectorMode ? String(req.query.sectorMode) : null;
    if (sectorMode && !SECTOR_MODES.includes(sectorMode)) {
      throw new HttpError(400, `sectorMode must be one of: ${SECTOR_MODES.join(", ")}`);
    }
    const organizations = organizationRepo
      ? await organizationRepo.list({ sectorMode })
      : SEEDED_ORGANIZATIONS.filter((o) => !sectorMode || o.sectorMode === sectorMode);
    res.json({ organizations });
  });

  // POST /api/organizations (Admin workspace provisioning)
  router.post("/", authenticate, requireRole("ADMIN"), async (req, res) => {
    if (!organizationRepo) {
      throw new HttpError(503, "Organization provisioning repository unavailable");
    }
    const name = requireString(req.body, "name", { min: 3, max: 180 });
    const rawSlug = requireString(req.body, "slug", { min: 3, max: 80 }).toLowerCase();
    if (!/^[a-z0-9-]+$/.test(rawSlug)) {
      throw new HttpError(400, "slug may contain only lowercase letters, numbers, and hyphens");
    }
    const sectorMode = requireOneOf(req.body, "sectorMode", SECTOR_MODES);
    const sectorSubtype = requireOneOf(req.body, "sectorSubtype", SECTOR_SUBTYPES);
    const regNumber = optionalString(req.body, "regNumber", { max: 120 });

    if (await organizationRepo.findBySlug(rawSlug)) {
      throw new HttpError(409, "An organization with this slug already exists");
    }

    const organization = await organizationRepo.create({
      slug: rawSlug,
      name,
      sectorMode,
      sectorSubtype,
      regNumber,
    });
    res.status(201).json({ organization });
  });

  return router;
}
