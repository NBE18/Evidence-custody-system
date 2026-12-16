import { Router } from "express";
import { HttpError, requireRole } from "../middleware/auth.js";
import { hashPassword, MIN_PASSWORD_LENGTH } from "../services/passwords.js";
import {
  isUuid,
  optionalString,
  requireEmail,
  requireOneOf,
  requirePassword,
  requireString,
} from "../validation.js";
import { normalizeToDbRole } from "../services/sectorRoleService.js";

const ACCEPTED_ROLE_INPUTS = [
  "ADMIN",
  "INVESTIGATOR",
  "ACQUIRER",
  "ANALYST",
  "AUDITOR",
  "REVIEWER",
];

function parseOptionalTimestamp(raw, fieldName) {
  if (raw === undefined) return undefined;
  if (raw === null || raw === "") return null;
  const num =
    typeof raw === "number" ? raw : Number(raw) || Date.parse(String(raw));
  if (Number.isNaN(num) || num <= 0) {
    throw new HttpError(400, `${fieldName} must be a valid date or Unix timestamp`);
  }
  return num;
}

// User management (Tenant Admin) + active accredited custodian lookup scoped to caller's organization.
export function userRoutes({ userRepo, authenticate }) {
  const router = Router();
  router.use(authenticate);

  // GET /api/users/custodians - lists active, non-expired accredited non-reviewer custodians in caller's org
  router.get("/custodians", async (req, res) => {
    const now = Date.now();
    const all = await userRepo.list({ organizationId: req.user.organizationId });
    const custodians = all
      .filter(
        (u) =>
          u.isActive &&
          u.role !== "AUDITOR" &&
          (!u.accreditationExpiresAt || Number(u.accreditationExpiresAt) >= now)
      )
      .map(({ id, fullName, role, canonicalRole, roleLabels, accreditationRef }) => ({
        id,
        fullName,
        role,
        canonicalRole,
        roleLabels,
        accreditationRef: accreditationRef ?? null,
      }));
    res.json({ custodians });
  });

  router.use(requireRole("ADMIN"));

  // GET /api/users
  router.get("/", async (req, res) => {
    res.json({
      users: await userRepo.list({ organizationId: req.user.organizationId }),
    });
  });

  // POST /api/users  { fullName, email, password, role, accreditationRef?, accreditationExpiresAt? }
  router.post("/", async (req, res) => {
    const fullName = requireString(req.body, "fullName", { max: 120 });
    const email = requireEmail(req.body);
    const password = requirePassword(req.body, "password", {
      min: MIN_PASSWORD_LENGTH,
      maxBytes: 72,
    });
    const rawRole = requireOneOf(req.body, "role", ACCEPTED_ROLE_INPUTS);
    const role = normalizeToDbRole(rawRole);
    const accreditationRef = optionalString(req.body, "accreditationRef", {
      max: 140,
    });
    const accreditationExpiresAt =
      parseOptionalTimestamp(
        req.body?.accreditationExpiresAt,
        "accreditationExpiresAt"
      ) ?? null;

    if (await userRepo.findByEmailWithPassword(email)) {
      throw new HttpError(409, "A user with this email already exists");
    }

    const user = await userRepo.create({
      fullName,
      email,
      passwordHash: await hashPassword(password),
      role,
      organizationId: req.user.organizationId,
      accreditationRef,
      accreditationExpiresAt,
    });
    res.status(201).json({ user });
  });

  // PATCH /api/users/:id  { role?, isActive?, accreditationRef?, accreditationExpiresAt? }
  router.patch("/:id", async (req, res) => {
    const { id } = req.params;
    if (!isUuid(id)) throw new HttpError(404, "User not found");

    const target = await userRepo.findById(id);
    if (!target || target.organizationId !== req.user.organizationId) {
      throw new HttpError(404, "User not found");
    }

    const changes = {};
    if (req.body?.role !== undefined) {
      const rawRole = requireOneOf(req.body, "role", ACCEPTED_ROLE_INPUTS);
      changes.role = normalizeToDbRole(rawRole);
    }
    if (req.body?.isActive !== undefined) {
      if (typeof req.body.isActive !== "boolean") {
        throw new HttpError(400, "isActive must be true or false");
      }
      changes.isActive = req.body.isActive;
    }
    if (req.body?.accreditationRef !== undefined) {
      changes.accreditationRef = optionalString(req.body, "accreditationRef", {
        max: 140,
      });
    }
    if (req.body?.accreditationExpiresAt !== undefined) {
      changes.accreditationExpiresAt = parseOptionalTimestamp(
        req.body.accreditationExpiresAt,
        "accreditationExpiresAt"
      );
    }
    if (Object.keys(changes).length === 0) {
      throw new HttpError(
        400,
        "Nothing to update (role, isActive, accreditationRef, or accreditationExpiresAt)"
      );
    }

    if (
      id === req.user.id &&
      (changes.isActive === false || (changes.role && changes.role !== "ADMIN"))
    ) {
      throw new HttpError(400, "You cannot disable or demote your own account");
    }

    const user = await userRepo.update(id, changes);
    if (!user) throw new HttpError(404, "User not found");
    res.json({ user });
  });

  return router;
}
