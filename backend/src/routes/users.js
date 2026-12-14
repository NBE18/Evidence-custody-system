import { Router } from "express";
import { HttpError, ROLES, requireRole } from "../middleware/auth.js";
import { hashPassword, MIN_PASSWORD_LENGTH } from "../services/passwords.js";
import {
  isUuid,
  requireEmail,
  requireOneOf,
  requireString,
} from "../validation.js";

// User management (Admin) + active custodian lookup for transfers.
export function userRoutes({ userRepo, authenticate }) {
  const router = Router();
  router.use(authenticate);

  // GET /api/users/custodians  - lists active non-auditor users eligible to receive evidence
  router.get("/custodians", async (req, res) => {
    const all = await userRepo.list();
    const custodians = all
      .filter((u) => u.isActive && u.role !== "AUDITOR")
      .map(({ id, fullName, role }) => ({ id, fullName, role }));
    res.json({ custodians });
  });

  router.use(requireRole("ADMIN"));

  // GET /api/users
  router.get("/", async (req, res) => {
    res.json({ users: await userRepo.list() });
  });

  // POST /api/users  { fullName, email, password, role }
  router.post("/", async (req, res) => {
    const fullName = requireString(req.body, "fullName", { max: 120 });
    const email = requireEmail(req.body);
    const password = requireString(req.body, "password", {
      min: MIN_PASSWORD_LENGTH,
      max: 200,
    });
    const role = requireOneOf(req.body, "role", ROLES);

    if (await userRepo.findByEmailWithPassword(email)) {
      throw new HttpError(409, "A user with this email already exists");
    }

    const user = await userRepo.create({
      fullName,
      email,
      passwordHash: await hashPassword(password),
      role,
    });
    res.status(201).json({ user });
  });

  // PATCH /api/users/:id  { role?, isActive? }
  router.patch("/:id", async (req, res) => {
    const { id } = req.params;
    if (!isUuid(id)) throw new HttpError(404, "User not found");

    const changes = {};
    if (req.body?.role !== undefined) {
      changes.role = requireOneOf(req.body, "role", ROLES);
    }
    if (req.body?.isActive !== undefined) {
      if (typeof req.body.isActive !== "boolean") {
        throw new HttpError(400, "isActive must be true or false");
      }
      changes.isActive = req.body.isActive;
    }
    if (Object.keys(changes).length === 0) {
      throw new HttpError(400, "Nothing to update (role or isActive)");
    }

    // Stop an admin from locking themselves out.
    if (id === req.user.id && (changes.isActive === false || (changes.role && changes.role !== "ADMIN"))) {
      throw new HttpError(400, "You cannot disable or demote your own account");
    }

    const user = await userRepo.update(id, changes);
    if (!user) throw new HttpError(404, "User not found");
    res.json({ user });
  });

  return router;
}
