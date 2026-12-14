import { Router } from "express";
import jwt from "jsonwebtoken";
import { HttpError } from "../middleware/auth.js";
import { checkPassword, DUMMY_HASH } from "../services/passwords.js";
import { requireEmail, requireString } from "../validation.js";

export function authRoutes({ userRepo, jwtSecret, jwtExpiresIn, authenticate, loginLimiter }) {
  const router = Router();
  const limiter = loginLimiter || ((req, res, next) => next());

  // POST /api/auth/login  { email, password }
  router.post("/login", limiter, async (req, res) => {
    const email = requireEmail(req.body);
    const password = requireString(req.body, "password", { max: 200 });

    const user = await userRepo.findByEmailWithPassword(email);
    const ok = await checkPassword(password, user?.passwordHash ?? DUMMY_HASH);

    // Same message for wrong email and wrong password.
    if (!user || !ok || !user.isActive) {
      throw new HttpError(401, "Invalid email or password");
    }

    const token = jwt.sign({ sub: user.id, role: user.role }, jwtSecret, {
      algorithm: "HS256",
      expiresIn: jwtExpiresIn,
    });

    const { passwordHash, ...publicUser } = user;
    res.json({ token, user: publicUser });
  });

  // GET /api/auth/me  -> who am I?
  router.get("/me", authenticate, (req, res) => {
    res.json({ user: req.user });
  });

  return router;
}
