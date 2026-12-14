import crypto from "crypto";
import { Router } from "express";
import jwt from "jsonwebtoken";
import { OAuth2Client } from "google-auth-library";
import { HttpError } from "../middleware/auth.js";
import {
  checkPassword,
  DUMMY_HASH,
  hashPassword,
  MIN_PASSWORD_LENGTH,
} from "../services/passwords.js";
import { requireEmail, requireOneOf, requireString } from "../validation.js";

const SELF_SIGNUP_ROLES = ["INVESTIGATOR", "ANALYST", "AUDITOR"];

export function authRoutes({
  userRepo,
  jwtSecret,
  jwtExpiresIn,
  authenticate,
  loginLimiter,
  googleClientId = "",
  allowGoogleSandbox = false,
  verifyGoogleToken = null,
}) {
  const router = Router();
  const limiter = loginLimiter || ((req, res, next) => next());
  const oauthClient = googleClientId ? new OAuth2Client(googleClientId) : null;

  function issueToken(user) {
    return jwt.sign({ sub: user.id, role: user.role }, jwtSecret, {
      algorithm: "HS256",
      expiresIn: jwtExpiresIn,
    });
  }

  // GET /api/auth/config -> public auth capabilities for login UI
  router.get("/config", (req, res) => {
    res.json({
      googleClientId: googleClientId || null,
      googleSandboxEnabled: !googleClientId && Boolean(allowGoogleSandbox),
    });
  });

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

    const { passwordHash, ...publicUser } = user;
    res.json({ token: issueToken(publicUser), user: publicUser });
  });

  // POST /api/auth/register  { fullName, email, password, role? }
  // Allows officer self-registration for non-admin roles only.
  router.post("/register", limiter, async (req, res) => {
    const fullName = requireString(req.body, "fullName", { min: 2, max: 120 });
    const email = requireEmail(req.body);
    const password = requireString(req.body, "password", {
      min: MIN_PASSWORD_LENGTH,
      max: 200,
    });
    const role =
      req.body?.role !== undefined
        ? requireOneOf(req.body, "role", SELF_SIGNUP_ROLES)
        : "INVESTIGATOR";

    if (await userRepo.findByEmailWithPassword(email)) {
      throw new HttpError(409, "An account with this email already exists");
    }

    const user = await userRepo.create({
      fullName,
      email,
      passwordHash: await hashPassword(password),
      role,
    });

    res.status(201).json({ token: issueToken(user), user });
  });

  // POST /api/auth/google  { credential } (real Google Identity Services ID token)
  router.post("/google", limiter, async (req, res) => {
    let profile = null;

    if (req.body?.credential) {
      const credential = requireString(req.body, "credential", { min: 20, max: 4096 });

      if (verifyGoogleToken) {
        profile = await verifyGoogleToken(credential);
      } else if (oauthClient && googleClientId) {
        try {
          const ticket = await oauthClient.verifyIdToken({
            idToken: credential,
            audience: googleClientId,
          });
          const payload = ticket.getPayload();
          if (!payload?.email || !payload.email_verified) {
            throw new HttpError(401, "Google account email is not verified");
          }
          profile = {
            email: payload.email.toLowerCase(),
            fullName: payload.name || payload.email.split("@")[0],
          };
        } catch (err) {
          if (err instanceof HttpError) throw err;
          throw new HttpError(401, "Invalid or expired Google credential");
        }
      } else {
        throw new HttpError(
          503,
          "Google OAuth is not configured on this server (set GOOGLE_CLIENT_ID in backend/.env)"
        );
      }
    } else if (!googleClientId && allowGoogleSandbox && req.body?.sandboxEmail) {
      // Local offline demo mode when GOOGLE_CLIENT_ID is not yet configured
      const email = requireEmail(req.body, "sandboxEmail");
      const fullName =
        typeof req.body?.sandboxName === "string" && req.body.sandboxName.trim()
          ? req.body.sandboxName.trim().slice(0, 120)
          : email.split("@")[0];
      profile = { email, fullName };
    } else {
      throw new HttpError(400, "Google ID token credential is required");
    }

    if (!profile?.email) {
      throw new HttpError(401, "Unable to verify Google identity");
    }

    let user = await userRepo.findByEmailWithPassword(profile.email);
    if (user) {
      if (!user.isActive) {
        throw new HttpError(401, "Account is disabled");
      }
      const { passwordHash, ...publicUser } = user;
      user = publicUser;
    } else {
      // Auto-provision new officer account on first Google Sign-In (non-admin role)
      const randomSecret = crypto.randomBytes(32).toString("hex");
      user = await userRepo.create({
        fullName: profile.fullName,
        email: profile.email,
        passwordHash: await hashPassword(randomSecret),
        role: "INVESTIGATOR",
      });
    }

    res.json({ token: issueToken(user), user });
  });

  // GET /api/auth/me  -> who am I?
  router.get("/me", authenticate, (req, res) => {
    res.json({ user: req.user });
  });

  return router;
}
