import crypto from "crypto";
import { Router } from "express";
import jwt from "jsonwebtoken";
import { OAuth2Client } from "google-auth-library";
import { HttpError } from "../middleware/auth.js";
import { noCacheAuthHeaders } from "../middleware/security.js";
import {
  checkPassword,
  DUMMY_HASH,
  hashPassword,
  MIN_PASSWORD_LENGTH,
} from "../services/passwords.js";
import {
  isUuid,
  requireEmail,
  requireOneOf,
  requirePassword,
  requireString,
} from "../validation.js";
import {
  DEFAULT_JUDICIAL_ORG_ID,
  normalizeToDbRole,
} from "../services/sectorRoleService.js";

const SELF_SIGNUP_ROLES = [
  "INVESTIGATOR",
  "ACQUIRER",
  "ANALYST",
  "AUDITOR",
  "REVIEWER",
];

export function authRoutes({
  userRepo,
  organizationRepo = null,
  jwtSecret,
  jwtExpiresIn,
  authenticate,
  loginLimiter,
  accountLockout = null,
  revocationStore = null,
  accessAuditRepo = null,
  googleClientId = "",
  allowGoogleSandbox = false,
  verifyGoogleToken = null,
}) {
  const router = Router();
  router.use(noCacheAuthHeaders);

  const limiter = loginLimiter || ((req, res, next) => next());
  const oauthClient = googleClientId ? new OAuth2Client(googleClientId) : null;

  function issueToken(user) {
    return jwt.sign(
      {
        sub: user.id,
        role: user.role,
        jti: crypto.randomUUID(),
      },
      jwtSecret,
      {
        algorithm: "HS256",
        issuer: "deccs-auth",
        audience: "deccs-api",
        expiresIn: jwtExpiresIn,
      }
    );
  }

  async function resolveRequestedOrgId(body) {
    if (!body?.organizationId && !body?.organizationSlug) {
      return DEFAULT_JUDICIAL_ORG_ID;
    }
    if (body?.organizationId) {
      if (!isUuid(body.organizationId)) {
        throw new HttpError(400, "organizationId must be a valid UUID");
      }
      if (organizationRepo) {
        const found = await organizationRepo.findById(body.organizationId);
        if (!found) throw new HttpError(404, "Organization not found");
        return found.id;
      }
      return body.organizationId;
    }
    if (organizationRepo && body?.organizationSlug) {
      const found = await organizationRepo.findBySlug(body.organizationSlug);
      if (!found) throw new HttpError(404, "Organization not found");
      return found.id;
    }
    return DEFAULT_JUDICIAL_ORG_ID;
  }

  async function logAuthEvent(
    req,
    {
      organizationId = DEFAULT_JUDICIAL_ORG_ID,
      userId = null,
      userRole = "ANONYMOUS",
      action,
      reason,
    }
  ) {
    if (!accessAuditRepo) return;
    try {
      await accessAuditRepo.logAccess({
        organizationId,
        evidenceId: null,
        userId,
        userRole,
        action,
        ipAddress: req.ip || req.socket?.remoteAddress || null,
        userAgent: String(req.headers?.["user-agent"] || "").slice(0, 240) || null,
        reason,
      });
    } catch {
      // Never break auth flow on audit write failure
    }
  }

  // GET /api/auth/config -> public auth capabilities for login UI
  router.get("/config", (req, res) => {
    const sandboxAllowed =
      process.env.NODE_ENV !== "production" && !googleClientId && Boolean(allowGoogleSandbox);
    res.json({
      googleClientId: googleClientId || null,
      googleSandboxEnabled: sandboxAllowed,
    });
  });

  // POST /api/auth/login  { email, password }
  router.post("/login", limiter, async (req, res) => {
    const email = requireEmail(req.body);
    const password = requirePassword(req.body, "password", { min: 1, maxBytes: 72 });

    // Per-account lockout check (defends against distributed / rotating-IP brute force)
    const lock = accountLockout?.check(email);
    if (lock?.locked) {
      res.setHeader("Retry-After", String(lock.retryAfterSec));
      await logAuthEvent(req, {
        action: "AUTH_LOGIN_LOCKED",
        reason: `Account temporarily locked after repeated failures (${email})`,
      });
      throw new HttpError(
        429,
        "Account temporarily locked due to repeated failed login attempts. Please try again later."
      );
    }

    const user = await userRepo.findByEmailWithPassword(email);
    const ok = await checkPassword(password, user?.passwordHash ?? DUMMY_HASH);

    // Same generic error for unknown email, wrong password, or disabled account (anti-enumeration)
    if (!user || !ok || !user.isActive) {
      accountLockout?.recordFailure(email);
      await logAuthEvent(req, {
        organizationId: user?.organizationId || DEFAULT_JUDICIAL_ORG_ID,
        userId: user?.id ?? null,
        userRole: user?.role ?? "ANONYMOUS",
        action: "AUTH_LOGIN_FAILED",
        reason: !user
          ? `Failed login for unrecognized account (${email})`
          : !user.isActive
          ? `Blocked login attempt on disabled account (${email})`
          : `Invalid password attempt (${email})`,
      });
      throw new HttpError(401, "Invalid email or password");
    }

    accountLockout?.clear(email);
    const { passwordHash, ...publicUser } = user;
    await logAuthEvent(req, {
      organizationId: publicUser.organizationId,
      userId: publicUser.id,
      userRole: publicUser.role,
      action: "AUTH_LOGIN_SUCCESS",
      reason: `Authenticated via password (${publicUser.email})`,
    });
    res.json({ token: issueToken(publicUser), user: publicUser });
  });

  // POST /api/auth/register  { fullName, email, password, role? }
  // Allows officer self-registration for non-admin roles only with strong password validation.
  router.post("/register", limiter, async (req, res) => {
    const fullName = requireString(req.body, "fullName", { min: 2, max: 120 });
    const email = requireEmail(req.body);
    const password = requirePassword(req.body, "password", {
      min: MIN_PASSWORD_LENGTH,
      maxBytes: 72,
      enforceComplexity: true,
    });
    const rawRole =
      req.body?.role !== undefined
        ? requireOneOf(req.body, "role", SELF_SIGNUP_ROLES)
        : "INVESTIGATOR";
    const role = normalizeToDbRole(rawRole);
    const organizationId = await resolveRequestedOrgId(req.body);

    if (await userRepo.findByEmailWithPassword(email)) {
      throw new HttpError(409, "An account with this email already exists");
    }

    const user = await userRepo.create({
      fullName,
      email,
      passwordHash: await hashPassword(password),
      role,
      organizationId,
    });

    await logAuthEvent(req, {
      organizationId: user.organizationId,
      userId: user.id,
      userRole: user.role,
      action: "AUTH_REGISTER",
      reason: `Officer self-registered (${user.email})`,
    });

    res.status(201).json({ token: issueToken(user), user });
  });

  // POST /api/auth/google  { credential } (real Google Identity Services ID token)
  router.post("/google", limiter, async (req, res) => {
    let profile = null;
    let usedSandbox = false;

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
    } else if (
      process.env.NODE_ENV !== "production" &&
      !googleClientId &&
      allowGoogleSandbox &&
      req.body?.sandboxEmail
    ) {
      // Local offline demo mode only (strictly disabled in production & cannot hijack ADMIN accounts)
      usedSandbox = true;
      const email = requireEmail(req.body, "sandboxEmail");
      const fullName =
        typeof req.body?.sandboxName === "string" && req.body.sandboxName.trim()
          ? requireString(req.body, "sandboxName", { min: 1, max: 120 })
          : email.split("@")[0];
      profile = { email, fullName };
    } else {
      throw new HttpError(400, "Google ID token credential is required");
    }

    if (!profile?.email) {
      await logAuthEvent(req, {
        action: "AUTH_GOOGLE_FAILED",
        reason: "Invalid or unverifiable SSO credential",
      });
      throw new HttpError(401, "Unable to verify Google identity");
    }

    let user = await userRepo.findByEmailWithPassword(profile.email);
    if (user) {
      if (usedSandbox && user.role === "ADMIN") {
        await logAuthEvent(req, {
          userId: user.id,
          userRole: user.role,
          action: "AUTH_SANDBOX_ADMIN_BLOCKED",
          reason: `Blocked sandbox SSO attempt against privileged ADMIN account (${user.email})`,
        });
        throw new HttpError(
          403,
          "Sandbox SSO cannot authenticate privileged Admin accounts. Use verified credentials."
        );
      }
      if (!user.isActive) {
        throw new HttpError(401, "Invalid email or password");
      }
      const { passwordHash, ...publicUser } = user;
      user = publicUser;
    } else {
      // Auto-provision new officer account on first verified SSO (non-admin role)
      const organizationId = await resolveRequestedOrgId(req.body);
      const randomSecret = crypto.randomBytes(32).toString("hex");
      user = await userRepo.create({
        fullName: profile.fullName,
        email: profile.email,
        passwordHash: await hashPassword(randomSecret),
        role: "INVESTIGATOR",
        organizationId,
      });
    }

    await logAuthEvent(req, {
      organizationId: user.organizationId,
      userId: user.id,
      userRole: user.role,
      action: "AUTH_GOOGLE_LOGIN",
      reason: `Authenticated via ${usedSandbox ? "Institutional SSO Sandbox" : "Verified Google OAuth"} (${user.email})`,
    });

    res.json({ token: issueToken(user), user });
  });

  // POST /api/auth/logout -> immediately revokes current JWT (jti) so stolen/logged-out tokens cannot be replayed
  router.post("/logout", authenticate, async (req, res) => {
    if (req.authToken?.jti && revocationStore) {
      revocationStore.revoke(req.authToken.jti, req.authToken.exp);
    }
    await logAuthEvent(req, {
      organizationId: req.user.organizationId,
      userId: req.user.id,
      userRole: req.user.role,
      action: "AUTH_LOGOUT",
      reason: `Officer signed out and revoked active session token (${req.user.email})`,
    });
    res.json({ loggedOut: true });
  });

  // GET /api/auth/me  -> who am I?
  router.get("/me", authenticate, (req, res) => {
    res.json({ user: req.user });
  });

  return router;
}
