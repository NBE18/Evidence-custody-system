import cors from "cors";
import express from "express";
import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";
import {
  authenticate,
  createTokenRevocationStore,
  HttpError,
} from "./middleware/auth.js";
import {
  createAccountLockoutTracker,
  createLoginRateLimiter,
  rejectPrototypePollution,
  securityHeaders,
} from "./middleware/security.js";
import { authRoutes } from "./routes/auth.js";
import { userRoutes } from "./routes/users.js";
import { caseRoutes } from "./routes/cases.js";
import { evidenceRoutes } from "./routes/evidence.js";
import { auditRoutes } from "./routes/audit.js";
import { publicRoutes } from "./routes/public.js";
import { handoverRoutes } from "./routes/handovers.js";
import { simulationRoutes } from "./routes/simulation.js";
import { analysisRoutes } from "./routes/analysis.js";
import { forensicsRoutes } from "./routes/forensics.js";
import { securityOpsRoutes } from "./routes/securityOps.js";
import { organizationRoutes } from "./routes/organizations.js";
import { pkiRoutes } from "./routes/pki.js";
import { createPkiService } from "./services/pkiService.js";

/**
 * Builds the Express app. Repositories are passed in, so tests can use
 * in-memory versions and the real server uses PostgreSQL.
 */
export function createApp({
  userRepo,
  caseRepo,
  organizationRepo = null,
  evidenceRepo = null,
  handoverRepo = null,
  escalationRepo = null,
  tsaRepo = null,
  accessAuditRepo = null,
  securityOpsRepo = null,
  pkiRepo = null,
  pkiService = null,
  adminPool = null,
  storageDir = null,
  fileEncryptionKey = null,
  chainHmacKey = null,
  jwtSecret,
  jwtExpiresIn = "8h",
  googleClientId = "",
  allowGoogleSandbox = false,
  verifyGoogleToken = null,
  corsOrigin = "http://localhost:5173",
  loginRateLimit = { windowMs: 15 * 60 * 1000, maxAttempts: 10 },
  accountLockout = { maxFailures: 5, lockoutMs: 15 * 60 * 1000 },
}) {
  const app = express();
  app.disable("x-powered-by");
  app.use(securityHeaders);
  app.use(cors({ origin: corsOrigin }));
  app.use(express.json({ limit: "100kb" }));
  app.use(rejectPrototypePollution);

  const revocationStore = createTokenRevocationStore();
  const auth = authenticate({ userRepo, jwtSecret, revocationStore });
  const loginLimiter = createLoginRateLimiter(loginRateLimit);
  const lockoutTracker = createAccountLockoutTracker(accountLockout);

  app.get("/api/health", (req, res) => res.json({ status: "ok" }));
  app.use(
    "/api/organizations",
    organizationRoutes({ organizationRepo, authenticate: auth })
  );
  app.use(
    "/api/auth",
    authRoutes({
      userRepo,
      organizationRepo,
      jwtSecret,
      jwtExpiresIn,
      authenticate: auth,
      loginLimiter,
      accountLockout: lockoutTracker,
      revocationStore,
      accessAuditRepo,
      googleClientId,
      allowGoogleSandbox,
      verifyGoogleToken,
    })
  );
  const activePkiService = pkiService || createPkiService({ storageDir });
  app.use(
    "/api/pki",
    pkiRoutes({
      pkiService: activePkiService,
      pkiRepo,
      userRepo,
      fileEncryptionKey,
      authenticate: auth,
    })
  );
  app.use("/api/users", userRoutes({ userRepo, authenticate: auth }));
  app.use("/api/cases", caseRoutes({ caseRepo, authenticate: auth }));

  if (evidenceRepo && storageDir && fileEncryptionKey && chainHmacKey) {
    app.use(
      "/api/evidence",
      evidenceRoutes({
        evidenceRepo,
        caseRepo,
        userRepo,
        organizationRepo,
        handoverRepo,
        escalationRepo,
        tsaRepo,
        accessAuditRepo,
        securityOpsRepo,
        storageDir,
        fileEncryptionKey,
        chainHmacKey,
        authenticate: auth,
      })
    );
    app.use(
      "/api/security",
      securityOpsRoutes({
        securityOpsRepo,
        evidenceRepo,
        caseRepo,
        handoverRepo,
        userRepo,
        tsaRepo,
        accessAuditRepo,
        storageDir,
        fileEncryptionKey,
        chainHmacKey,
        authenticate: auth,
      })
    );
    app.use(
      "/api/audit",
      auditRoutes({
        evidenceRepo,
        caseRepo,
        tsaRepo,
        accessAuditRepo,
        storageDir,
        fileEncryptionKey,
        chainHmacKey,
        authenticate: auth,
      })
    );
    app.use(
      "/api/public",
      publicRoutes({
        evidenceRepo,
        storageDir,
        fileEncryptionKey,
        chainHmacKey,
      })
    );
    app.use(
      "/api/simulation",
      simulationRoutes({
        evidenceRepo,
        storageDir,
        adminPool,
        authenticate: auth,
      })
    );
    app.use(
      "/api/analysis",
      analysisRoutes({
        evidenceRepo,
        userRepo,
        accessAuditRepo,
        storageDir,
        fileEncryptionKey,
        chainHmacKey,
        authenticate: auth,
      })
    );
    app.use(
      "/api/forensics",
      forensicsRoutes({
        evidenceRepo,
        userRepo,
        accessAuditRepo,
        storageDir,
        fileEncryptionKey,
        chainHmacKey,
        authenticate: auth,
      })
    );
    if (handoverRepo) {
      app.use(
        "/api/handovers",
        handoverRoutes({
          handoverRepo,
          evidenceRepo,
          userRepo,
          storageDir,
          fileEncryptionKey,
          chainHmacKey,
          authenticate: auth,
        })
      );
    }
  }

  const frontendDist = path.resolve(
    path.dirname(fileURLToPath(import.meta.url)),
    "../../frontend/dist"
  );
  if (fs.existsSync(path.join(frontendDist, "index.html"))) {
    app.use(express.static(frontendDist));
    app.get(/^(?!\/api).*/, (req, res) => {
      res.sendFile(path.join(frontendDist, "index.html"));
    });
  }

  app.use((req, res) => res.status(404).json({ error: "Not found" }));

  // eslint-disable-next-line no-unused-vars
  app.use((err, req, res, next) => {
    if (err instanceof HttpError) {
      return res.status(err.status).json({ error: err.message });
    }
    if (err.type === "entity.parse.failed") {
      return res.status(400).json({ error: "Invalid JSON body" });
    }
    console.error(err);
    res.status(500).json({ error: "Internal server error" });
  });

  return app;
}
