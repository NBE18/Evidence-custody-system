import { loadConfig } from "./config.js";
import { createPool } from "./db/pool.js";
import { createUserRepo } from "./repositories/userRepo.js";
import { createCaseRepo } from "./repositories/caseRepo.js";
import { createOrganizationRepo } from "./repositories/organizationRepo.js";
import { createEvidenceRepo } from "./repositories/evidenceRepo.js";
import { createHandoverRepo } from "./repositories/handoverRepo.js";
import { createEscalationRepo } from "./repositories/escalationRepo.js";
import { createTsaRepo } from "./repositories/tsaRepo.js";
import { createAccessAuditRepo } from "./repositories/accessAuditRepo.js";
import { createSecurityOpsRepo } from "./repositories/securityOpsRepo.js";
import { createApp } from "./app.js";

const config = loadConfig();
const pool = await createPool(config.databaseUrl);
const adminPool = config.databaseUrl.startsWith("pglite://")
  ? pool
  : process.env.ADMIN_DATABASE_URL
  ? await createPool(process.env.ADMIN_DATABASE_URL)
  : pool;

const app = createApp({
  userRepo: createUserRepo(pool, { masterKey: config.fileEncryptionKey }),
  caseRepo: createCaseRepo(pool),
  organizationRepo: createOrganizationRepo(pool),
  evidenceRepo: createEvidenceRepo(pool),
  handoverRepo: createHandoverRepo(pool),
  escalationRepo: createEscalationRepo(pool),
  tsaRepo: createTsaRepo(pool),
  accessAuditRepo: createAccessAuditRepo(pool),
  securityOpsRepo: createSecurityOpsRepo(pool),
  adminPool,
  storageDir: config.storageDir,
  fileEncryptionKey: config.fileEncryptionKey,
  chainHmacKey: config.chainHmacKey,
  jwtSecret: config.jwtSecret,
  jwtExpiresIn: config.jwtExpiresIn,
  googleClientId: config.googleClientId,
  allowGoogleSandbox: config.allowGoogleSandbox,
  corsOrigin: config.corsOrigin,
});

app.listen(config.port, () => {
  console.log(`DECCS Forensic Command Center running on http://localhost:${config.port}`);
});
