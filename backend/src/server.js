import bcrypt from "bcryptjs";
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
import { createPkiRepo } from "./repositories/pkiRepo.js";
import { createPkiService } from "./services/pkiService.js";
import {
  DEFAULT_ENTERPRISE_ORG_ID,
  DEFAULT_JUDICIAL_ORG_ID,
} from "./services/sectorRoleService.js";
import { createApp } from "./app.js";

const config = loadConfig();
const pool = await createPool(config.databaseUrl);
const adminPool = config.databaseUrl.startsWith("pglite://")
  ? pool
  : process.env.ADMIN_DATABASE_URL
  ? await createPool(process.env.ADMIN_DATABASE_URL)
  : pool;

const userRepo = createUserRepo(pool, { masterKey: config.fileEncryptionKey });
const pkiRepo = createPkiRepo(pool);
const pkiService = createPkiService({ storageDir: config.storageDir });

// In non-production / sandbox environments, ensure both Judicial & Enterprise demo
// accounts exist so the Login Demo Switcher works immediately without manual seeding.
if (process.env.NODE_ENV !== "production" && process.env.DISABLE_DEMO_AUTO_SEED !== "true") {
  const demoUsers = [
    { organizationId: DEFAULT_JUDICIAL_ORG_ID, fullName: "Commissaire Admin", email: "admin@cyber.cm", role: "ADMIN" },
    { organizationId: DEFAULT_JUDICIAL_ORG_ID, fullName: "Inspector Njume Brian", email: "investigator@cyber.cm", role: "INVESTIGATOR" },
    { organizationId: DEFAULT_JUDICIAL_ORG_ID, fullName: "Forensic Analyst Ndifor", email: "analyst@cyber.cm", role: "ANALYST" },
    { organizationId: DEFAULT_JUDICIAL_ORG_ID, fullName: "Judicial Auditor Mbah", email: "auditor@cyber.cm", role: "AUDITOR" },
    { organizationId: DEFAULT_ENTERPRISE_ORG_ID, fullName: "CISO UnionBank FinTech", email: "ciso@unionbank.cm", role: "ADMIN" },
    { organizationId: DEFAULT_ENTERPRISE_ORG_ID, fullName: "SOC Lead Etonde (IT Custodian)", email: "responder@unionbank.cm", role: "INVESTIGATOR" },
    { organizationId: DEFAULT_ENTERPRISE_ORG_ID, fullName: "DFIR Analyst Tchoumi", email: "dfir@unionbank.cm", role: "ANALYST" },
    { organizationId: DEFAULT_ENTERPRISE_ORG_ID, fullName: "Me. Fokou (General Counsel)", email: "counsel@unionbank.cm", role: "AUDITOR" },
  ];
  let cachedHash = null;
  for (const acct of demoUsers) {
    let existing = await userRepo.findByEmailWithPassword(acct.email);
    if (!existing) {
      if (!cachedHash) cachedHash = await bcrypt.hash("CyberDefense2026!", 10);
      existing = await userRepo.create({ ...acct, passwordHash: cachedHash });
    }
    if (existing && !existing.x509CertPem && !existing.x509RevokedAt) {
      const kp = await userRepo.ensureOfficerKeyPair(existing.id, config.fileEncryptionKey);
      if (kp?.publicKeyPem) {
        const issued = pkiService.issueOfficerCertificate({
          fullName: existing.fullName,
          email: existing.email,
          role: existing.roleLabels?.en || existing.role,
          organizationName:
            existing.organizationName || "Cameroon Judicial Cybercrime Division",
          publicKeyPem: kp.publicKeyPem,
        });
        await userRepo.setCertificate(existing.id, {
          certPem: issued.certPem,
          serialNumber: issued.serialNumber,
          issuedAt: issued.issuedAt,
          expiresAt: issued.expiresAt,
        });
      }
    }
  }
}

const app = createApp({
  userRepo,
  caseRepo: createCaseRepo(pool),
  organizationRepo: createOrganizationRepo(pool),
  evidenceRepo: createEvidenceRepo(pool),
  handoverRepo: createHandoverRepo(pool),
  escalationRepo: createEscalationRepo(pool),
  tsaRepo: createTsaRepo(pool),
  accessAuditRepo: createAccessAuditRepo(pool),
  securityOpsRepo: createSecurityOpsRepo(pool),
  pkiRepo,
  pkiService,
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
