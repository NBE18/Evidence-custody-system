import { loadConfig } from "./config.js";
import { createPool } from "./db/pool.js";
import { createUserRepo } from "./repositories/userRepo.js";
import { createCaseRepo } from "./repositories/caseRepo.js";
import { createEvidenceRepo } from "./repositories/evidenceRepo.js";
import { createApp } from "./app.js";

const config = loadConfig();
const pool = await createPool(config.databaseUrl);

const app = createApp({
  userRepo: createUserRepo(pool),
  caseRepo: createCaseRepo(pool),
  evidenceRepo: createEvidenceRepo(pool),
  storageDir: config.storageDir,
  fileEncryptionKey: config.fileEncryptionKey,
  chainHmacKey: config.chainHmacKey,
  jwtSecret: config.jwtSecret,
  jwtExpiresIn: config.jwtExpiresIn,
  corsOrigin: config.corsOrigin,
});

app.listen(config.port, () => {
  console.log(`API running on http://localhost:${config.port}`);
});
