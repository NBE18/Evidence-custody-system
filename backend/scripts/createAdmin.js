// Creates the first Admin account.
// Usage: npm run create-admin -- "Full Name" admin@example.com "StrongPassword123"
import { loadConfig } from "../src/config.js";
import { createPool } from "../src/db/pool.js";
import { createUserRepo } from "../src/repositories/userRepo.js";
import { hashPassword, MIN_PASSWORD_LENGTH } from "../src/services/passwords.js";

const [fullName, email, password] = process.argv.slice(2);
if (!fullName || !email || !password) {
  console.error('Usage: npm run create-admin -- "Full Name" email password');
  process.exit(1);
}
if (password.length < MIN_PASSWORD_LENGTH) {
  console.error(`Password must be at least ${MIN_PASSWORD_LENGTH} characters`);
  process.exit(1);
}

const pool = await createPool(loadConfig().databaseUrl);
try {
  const users = createUserRepo(pool);
  if (await users.findByEmailWithPassword(email)) {
    console.error("A user with this email already exists");
    process.exitCode = 1;
  } else {
    const user = await users.create({
      fullName,
      email,
      passwordHash: await hashPassword(password),
      role: "ADMIN",
    });
    console.log(`Admin created: ${user.email} (${user.id})`);
  }
} finally {
  await pool.end();
}
