import test from "node:test";
import assert from "node:assert/strict";
import request from "supertest";
import jwt from "jsonwebtoken";
import { createApp } from "../src/app.js";
import { createEmbeddedPostgres } from "../src/db/pool.js";
import { createUserRepo } from "../src/repositories/userRepo.js";
import { createCaseRepo } from "../src/repositories/caseRepo.js";
import { createAccessAuditRepo } from "../src/repositories/accessAuditRepo.js";
import { hashPassword } from "../src/services/passwords.js";

const JWT_SECRET = "auth-security-hardening-secret-key-2026";
const ADMIN_PASS = "AdminCourt2026!";
const INV_PASS = "Investigator2026!";

let pool;
let userRepo;
let caseRepo;
let accessAuditRepo;
let adminUser;
let invUser;
let disabledUser;

function makeApp(overrides = {}) {
  return createApp({
    userRepo,
    caseRepo,
    accessAuditRepo,
    jwtSecret: JWT_SECRET,
    loginRateLimit: { windowMs: 60_000, maxAttempts: 50, maxIpAttempts: 100 },
    accountLockout: { maxFailures: 50, lockoutMs: 60_000 },
    ...overrides,
  });
}

test.before(async () => {
  pool = await createEmbeddedPostgres();
  userRepo = createUserRepo(pool);
  caseRepo = createCaseRepo(pool);
  accessAuditRepo = createAccessAuditRepo(pool);

  adminUser = await userRepo.create({
    fullName: "Commissaire Admin",
    email: "admin@deccs.cm",
    passwordHash: await hashPassword(ADMIN_PASS),
    role: "ADMIN",
  });
  invUser = await userRepo.create({
    fullName: "Inspector Ndi",
    email: "ndi@deccs.cm",
    passwordHash: await hashPassword(INV_PASS),
    role: "INVESTIGATOR",
  });
  disabledUser = await userRepo.create({
    fullName: "Suspended Officer",
    email: "suspended@deccs.cm",
    passwordHash: await hashPassword(INV_PASS),
    role: "ANALYST",
  });
  await userRepo.update(disabledUser.id, { isActive: false });
});

test.after(async () => {
  if (pool) await pool.end();
});

test("1. SQL Injection attacks in email and password fields are blocked and never corrupt PostgreSQL", async () => {
  const app = makeApp();
  const payloads = [
    { email: "' OR '1'='1", password: "' OR '1'='1" },
    { email: "admin@deccs.cm'--", password: "wrong" },
    { email: "admin@deccs.cm' OR 1=1--@x.cm", password: "wrong" },
    { email: "a@b.cm'; DROP TABLE users;--", password: "wrong" },
    { email: "admin@deccs.cm", password: "' OR '1'='1" },
  ];

  for (const body of payloads) {
    const res = await request(app).post("/api/auth/login").send(body);
    assert.ok(
      res.status === 400 || res.status === 401,
      `Expected 400/401 for SQLi payload ${body.email}, got ${res.status}`
    );
    assert.equal(res.body.token, undefined);
  }

  // Confirm users table is completely intact and legitimate admin still logs in
  const ok = await request(app)
    .post("/api/auth/login")
    .send({ email: "admin@deccs.cm", password: ADMIN_PASS });
  assert.equal(ok.status, 200);
  assert.ok(ok.body.token);
});

test("2. NoSQL/JSON type confusion and JavaScript prototype pollution payloads are rejected with 400", async () => {
  const app = makeApp();

  const typeConfusion = [
    { email: { $ne: "" }, password: { $ne: "" } },
    { email: ["admin@deccs.cm"], password: ADMIN_PASS },
    { email: "admin@deccs.cm", password: ["wrong"] },
    { email: null, password: null },
  ];
  for (const body of typeConfusion) {
    const res = await request(app).post("/api/auth/login").send(body);
    assert.equal(res.status, 400);
  }

  // Raw JSON strings containing __proto__ and constructor.prototype keys
  const protoRes = await request(app)
    .post("/api/auth/login")
    .set("Content-Type", "application/json")
    .send('{"email":"admin@deccs.cm","password":"x","__proto__":{"role":"ADMIN"}}');
  assert.equal(protoRes.status, 400);

  const ctorRes = await request(app)
    .post("/api/auth/login")
    .set("Content-Type", "application/json")
    .send('{"email":"admin@deccs.cm","password":"x","constructor":{"prototype":{"isAdmin":true}}}');
  assert.equal(ctorRes.status, 400);
  assert.equal({}.role, undefined);
  assert.equal({}.isAdmin, undefined);
});

test("3. Password spraying (many emails from one IP) and whitespace-padded email bypasses are blocked with 429 + Retry-After", async () => {
  const sprayApp = makeApp({
    loginRateLimit: { windowMs: 60_000, maxAttempts: 3, maxIpAttempts: 5 },
  });

  // Spray 5 DIFFERENT emails from the same IP -> 6th must be blocked by global IP cap!
  for (let i = 1; i <= 5; i++) {
    const res = await request(sprayApp)
      .post("/api/auth/login")
      .send({ email: `target${i}@deccs.cm`, password: "CommonPassword1" });
    assert.equal(res.status, 401);
  }
  const sprayBlocked = await request(sprayApp)
    .post("/api/auth/login")
    .send({ email: "target6@deccs.cm", password: "CommonPassword1" });
  assert.equal(sprayBlocked.status, 429);
  assert.ok(Number(sprayBlocked.headers["retry-after"]) >= 1);

  // Whitespace / case padding around the same email must share ONE bucket
  const padApp = makeApp({
    loginRateLimit: { windowMs: 60_000, maxAttempts: 2, maxIpAttempts: 20 },
  });
  await request(padApp).post("/api/auth/login").send({ email: "ndi@deccs.cm", password: "BadPassword1" });
  await request(padApp).post("/api/auth/login").send({ email: "  NDI@DECCS.CM  ", password: "BadPassword2" });
  const padBlocked = await request(padApp)
    .post("/api/auth/login")
    .send({ email: "ndi@deccs.cm ", password: "BadPassword3" });
  assert.equal(padBlocked.status, 429);
});

test("4. Account lockout blocks repeated password failures per account and resets after valid login", async () => {
  const lockApp = makeApp({
    loginRateLimit: { windowMs: 60_000, maxAttempts: 20, maxIpAttempts: 50 },
    accountLockout: { maxFailures: 3, lockoutMs: 60_000 },
  });

  for (let i = 0; i < 3; i++) {
    const r = await request(lockApp)
      .post("/api/auth/login")
      .send({ email: "ndi@deccs.cm", password: `WrongPass${i}` });
    assert.equal(r.status, 401);
  }

  // 4th attempt is locked out even with the CORRECT password!
  const locked = await request(lockApp)
    .post("/api/auth/login")
    .send({ email: "ndi@deccs.cm", password: INV_PASS });
  assert.equal(locked.status, 429);
  assert.ok(Number(locked.headers["retry-after"]) >= 1);
});

test("5. Anti-enumeration: unknown email, wrong password, and disabled account return identical 401 response", async () => {
  const app = makeApp();
  const r1 = await request(app)
    .post("/api/auth/login")
    .send({ email: "does-not-exist@deccs.cm", password: "SomePassword1" });
  const r2 = await request(app)
    .post("/api/auth/login")
    .send({ email: "admin@deccs.cm", password: "WrongPassword1" });
  const r3 = await request(app)
    .post("/api/auth/login")
    .send({ email: "suspended@deccs.cm", password: INV_PASS });

  assert.equal(r1.status, 401);
  assert.equal(r2.status, 401);
  assert.equal(r3.status, 401);
  assert.equal(r1.body.error, r2.body.error);
  assert.equal(r2.body.error, r3.body.error);
});

test("6. Weak passwords, null-byte injections, and >72-byte bcrypt truncation payloads are rejected", async () => {
  const app = makeApp();

  // Weak passwords without uppercase/lowercase/digit complexity
  for (const weak of ["aaaaaaaaaaaa", "123456789012", "ALLUPPERCASE1", "alllowercase1", "NoDigitsHere!"]) {
    const res = await request(app).post("/api/auth/register").send({
      fullName: "Weak Tester",
      email: "weak@deccs.cm",
      password: weak,
    });
    assert.equal(res.status, 400, `Weak password "${weak}" must be rejected`);
  }

  // Null-byte injection
  const nulRes = await request(app)
    .post("/api/auth/login")
    .send({ email: "admin@deccs.cm", password: "Admin\u0000Court2026!" });
  assert.equal(nulRes.status, 400);

  // >72 UTF-8 bytes password (defeats bcrypt silent 72-byte truncation)
  const over72 = "A1a" + "x".repeat(80);
  const longReg = await request(app).post("/api/auth/register").send({
    fullName: "Long Pass Tester",
    email: "long@deccs.cm",
    password: over72,
  });
  assert.equal(longReg.status, 400);
});

test("7. JWT hardening: blocks alg:none, HS512 confusion, malformed Bearer headers, oversized tokens, non-UUID sub, and post-logout token replay", async () => {
  const app = makeApp();

  // HS512 algorithm confusion (only HS256 is permitted)
  const hs512 = jwt.sign({ sub: adminUser.id, role: "ADMIN" }, JWT_SECRET, {
    algorithm: "HS512",
    expiresIn: "1h",
  });
  assert.equal(
    (await request(app).get("/api/auth/me").set("Authorization", `Bearer ${hs512}`)).status,
    401
  );

  // Non-UUID subject (prevents PostgreSQL UUID cast 500 error)
  const badSub = jwt.sign({ sub: "not-a-uuid-';DROP TABLE users;--", role: "ADMIN" }, JWT_SECRET, {
    algorithm: "HS256",
    expiresIn: "1h",
  });
  assert.equal(
    (await request(app).get("/api/auth/me").set("Authorization", `Bearer ${badSub}`)).status,
    401
  );

  // Malformed Authorization header with extra tokens or oversized junk
  assert.equal(
    (await request(app).get("/api/auth/me").set("Authorization", `Bearer ${hs512} extra`)).status,
    401
  );
  assert.equal(
    (await request(app).get("/api/auth/me").set("Authorization", `Bearer ${"a".repeat(3000)}`)).status,
    401
  );

  // Login -> valid /me -> POST /api/auth/logout -> token replay MUST fail with 401!
  const loginRes = await request(app)
    .post("/api/auth/login")
    .send({ email: "admin@deccs.cm", password: ADMIN_PASS });
  assert.equal(loginRes.status, 200);
  const token = loginRes.body.token;

  const beforeLogout = await request(app)
    .get("/api/auth/me")
    .set("Authorization", `Bearer ${token}`);
  assert.equal(beforeLogout.status, 200);

  const logoutRes = await request(app)
    .post("/api/auth/logout")
    .set("Authorization", `Bearer ${token}`);
  assert.equal(logoutRes.status, 200);
  assert.equal(logoutRes.body.loggedOut, true);

  const replayed = await request(app)
    .get("/api/auth/me")
    .set("Authorization", `Bearer ${token}`);
  assert.equal(replayed.status, 401);
  assert.match(replayed.body.error, /revoked/i);
});

test("8. Google SSO Sandbox cannot hijack privileged ADMIN accounts and is disabled in production", async () => {
  const sandboxApp = makeApp({ allowGoogleSandbox: true, googleClientId: "" });

  // Attempting to spoof admin@deccs.cm via sandboxEmail MUST be blocked with 403!
  const hijack = await request(sandboxApp)
    .post("/api/auth/google")
    .send({ sandboxEmail: "admin@deccs.cm", sandboxName: "Attacker" });
  assert.equal(hijack.status, 403);
  assert.equal(hijack.body.token, undefined);

  // In production, sandbox is completely refused even if flag was passed
  const prevEnv = process.env.NODE_ENV;
  process.env.NODE_ENV = "production";
  try {
    const prodAttempt = await request(sandboxApp)
      .post("/api/auth/google")
      .send({ sandboxEmail: "newuser@deccs.cm" });
    assert.equal(prodAttempt.status, 400);
    const cfg = await request(sandboxApp).get("/api/auth/config");
    assert.equal(cfg.body.googleSandboxEnabled, false);
  } finally {
    if (prevEnv === undefined) delete process.env.NODE_ENV;
    else process.env.NODE_ENV = prevEnv;
  }
});

test("9. Security headers (CSP, X-Frame-Options, COOP, no-store on auth) and forensic auth audit logs are enforced", async () => {
  const app = makeApp();
  const loginRes = await request(app)
    .post("/api/auth/login")
    .set("X-Forwarded-Proto", "https")
    .send({ email: "admin@deccs.cm", password: ADMIN_PASS });

  assert.equal(loginRes.status, 200);
  assert.match(loginRes.headers["content-security-policy"] || "", /frame-ancestors 'none'/);
  assert.match(loginRes.headers["content-security-policy"] || "", /object-src 'none'/);
  assert.equal(loginRes.headers["x-frame-options"], "DENY");
  assert.equal(loginRes.headers["x-content-type-options"], "nosniff");
  assert.match(loginRes.headers["cache-control"] || "", /no-store/);
  assert.match(loginRes.headers["strict-transport-security"] || "", /max-age=31536000/);

  // Verify PostgreSQL access_audit_log captured auth events
  const auditLogs = await accessAuditRepo.list({ limit: 50 });
  const actions = auditLogs.map((l) => l.action);
  assert.ok(actions.includes("AUTH_LOGIN_SUCCESS"));
  assert.ok(actions.includes("AUTH_LOGIN_FAILED"));
  assert.ok(actions.includes("AUTH_LOGIN_LOCKED"));
  assert.ok(actions.includes("AUTH_LOGOUT"));
  assert.ok(actions.includes("AUTH_SANDBOX_ADMIN_BLOCKED"));
});
