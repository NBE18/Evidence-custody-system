import "dotenv/config";
import path from "path";
import { fileURLToPath } from "url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

function required(name) {
  const value = process.env[name];
  if (!value) throw new Error(`Missing environment variable: ${name}`);
  return value;
}

export function loadConfig() {
  const isProd = process.env.NODE_ENV === "production";
  const googleClientId = process.env.GOOGLE_CLIENT_ID || "";
  return {
    port: Number(process.env.PORT || 4000),
    databaseUrl: required("DATABASE_URL"),
    jwtSecret: required("JWT_SECRET"),
    jwtExpiresIn: process.env.JWT_EXPIRES_IN || "8h",
    chainHmacKey: required("CHAIN_HMAC_KEY"),
    fileEncryptionKey: required("FILE_ENCRYPTION_KEY"),
    storageDir: process.env.STORAGE_DIR || path.resolve(__dirname, "../storage"),
    corsOrigin: process.env.CORS_ORIGIN || "http://localhost:5173",
    googleClientId,
    // Google Sandbox mode is strictly prohibited in production environments
    allowGoogleSandbox:
      !isProd && !googleClientId && process.env.ALLOW_GOOGLE_SANDBOX !== "false",
  };
}
