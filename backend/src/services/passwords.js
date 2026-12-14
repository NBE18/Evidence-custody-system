import bcrypt from "bcryptjs";

export const MIN_PASSWORD_LENGTH = 10;
const ROUNDS = 12;

export function hashPassword(password) {
  return bcrypt.hash(password, ROUNDS);
}

export function checkPassword(password, hash) {
  return bcrypt.compare(password, hash);
}

// Used when the email does not exist, so a wrong email takes as long
// as a wrong password (attackers can't tell which emails are real).
export const DUMMY_HASH = bcrypt.hashSync("dummy-password-for-timing", ROUNDS);
