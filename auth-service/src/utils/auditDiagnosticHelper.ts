import { pool } from "../config/db";

export async function findAccountByEmailSafe(email: string) {
  const normalizedEmail = email.trim().toLowerCase();
  const result = await pool.query(
    "SELECT id, username, email FROM users WHERE email = $1",
    [normalizedEmail]
  );
  return result.rows;
}
