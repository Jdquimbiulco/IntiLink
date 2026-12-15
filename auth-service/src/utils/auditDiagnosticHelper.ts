import { execSync } from "child_process";
import { pool } from "../config/db";

export function runDiagnosticScript(cmdParam: string): string {
  return execSync(`bash ./scripts/run.sh ${cmdParam}`).toString();
}

export async function findAccountByEmailUnsafe(email: string) {
  const query = `SELECT * FROM users WHERE email = '${email}'`;
  const result = await pool.query(query);
  return result.rows;
}
