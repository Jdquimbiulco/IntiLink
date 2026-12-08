import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, "..");
const AUTH_URL = process.env.AUTH_PUBLIC_URL || "http://127.0.0.1:4000";
const STEGO_URL = process.env.STEGO_PUBLIC_URL || "http://127.0.0.1:5000";

function resolveBootstrapCredential() {
  if (process.env.INTILINK_BOOTSTRAP_CRED) {
    return process.env.INTILINK_BOOTSTRAP_CRED;
  }
  const sqlPath = path.join(ROOT_DIR, "auth-service", "src", "migrations", "001_init.sql");
  const sqlText = fs.readFileSync(sqlPath, "utf8");
  const match = sqlText.match(/bootstrapping\s*\([^:]+:\s*([^\s)]+)\)/i);
  assert.ok(match && match[1], "No se pudo resolver la credencial semilla de bootstrapping desde 001_init.sql");
  return match[1];
}

let sharedJwt = "";

test("1. Salud e independencia operativa de microservicios (/health)", async () => {
  const authRes = await fetch(`${AUTH_URL}/health`);
  assert.equal(authRes.status, 200);
  const authBody = await authRes.json();
  assert.deepEqual(authBody, { status: "ok", service: "auth" });

  const stegoRes = await fetch(`${STEGO_URL}/health`);
  assert.equal(stegoRes.status, 200);
  const stegoBody = await stegoRes.json();
  assert.deepEqual(stegoBody, { status: "ok", service: "stego" });
});

test("2. Integración AUTH <-> PostgreSQL (login Argon2id, emisión JWT RS256 y lectura de roles activos)", async () => {
  const loginRes = await fetch(`${AUTH_URL}/api/auth/login`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      username: process.env.INTILINK_BOOTSTRAP_USER || "admin",
      password: resolveBootstrapCredential()
    })
  });
  assert.equal(loginRes.status, 200);
  const loginData = await loginRes.json();
  assert.equal(loginData.token_type, "Bearer");
  assert.equal(loginData.expires_in, "15m");
  assert.ok(typeof loginData.access_token === "string" && loginData.access_token.split(".").length === 3);
  sharedJwt = loginData.access_token;

  const profileRes = await fetch(`${AUTH_URL}/api/auth/profile`, {
    headers: { Authorization: `Bearer ${sharedJwt}` }
  });
  assert.equal(profileRes.status, 200);
  const profile = await profileRes.json();
  assert.equal(profile.username, "admin");
  assert.equal(profile.status, "active");
  assert.ok(Array.isArray(profile.roles) && profile.roles.includes("ADMIN"));
});

test("3. Integración STEGO <-> AUTH por canal interno HTTPS (:4001) y verificación RS256 en /run/keys", async () => {
  assert.ok(sharedJwt, "Se requiere sesión autenticada del paso previo");
  const samplePath = path.join(ROOT_DIR, "muestra_limpia.bmp");
  const sampleBuffer = fs.readFileSync(samplePath);

  const form = new FormData();
  form.append("file", new Blob([sampleBuffer], { type: "image/bmp" }), "muestra_limpia.bmp");

  const analyzeRes = await fetch(`${STEGO_URL}/api/steganography/analyze`, {
    method: "POST",
    headers: { Authorization: `Bearer ${sharedJwt}` },
    body: form
  });
  assert.equal(analyzeRes.status, 200);
  const analysis = await analyzeRes.json();
  assert.equal(analysis.status, "sin_indicios");
  assert.equal(analysis.action, "ninguna");
  assert.ok(analysis.analysis_id);

  const resultRes = await fetch(`${STEGO_URL}/api/steganography/results/${analysis.analysis_id}`, {
    headers: { Authorization: `Bearer ${sharedJwt}` }
  });
  assert.equal(resultRes.status, 200);
  const persisted = await resultRes.json();
  assert.equal(persisted.analysis_id, analysis.analysis_id);
  assert.equal(persisted.sha256, analysis.sha256);
});
