import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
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
  assert.ok(match && match[1], "No se pudo resolver la credencial semilla desde 001_init.sql");
  return match[1];
}

function buildImageForm(filePath, filename, mimeType) {
  const buf = fs.readFileSync(filePath);
  const form = new FormData();
  form.append("file", new Blob([buf], { type: mimeType }), filename);
  return form;
}

function tamperJwtSignature(jwtString) {
  const parts = jwtString.split(".");
  const flip = parts[2][10] === "A" ? "B" : "A";
  const alteredSig = `${parts[2].slice(0, 10)}${flip}${parts[2].slice(11)}`;
  return `${parts[0]}.${parts[1]}.${alteredSig}`;
}

async function waitForAuthHealthy(timeoutMs = 15000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(`${AUTH_URL}/health`);
      if (res.status === 200) return;
    } catch {
      // esperando recuperación tras unpause
    }
    await new Promise((r) => setTimeout(r, 400));
  }
  throw new Error("AUTH no recuperó estado saludable tras reanudarse");
}

const runSuffix = crypto.randomBytes(4).toString("hex");
const analystUsername = `analyst_qa_${runSuffix}`;
const regularUsername = `user_qa_${runSuffix}`;
const ephemeralAnalystCred = `${crypto.randomBytes(12).toString("base64url")}A1!`;
const ephemeralRegularCred = `${crypto.randomBytes(12).toString("base64url")}U1!`;

let adminJwt = "";
let analystJwt = "";
let regularJwt = "";
let analystAssignmentId = "";
let suspectAnalysisId = "";

test("1. Contrato de colección API Postman (IntiLink.postman_collection.json)", () => {
  const collectionPath = path.join(ROOT_DIR, "postman", "IntiLink.postman_collection.json");
  const collection = JSON.parse(fs.readFileSync(collectionPath, "utf8"));

  assert.equal(collection.info?.name, "IntiLink");
  assert.ok(collection.info?.schema?.includes("v2.1.0"));
  assert.ok(Array.isArray(collection.item) && collection.item.length >= 5);

  const documentedUrls = collection.item.map((entry) => entry.request?.url?.raw || "");
  for (const expectedPath of [
    "/api/auth/login",
    "/api/auth/profile",
    "/api/users",
    "/api/user-roles",
    "/api/steganography/analyze"
  ]) {
    assert.ok(
      documentedUrls.some((u) => u.includes(expectedPath)),
      `La colección Postman debe documentar el endpoint ${expectedPath}`
    );
  }
});

test("2. T02 y T03 — Autenticación, rechazo de credenciales inválidas y validación criptográfica RS256", async () => {
  const badPayloadRes = await fetch(`${AUTH_URL}/api/auth/login`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ username: "admin" })
  });
  assert.equal(badPayloadRes.status, 400);

  const wrongCredRes = await fetch(`${AUTH_URL}/api/auth/login`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      username: "admin",
      password: `wrong_${crypto.randomBytes(8).toString("hex")}`
    })
  });
  assert.equal(wrongCredRes.status, 401);
  assert.deepEqual(await wrongCredRes.json(), { error: "invalid_credentials" });

  const adminLoginRes = await fetch(`${AUTH_URL}/api/auth/login`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      username: process.env.INTILINK_BOOTSTRAP_USER || "admin",
      password: resolveBootstrapCredential()
    })
  });
  assert.equal(adminLoginRes.status, 200);
  const adminLoginBody = await adminLoginRes.json();
  adminJwt = adminLoginBody.access_token;
  assert.ok(adminJwt);

  const noHeaderStego = await fetch(`${STEGO_URL}/api/steganography/analyze`, {
    method: "POST"
  });
  assert.equal(noHeaderStego.status, 401);

  const tamperedJwt = tamperJwtSignature(adminJwt);
  const tamperedStego = await fetch(`${STEGO_URL}/api/steganography/analyze`, {
    method: "POST",
    headers: { Authorization: `Bearer ${tamperedJwt}` }
  });
  assert.equal(tamperedStego.status, 401);

  const tamperedAuth = await fetch(`${AUTH_URL}/api/auth/profile`, {
    headers: { Authorization: `Bearer ${tamperedJwt}` }
  });
  assert.equal(tamperedAuth.status, 401);
});

test("3. T05 y T06 — API de usuarios, relación N:M user_roles y prevención de duplicados (409)", async () => {
  const rolesRes = await fetch(`${AUTH_URL}/api/roles`, {
    headers: { Authorization: `Bearer ${adminJwt}` }
  });
  assert.equal(rolesRes.status, 200);
  const roles = await rolesRes.json();
  const analystRole = roles.find((r) => r.name === "ANALYST");
  const userRole = roles.find((r) => r.name === "USER");
  assert.ok(analystRole?.id && userRole?.id, "Deben existir los roles ANALYST y USER");

  const createAnalystRes = await fetch(`${AUTH_URL}/api/users`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${adminJwt}`,
      "Content-Type": "application/json"
    },
    body: JSON.stringify({
      username: analystUsername,
      email: `${analystUsername}@intilink.local`,
      password: ephemeralAnalystCred
    })
  });
  assert.equal(createAnalystRes.status, 201);
  const analystUser = await createAnalystRes.json();

  const createRegularRes = await fetch(`${AUTH_URL}/api/users`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${adminJwt}`,
      "Content-Type": "application/json"
    },
    body: JSON.stringify({
      username: regularUsername,
      email: `${regularUsername}@intilink.local`,
      password: ephemeralRegularCred
    })
  });
  assert.equal(createRegularRes.status, 201);
  const regularUser = await createRegularRes.json();

  const assignAnalystRes = await fetch(`${AUTH_URL}/api/user-roles`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${adminJwt}`,
      "Content-Type": "application/json"
    },
    body: JSON.stringify({ user_id: analystUser.id, role_id: analystRole.id })
  });
  assert.equal(assignAnalystRes.status, 201);
  const analystAssignment = await assignAnalystRes.json();
  analystAssignmentId = analystAssignment.id;
  assert.ok(analystAssignmentId);

  const duplicateRes = await fetch(`${AUTH_URL}/api/user-roles`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${adminJwt}`,
      "Content-Type": "application/json"
    },
    body: JSON.stringify({ user_id: analystUser.id, role_id: analystRole.id })
  });
  assert.equal(duplicateRes.status, 409);
  assert.deepEqual(await duplicateRes.json(), { error: "duplicate_assignment" });

  const assignRegularRes = await fetch(`${AUTH_URL}/api/user-roles`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${adminJwt}`,
      "Content-Type": "application/json"
    },
    body: JSON.stringify({ user_id: regularUser.id, role_id: userRole.id })
  });
  assert.equal(assignRegularRes.status, 201);

  const listAssignmentsRes = await fetch(`${AUTH_URL}/api/user-roles`, {
    headers: { Authorization: `Bearer ${adminJwt}` }
  });
  assert.equal(listAssignmentsRes.status, 200);
  const assignments = await listAssignmentsRes.json();
  assert.ok(assignments.some((a) => a.id === analystAssignmentId));
});

test("4. T04 — Autorización RBAC y mínimo privilegio (bloqueo de rol USER en endpoints privilegiados)", async () => {
  const regularLogin = await fetch(`${AUTH_URL}/api/auth/login`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ username: regularUsername, password: ephemeralRegularCred })
  });
  assert.equal(regularLogin.status, 200);
  regularJwt = (await regularLogin.json()).access_token;

  const usersForbiddenRes = await fetch(`${AUTH_URL}/api/users`, {
    headers: { Authorization: `Bearer ${regularJwt}` }
  });
  assert.equal(usersForbiddenRes.status, 403);

  const cleanPngPath = path.join(ROOT_DIR, "imagen_limpia.png");
  const stegoForbiddenRes = await fetch(`${STEGO_URL}/api/steganography/analyze`, {
    method: "POST",
    headers: { Authorization: `Bearer ${regularJwt}` },
    body: buildImageForm(cleanPngPath, "imagen_limpia.png", "image/png")
  });
  assert.equal(stegoForbiddenRes.status, 403);
  const deniedBody = await stegoForbiddenRes.json();
  assert.equal(deniedBody.error, "forbidden");
  assert.equal(deniedBody.reason, "insufficient_role");
});

test("5. T09 y T10 — Pruebas funcionales LSB (limpia vs sospechosa) y validación de formato / Magic Bytes", async () => {
  const analystLogin = await fetch(`${AUTH_URL}/api/auth/login`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ username: analystUsername, password: ephemeralAnalystCred })
  });
  assert.equal(analystLogin.status, 200);
  analystJwt = (await analystLogin.json()).access_token;

  const cleanRes = await fetch(`${STEGO_URL}/api/steganography/analyze`, {
    method: "POST",
    headers: { Authorization: `Bearer ${analystJwt}` },
    body: buildImageForm(path.join(ROOT_DIR, "imagen_limpia.png"), "imagen_limpia.png", "image/png")
  });
  assert.equal(cleanRes.status, 200);
  const cleanData = await cleanRes.json();
  assert.equal(cleanData.status, "sin_indicios");
  assert.equal(cleanData.action, "ninguna");

  const lsbRes = await fetch(`${STEGO_URL}/api/steganography/analyze`, {
    method: "POST",
    headers: { Authorization: `Bearer ${analystJwt}` },
    body: buildImageForm(path.join(ROOT_DIR, "imagen_con_lsb.png"), "imagen_con_lsb.png", "image/png")
  });
  assert.equal(lsbRes.status, 200);
  const lsbData = await lsbRes.json();
  assert.equal(lsbData.status, "sospechoso");
  assert.equal(lsbData.action, "cuarentena");
  assert.ok(lsbData.indicators.anomaly_score >= 0.75);
  suspectAnalysisId = lsbData.analysis_id;

  const txtForm = new FormData();
  txtForm.append("file", new Blob([Buffer.from("texto no permitido")], { type: "text/plain" }), "nota.txt");
  const unsupportedRes = await fetch(`${STEGO_URL}/api/steganography/analyze`, {
    method: "POST",
    headers: { Authorization: `Bearer ${analystJwt}` },
    body: txtForm
  });
  assert.equal(unsupportedRes.status, 415);
  assert.deepEqual(await unsupportedRes.json(), { error: "unsupported_format" });

  const spoofForm = new FormData();
  spoofForm.append(
    "file",
    new Blob([Buffer.from("cabecera falsa disfrazada de imagen png")], { type: "image/png" }),
    "falso.png"
  );
  const spoofRes = await fetch(`${STEGO_URL}/api/steganography/analyze`, {
    method: "POST",
    headers: { Authorization: `Bearer ${analystJwt}` },
    body: spoofForm
  });
  assert.equal(spoofRes.status, 400);
  assert.deepEqual(await spoofRes.json(), { error: "invalid_file" });

  const emptyRes = await fetch(`${STEGO_URL}/api/steganography/analyze`, {
    method: "POST",
    headers: { Authorization: `Bearer ${analystJwt}` }
  });
  assert.equal(emptyRes.status, 400);
  assert.deepEqual(await emptyRes.json(), { error: "no_file" });
});

test("6. T11 — Prevención de IDOR por propietario en lectura de resultados", async () => {
  const ownerRes = await fetch(`${STEGO_URL}/api/steganography/results/${suspectAnalysisId}`, {
    headers: { Authorization: `Bearer ${analystJwt}` }
  });
  assert.equal(ownerRes.status, 200);
  const ownerData = await ownerRes.json();
  assert.equal(ownerData.analysis_id, suspectAnalysisId);

  const intruderRes = await fetch(`${STEGO_URL}/api/steganography/results/${suspectAnalysisId}`, {
    headers: { Authorization: `Bearer ${regularJwt}` }
  });
  assert.equal(intruderRes.status, 403);
  assert.deepEqual(await intruderRes.json(), { error: "forbidden" });

  const missingRes = await fetch(`${STEGO_URL}/api/steganography/results/${crypto.randomUUID()}`, {
    headers: { Authorization: `Bearer ${analystJwt}` }
  });
  assert.equal(missingRes.status, 404);
});

test("7. T07 — Zero Trust: revocación inmediata de rol en vivo invalida autorización con JWT vigente", async () => {
  const revokeRes = await fetch(`${AUTH_URL}/api/user-roles/${analystAssignmentId}`, {
    method: "DELETE",
    headers: { Authorization: `Bearer ${adminJwt}` }
  });
  assert.equal(revokeRes.status, 200);
  const revokeBody = await revokeRes.json();
  assert.equal(revokeBody.removed, true);

  const postRevokeRes = await fetch(`${STEGO_URL}/api/steganography/analyze`, {
    method: "POST",
    headers: { Authorization: `Bearer ${analystJwt}` },
    body: buildImageForm(path.join(ROOT_DIR, "muestra_limpia.bmp"), "muestra_limpia.bmp", "image/bmp")
  });
  assert.equal(postRevokeRes.status, 403);
  const postRevokeBody = await postRevokeRes.json();
  assert.equal(postRevokeBody.error, "forbidden");
  assert.equal(postRevokeBody.reason, "insufficient_role");
});

test(
  "8. T08 y T12 — Fallo seguro ante caída de AUTH (auth_unavailable) y bitácoras DLP sin secretos",
  { skip: process.env.CI_TEST_DOCKER_CONTROLS !== "true" },
  async () => {
    execFileSync("docker", ["compose", "pause", "auth-service"], { cwd: ROOT_DIR, stdio: "ignore" });
    try {
      const failSafeRes = await fetch(`${STEGO_URL}/api/steganography/analyze`, {
        method: "POST",
        headers: { Authorization: `Bearer ${adminJwt}` },
        body: buildImageForm(path.join(ROOT_DIR, "muestra_limpia.bmp"), "muestra_limpia.bmp", "image/bmp")
      });
      assert.equal(failSafeRes.status, 403);
      const failSafeBody = await failSafeRes.json();
      assert.equal(failSafeBody.error, "forbidden");
      assert.equal(failSafeBody.reason, "auth_unavailable");
    } finally {
      execFileSync("docker", ["compose", "unpause", "auth-service"], { cwd: ROOT_DIR, stdio: "ignore" });
      await waitForAuthHealthy();
    }

    const logs = execFileSync("docker", ["compose", "logs", "--no-color", "auth-service", "stego-service"], {
      cwd: ROOT_DIR,
      encoding: "utf8"
    });
    assert.ok(logs.includes("[AUDIT]"), "Los logs deben registrar eventos [AUDIT]");
    assert.ok(logs.includes("[LOGIN_SUCCESS]"), "Los logs deben registrar [LOGIN_SUCCESS]");
    assert.ok(logs.includes("[AUTHZ_DECISION]"), "Los logs deben registrar [AUTHZ_DECISION]");
    assert.ok(logs.includes("[STEGO_ANALYSIS_SUCCESS]"), "Los logs deben registrar [STEGO_ANALYSIS_SUCCESS]");
    assert.equal(logs.includes("PRIVATE KEY"), false, "Los logs jamás deben exponer claves privadas");
    assert.equal(logs.includes(ephemeralAnalystCred), false, "Los logs jamás deben exponer credenciales en claro");
    assert.equal(logs.includes(adminJwt), false, "Los logs deben enmascarar los JWT y nunca volcarlos completos");
  }
);
