"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "intilink-auth-unit-"));
const privPath = path.join(tmpDir, "ephemeral-priv.txt");
const pubPath = path.join(tmpDir, "ephemeral-pub.txt");

const { privateKey, publicKey } = crypto.generateKeyPairSync("rsa", {
  modulusLength: 2048,
  publicKeyEncoding: { type: "spki", format: "pem" },
  privateKeyEncoding: { type: "pkcs8", format: "pem" }
});

fs.writeFileSync(privPath, privateKey, { mode: 0o600 });
fs.writeFileSync(pubPath, publicKey, { mode: 0o644 });

const expectedServiceHeader = crypto.randomBytes(24).toString("hex");
process.env.JWT_PRIVATE_KEY_PATH = privPath;
process.env.JWT_PUBLIC_KEY_PATH = pubPath;
process.env.JWT_ISSUER = "intilink-auth";
process.env.JWT_AUDIENCE = "intilink-services";
process.env.JWT_EXPIRES_IN = "15m";
process.env.SERVICE_TOKEN = expectedServiceHeader;

const { hashPassword, verifyPassword, signToken, verifyToken } = require("../dist/utils/crypto");
const { authenticate } = require("../dist/middlewares/auth");
const { serviceAuth } = require("../dist/middlewares/serviceAuth");
const { authController } = require("../dist/controllers/authController");

test.after(() => {
  fs.rmSync(tmpDir, { recursive: true, force: true });
});

function createMockRes() {
  return {
    statusCode: 200,
    body: null,
    status(code) {
      this.statusCode = code;
      return this;
    },
    json(payload) {
      this.body = payload;
      return this;
    }
  };
}

test("Argon2id genera hash válido y verifica entradas correctas e incorrectas", async () => {
  const sampleSecret = crypto.randomBytes(16).toString("hex");
  const otherSecret = crypto.randomBytes(16).toString("hex");
  const digest = await hashPassword(sampleSecret);

  assert.ok(digest.startsWith("$argon2id$"), "El hash debe usar Argon2id");
  assert.equal(await verifyPassword(digest, sampleSecret), true);
  assert.equal(await verifyPassword(digest, otherSecret), false);
  assert.equal(await verifyPassword("invalid-digest-format", sampleSecret), false);
});

test("JWT RS256 firma claims esperados y rechaza firmas alteradas o claves ajenas", () => {
  const subjectId = crypto.randomUUID();
  const jwtValue = signToken({ sub: subjectId, username: "analyst_unit" });
  const decoded = verifyToken(jwtValue);

  assert.equal(decoded.sub, subjectId);
  assert.equal(decoded.username, "analyst_unit");
  assert.equal(decoded.iss, "intilink-auth");
  assert.equal(decoded.aud, "intilink-services");

  const segments = jwtValue.split(".");
  const flipChar = segments[2][10] === "A" ? "B" : "A";
  const alteredSig = `${segments[2].slice(0, 10)}${flipChar}${segments[2].slice(11)}`;
  const alteredJwt = `${segments[0]}.${segments[1]}.${alteredSig}`;
  assert.throws(() => verifyToken(alteredJwt));

  const foreignPair = crypto.generateKeyPairSync("rsa", {
    modulusLength: 2048,
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" }
  });
  const jwtLib = require("jsonwebtoken");
  const foreignJwt = jwtLib.sign({ sub: subjectId }, foreignPair.privateKey, {
    algorithm: "RS256",
    issuer: "intilink-auth",
    audience: "intilink-services"
  });
  assert.throws(() => verifyToken(foreignJwt));
});

test("Middleware authenticate valida cabecera Bearer y adjunta usuario decodificado", () => {
  const resNoHeader = createMockRes();
  let nextCalled = false;
  authenticate({ headers: {} }, resNoHeader, () => {
    nextCalled = true;
  });
  assert.equal(nextCalled, false);
  assert.equal(resNoHeader.statusCode, 401);
  assert.deepEqual(resNoHeader.body, { error: "unauthorized" });

  const resBadToken = createMockRes();
  authenticate({ headers: { authorization: "Bearer invalid.jwt.value" } }, resBadToken, () => {
    nextCalled = true;
  });
  assert.equal(nextCalled, false);
  assert.equal(resBadToken.statusCode, 401);

  const validSub = crypto.randomUUID();
  const validJwt = signToken({ sub: validSub, username: "unit_user" });
  let wrongSchemeNextCalled = false;
  const resWrongScheme = createMockRes();
  authenticate({ headers: { authorization: `Basic ${validJwt}` } }, resWrongScheme, () => {
    wrongSchemeNextCalled = true;
  });
  assert.equal(wrongSchemeNextCalled, false);
  assert.equal(resWrongScheme.statusCode, 401);

  const reqValid = { headers: { authorization: `Bearer ${validJwt}` } };
  const resValid = createMockRes();
  authenticate(reqValid, resValid, () => {
    nextCalled = true;
  });
  assert.equal(nextCalled, true);
  assert.equal(reqValid.user.sub, validSub);
});

test("Middleware serviceAuth protege el canal interno entre microservicios", () => {
  let allowed = false;
  const resMissing = createMockRes();
  serviceAuth({ headers: {} }, resMissing, () => {
    allowed = true;
  });
  assert.equal(allowed, false);
  assert.equal(resMissing.statusCode, 401);
  assert.deepEqual(resMissing.body, { error: "unauthorized_service" });

  const resWrong = createMockRes();
  serviceAuth({ headers: { "x-service-token": "invalid-header-value" } }, resWrong, () => {
    allowed = true;
  });
  assert.equal(allowed, false);
  assert.equal(resWrong.statusCode, 401);

  const resOk = createMockRes();
  serviceAuth({ headers: { "x-service-token": expectedServiceHeader } }, resOk, () => {
    allowed = true;
  });
  assert.equal(allowed, true);
});

test("AuthController valida campos obligatorios en login y responde en logout", async () => {
  const resBadLogin = createMockRes();
  await authController.login({ body: { username: "only_user" } }, resBadLogin);
  assert.equal(resBadLogin.statusCode, 400);
  assert.deepEqual(resBadLogin.body, { error: "bad_request" });

  const resLogout = createMockRes();
  await authController.logout({}, resLogout);
  assert.equal(resLogout.statusCode, 200);
  assert.deepEqual(resLogout.body, { message: "logged_out" });
});
