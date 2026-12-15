"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "intilink-stego-unit-"));
const pubPath = path.join(tmpDir, "ephemeral-pub.txt");
const quarantineDir = path.join(tmpDir, "quarantine");
const resultsPath = path.join(tmpDir, "results.json");

const { privateKey, publicKey } = crypto.generateKeyPairSync("rsa", {
  modulusLength: 2048,
  publicKeyEncoding: { type: "spki", format: "pem" },
  privateKeyEncoding: { type: "pkcs8", format: "pem" }
});

fs.writeFileSync(pubPath, publicKey, { mode: 0o644 });

process.env.AUTH_PUBLIC_KEY_PATH = pubPath;
process.env.UPLOAD_DIR = quarantineDir;
process.env.RESULTS_FILE = resultsPath;
process.env.MAX_FILE_SIZE = "1048576";
process.env.JWT_ISSUER = "intilink-auth";
process.env.JWT_AUDIENCE = "intilink-services";

const jwt = require("jsonwebtoken");
const { stegoService } = require("../dist/services/stegoService");
const { verifyToken } = require("../dist/utils/jwt");
const { authenticate } = require("../dist/middlewares/auth");

test.after(() => {
  fs.rmSync(tmpDir, { recursive: true, force: true });
});

function buildBmp24Buffer(width, height, lsbResolver) {
  const bytesPerPixel = 3;
  const rowSize = Math.ceil((width * bytesPerPixel) / 4) * 4;
  const pixelDataSize = rowSize * height;
  const headerSize = 54;
  const buffer = Buffer.alloc(headerSize + pixelDataSize, 0);

  buffer.writeUInt16LE(0x4d42, 0);
  buffer.writeUInt32LE(headerSize + pixelDataSize, 2);
  buffer.writeUInt32LE(headerSize, 10);
  buffer.writeUInt32LE(40, 14);
  buffer.writeInt32LE(width, 18);
  buffer.writeInt32LE(height, 22);
  buffer.writeUInt16LE(1, 26);
  buffer.writeUInt16LE(24, 28);
  buffer.writeUInt32LE(0, 30);
  buffer.writeUInt32LE(pixelDataSize, 34);

  let idx = 0;
  for (let row = 0; row < height; row += 1) {
    const rowStart = headerSize + row * rowSize;
    for (let col = 0; col < width; col += 1) {
      const offset = rowStart + col * 3;
      for (let channel = 0; channel < 3; channel += 1) {
        const bit = lsbResolver(idx) & 1;
        buffer[offset + channel] = (128 & 0xfe) | bit;
        idx += 1;
      }
    }
  }
  return buffer;
}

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

test("StegoService rechaza formatos no soportados, exceso de tamaño y magic bytes falsos", () => {
  assert.throws(
    () =>
      stegoService.validateFile({
        originalname: "documento.txt",
        mimetype: "text/plain",
        size: 32,
        buffer: Buffer.from("contenido plano")
      }),
    /unsupported_format/
  );

  const cleanBmp = buildBmp24Buffer(8, 8, (i) => i % 2);
  assert.throws(
    () =>
      stegoService.validateFile({
        originalname: "grande.bmp",
        mimetype: "image/bmp",
        size: 2 * 1024 * 1024,
        buffer: cleanBmp
      }),
    /file_too_large/
  );

  assert.throws(
    () =>
      stegoService.validateFile({
        originalname: "falso.png",
        mimetype: "image/png",
        size: 64,
        buffer: Buffer.from("no es una cabecera PNG real aunque tenga extension png")
      }),
    /invalid_file/
  );
});

test("StegoService clasifica imagen limpia sin indicios e imagen con anomalía LSB en cuarentena", () => {
  const ownerId = crypto.randomUUID();

  const cleanBuffer = buildBmp24Buffer(16, 16, (i) => i % 2);
  const cleanResult = stegoService.analyzeLSB(
    {
      originalname: "limpia.bmp",
      mimetype: "image/bmp",
      size: cleanBuffer.length,
      buffer: cleanBuffer
    },
    ownerId
  );

  assert.equal(cleanResult.status, "sin_indicios");
  assert.equal(cleanResult.action, "ninguna");
  assert.equal(cleanResult.indicators.anomaly_score, 0);
  assert.equal(cleanResult.quarantined_file, undefined);

  const suspectBuffer = buildBmp24Buffer(16, 16, () => 1);
  const suspectResult = stegoService.analyzeLSB(
    {
      originalname: "sospechosa.bmp",
      mimetype: "image/bmp",
      size: suspectBuffer.length,
      buffer: suspectBuffer
    },
    ownerId
  );

  assert.equal(suspectResult.status, "sospechoso");
  assert.equal(suspectResult.action, "cuarentena");
  assert.ok(suspectResult.indicators.anomaly_score >= 0.75);
  assert.ok(suspectResult.quarantined_file);
  assert.equal(fs.existsSync(path.join(quarantineDir, suspectResult.quarantined_file)), true);
});

test("StegoService previene IDOR permitiendo lectura solo al propietario del análisis", () => {
  const ownerId = crypto.randomUUID();
  const intruderId = crypto.randomUUID();
  const bmp = buildBmp24Buffer(8, 8, (i) => i % 2);

  const created = stegoService.analyzeLSB(
    {
      originalname: "idor_check.bmp",
      mimetype: "image/bmp",
      size: bmp.length,
      buffer: bmp
    },
    ownerId
  );

  const fetched = stegoService.getResult(created.analysis_id, ownerId);
  assert.equal(fetched.analysis_id, created.analysis_id);

  assert.throws(() => stegoService.getResult(created.analysis_id, intruderId), /forbidden/);
  assert.throws(() => stegoService.getResult(crypto.randomUUID(), ownerId), /not_found/);
});

test("Middleware authenticate en STEGO verifica JWT RS256 con clave pública y bloquea tokens alterados", () => {
  const userId = crypto.randomUUID();
  const validJwt = jwt.sign({ sub: userId, username: "analyst_stego" }, privateKey, {
    algorithm: "RS256",
    issuer: "intilink-auth",
    audience: "intilink-services",
    expiresIn: "15m"
  });

  const decoded = verifyToken(validJwt);
  assert.equal(decoded.sub, userId);

  let passed = false;
  const reqOk = { headers: { authorization: `Bearer ${validJwt}` } };
  const resOk = createMockRes();
  authenticate(reqOk, resOk, () => {
    passed = true;
  });
  assert.equal(passed, true);
  assert.equal(reqOk.user.sub, userId);
  assert.equal(reqOk.token, validJwt);

  let passedTampered = false;
  const parts = validJwt.split(".");
  const flip = parts[2][10] === "A" ? "B" : "A";
  const alteredSig = `${parts[2].slice(0, 10)}${flip}${parts[2].slice(11)}`;
  const tampered = `${parts[0]}.${parts[1]}.${alteredSig}`;
  const resTampered = createMockRes();
  authenticate({ headers: { authorization: `Bearer ${tampered}` } }, resTampered, () => {
    passedTampered = true;
  });
  assert.equal(passedTampered, false);
  assert.equal(resTampered.statusCode, 401);
});

test("verifyToken rechaza tokens expirados y con audiencia distinta a la permitida", () => {
  const userId = crypto.randomUUID();

  const expired = jwt.sign({ sub: userId }, privateKey, {
    algorithm: "RS256",
    issuer: "intilink-auth",
    audience: "intilink-services",
    expiresIn: "-1m"
  });
  assert.throws(() => verifyToken(expired), /jwt expired/);

  const wrongAudience = jwt.sign({ sub: userId }, privateKey, {
    algorithm: "RS256",
    issuer: "intilink-auth",
    audience: "otro-servicio",
    expiresIn: "15m"
  });
  assert.throws(() => verifyToken(wrongAudience), /audience invalid/);

  const wrongIssuer = jwt.sign({ sub: userId }, privateKey, {
    algorithm: "RS256",
    issuer: "otro-emisor",
    audience: "intilink-services",
    expiresIn: "15m"
  });
  assert.throws(() => verifyToken(wrongIssuer), /issuer invalid/);
});
