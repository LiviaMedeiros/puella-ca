#!/usr/bin/env node
// Offline CA key + self-signed root generator.
//
// Run once, on your machine. Never in the Worker.
//
// Writes:
//   public/ca.pem   the root certificate, shipped as a static asset at /ca.pem
//   .env.secrets    the private key (chunked), for `cf deploy --secrets-file`
//
// Self-contained on purpose: the root key must never touch the deployed code path.
//
// Usage: CA_ALG=ML-DSA-87 CA_NAME="Puella CA" CA_ORG=PuellaCare node scripts/gen-ca.mjs

import { webcrypto as crypto } from "node:crypto";
import { writeFileSync, existsSync, readFileSync, mkdirSync } from "node:fs";

// Must match SIG_ALGS in src/x509.js.
const SIG_ALGS = {
  ES256: {
    gen: { name: "ECDSA", namedCurve: "P-256" },
    sign: { name: "ECDSA", hash: "SHA-256" },
    oid: "1.2.840.10045.4.3.2",
    ecdsa: true,
  },
  ES384: {
    gen: { name: "ECDSA", namedCurve: "P-384" },
    sign: { name: "ECDSA", hash: "SHA-384" },
    oid: "1.2.840.10045.4.3.3",
    ecdsa: true,
  },
  Ed25519: { gen: { name: "Ed25519" }, sign: { name: "Ed25519" }, oid: "1.3.101.112" },
  RS256: {
    gen: {
      name: "RSASSA-PKCS1-v1_5",
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: "SHA-256",
    },
    sign: { name: "RSASSA-PKCS1-v1_5" },
    oid: "1.2.840.113549.1.1.11",
    rsaNull: true,
  },
  "ML-DSA-44": {
    gen: { name: "ML-DSA-44" },
    sign: { name: "ML-DSA-44" },
    oid: "2.16.840.1.101.3.4.3.17",
  },
  "ML-DSA-65": {
    gen: { name: "ML-DSA-65" },
    sign: { name: "ML-DSA-65" },
    oid: "2.16.840.1.101.3.4.3.18",
  },
  "ML-DSA-87": {
    gen: { name: "ML-DSA-87" },
    sign: { name: "ML-DSA-87" },
    oid: "2.16.840.1.101.3.4.3.19",
  },
};

const ALG_ID = process.env.CA_ALG || "ML-DSA-87";
const spec = SIG_ALGS[ALG_ID];
if (!spec) {
  console.error(`Unknown CA_ALG: ${ALG_ID}\nSupported: ${Object.keys(SIG_ALGS).join(", ")}`);
  process.exit(1);
}

// Defaults match cloudflare.config.ts. If you change one, change both — the
// root's subject and the issuer name on issued certificates must agree or
// clients cannot build the chain.
const CA_NAME = process.env.CA_NAME || "Puella CA";
const CA_ORG = process.env.CA_ORG || "PuellaCare";
const YEARS = Number(process.env.CA_YEARS || 10);
const SECRETS_FILE = ".env.secrets";

// ------------------------------------------------------------------ DER

const te = new TextEncoder();

const concat = (parts) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
};

const length = (n) => {
  if (n < 0x80) return new Uint8Array([n]);
  const bytes = [];
  for (let v = n; v > 0; v = Math.floor(v / 256)) bytes.unshift(v & 0xff);
  return new Uint8Array([0x80 | bytes.length, ...bytes]);
};

const tlv = (tag, content) => concat([new Uint8Array([tag]), length(content.length), content]);
const seq = (...p) => tlv(0x30, concat(p));
const setOf = (...p) => tlv(0x31, concat(p));
const octetString = (b) => tlv(0x04, b);
const bitString = (b, unused = 0) => tlv(0x03, concat([new Uint8Array([unused]), b]));
const nullValue = () => new Uint8Array([0x05, 0x00]);
const utf8String = (s) => tlv(0x0c, te.encode(s));
const boolean = (v) => tlv(0x01, new Uint8Array([v ? 0xff : 0x00]));
const explicit = (n, c) => tlv(0xa0 + n, c);

const oid = (dotted) => {
  const [first, second, ...rest] = dotted.split(".").map(Number);
  const out = [first * 40 + second];
  for (const arc of rest) {
    if (arc < 0x80) {
      out.push(arc);
      continue;
    }
    const chunk = [];
    for (let v = arc; v > 0; v = Math.floor(v / 128)) chunk.unshift(v & 0x7f);
    chunk.forEach((c, i) => out.push(i < chunk.length - 1 ? c | 0x80 : c));
  }
  return tlv(0x06, new Uint8Array(out));
};

const integerFromBytes = (b) => {
  const first = b.findIndex((x) => x !== 0);
  let v = first < 0 ? new Uint8Array([0]) : b.slice(first);
  if (v[0] & 0x80) v = concat([new Uint8Array([0]), v]);
  return tlv(0x02, v);
};

const smallInteger = (n) => integerFromBytes(new Uint8Array([n]));

const time = (d) => {
  const p = (n, w = 2) => String(n).padStart(w, "0");
  const body =
    p(d.getUTCMonth() + 1) + p(d.getUTCDate()) + p(d.getUTCHours()) +
    p(d.getUTCMinutes()) + p(d.getUTCSeconds()) + "Z";
  const y = d.getUTCFullYear();
  return y >= 1950 && y < 2050
    ? tlv(0x17, te.encode(p(y % 100) + body))
    : tlv(0x18, te.encode(p(y, 4) + body));
};

const name = (cn, org) =>
  seq(
    setOf(seq(oid("2.5.4.10"), utf8String(org))),
    setOf(seq(oid("2.5.4.3"), utf8String(cn))),
  );

const extension = (o, critical, value) =>
  critical
    ? seq(oid(o), boolean(true), octetString(value))
    : seq(oid(o), octetString(value));

const ecdsaToDer = (sig) =>
  seq(
    integerFromBytes(sig.slice(0, sig.length / 2)),
    integerFromBytes(sig.slice(sig.length / 2)),
  );

// Must match canonicalJwk() in src/x509.js byte for byte.
const canonicalJwk = (jwk) =>
  jwk.kty === "EC"
    ? JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y })
    : jwk.kty === "RSA"
      ? JSON.stringify({ e: jwk.e, kty: jwk.kty, n: jwk.n })
      : jwk.kty === "OKP"
        ? JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x })
        : JSON.stringify({ alg: jwk.alg, kty: jwk.kty, pub: jwk.pub });

// ------------------------------------------------------------------ main

let kp;
try {
  kp = await crypto.subtle.generateKey(spec.gen, true, ["sign", "verify"]);
} catch (e) {
  console.error(`
This Node build cannot generate ${ALG_ID} keys (${e.message}).

ML-DSA in WebCrypto requires Node 24 or newer. Check with:
  node -e "console.log(process.version)"
`);
  process.exit(1);
}

const jwk = await crypto.subtle.exportKey("jwk", kp.privateKey);
delete jwk.key_ops;
delete jwk.ext;

const spki = new Uint8Array(await crypto.subtle.exportKey("spki", kp.publicKey));

// Public members only — a key identifier must never depend on the private key.
const keyId = new Uint8Array(
  await crypto.subtle.digest("SHA-256", te.encode(canonicalJwk(jwk))),
).slice(0, 20);

const sigAlgId = spec.rsaNull ? seq(oid(spec.oid), nullValue()) : seq(oid(spec.oid));
const subject = name(CA_NAME, CA_ORG);
const now = new Date();
const notAfter = new Date(now.getTime() + YEARS * 365 * 86_400_000);

const extensions = seq(
  extension("2.5.29.19", true, seq(boolean(true))), // basicConstraints CA:TRUE
  extension("2.5.29.15", true, bitString(new Uint8Array([0x06]), 1)), // keyCertSign + cRLSign
  extension("2.5.29.14", false, octetString(keyId)), // subjectKeyIdentifier
  extension("2.5.29.35", false, seq(tlv(0x80, keyId))), // authorityKeyIdentifier
);

const tbs = seq(
  explicit(0, smallInteger(2)),
  integerFromBytes(crypto.getRandomValues(new Uint8Array(16))),
  sigAlgId,
  subject,
  seq(time(now), time(notAfter)),
  subject,
  spki,
  explicit(3, extensions),
);

const raw = new Uint8Array(await crypto.subtle.sign(spec.sign, kp.privateKey, tbs));
const cert = seq(tbs, sigAlgId, bitString(spec.ecdsa ? ecdsaToDer(raw) : raw));

const pem = `-----BEGIN CERTIFICATE-----\n${Buffer.from(cert)
  .toString("base64")
  .match(/.{1,64}/g)
  .join("\n")}\n-----END CERTIFICATE-----\n`;

// The root certificate is public and static, so it ships as a static asset and
// is served at /ca.pem without a binding. Text bindings cap at 5.1 kB and an
// ML-DSA-87 certificate is ~10 kB.
mkdirSync("public", { recursive: true });
writeFileSync("public/ca.pem", pem);
console.log("wrote public/ca.pem");

// The private key is ~10 kB for ML-DSA-87 (4896-byte private key plus the
// 2592-byte public half in the same JWK), so it is split across a fixed number
// of secrets and rejoined in the Worker.
const jwkJson = JSON.stringify(jwk);
const CHUNKS = 4;
const size = Math.ceil(jwkJson.length / CHUNKS);
const chunks = Array.from({ length: CHUNKS }, (_, i) => jwkJson.slice(i * size, (i + 1) * size));

const kept = (existsSync(SECRETS_FILE) ? readFileSync(SECRETS_FILE, "utf8") : "")
  .split("\n")
  .filter((line) => line && !line.startsWith("CA_KEY_JWK") && !line.startsWith("CA_CERT_PEM="));

writeFileSync(
  SECRETS_FILE,
  [...kept, ...chunks.map((c, i) => `CA_KEY_JWK_${i + 1}=${c}`)].join("\n") + "\n",
);
console.log(`wrote ${SECRETS_FILE} (CA_KEY_JWK_1..${CHUNKS})`);

console.log(`
CA identity baked into the root certificate:
  CA_ALG=${ALG_ID}
  CA_NAME=${CA_NAME}
  CA_ORG=${CA_ORG}
  validity=${YEARS} years

CA_ALG, CA_NAME and CA_ORG MUST match the same variables in
cloudflare.config.ts. The Worker stamps them into every issued certificate; if
they differ from the root's, clients cannot build the chain.

Keep ${SECRETS_FILE} out of version control. Anyone holding CA_KEY_JWK_1..${CHUNKS}
can mint certificates that your users' trust stores will accept.
`);
