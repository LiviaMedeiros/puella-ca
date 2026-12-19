#!/usr/bin/env node
// Generates an External Account Binding credential (RFC 8555 §7.3.4) and merges
// it into .env.secrets.
//
// Every user who registers an account needs one. Without EAB your CA is an open
// signing oracle — anyone on the internet gets certificates.
//
// Usage:  node scripts/gen-eab.mjs [kid]

import { webcrypto as crypto } from "node:crypto";
import { readFileSync, writeFileSync, existsSync } from "node:fs";

const SECRETS_FILE = ".env.secrets";
const kid = process.argv[2] || `user-${crypto.randomUUID().slice(0, 8)}`;
const secret = Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString("base64url");

const existing = existsSync(SECRETS_FILE) ? readFileSync(SECRETS_FILE, "utf8") : "";
const lines = existing.split("\n").filter(Boolean);

let keys = {};
const idx = lines.findIndex((l) => l.startsWith("EAB_KEYS="));
if (idx >= 0) {
  try {
    keys = JSON.parse(lines[idx].slice("EAB_KEYS=".length));
  } catch {
    keys = {};
  }
  lines.splice(idx, 1);
}

keys[kid] = secret;
lines.push(`EAB_KEYS=${JSON.stringify(keys)}`);
writeFileSync(SECRETS_FILE, lines.join("\n") + "\n");

console.log(`Added EAB credential to ${SECRETS_FILE}

  kid:       ${kid}
  HMAC key:  ${secret}

Give both to the user. They pass them to their ACME client as --eab-kid and
--eab-hmac-key.
`);
