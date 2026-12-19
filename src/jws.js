// JWS verification for ACME requests.
//
// RFC 8555 §6.2 — every POST is a JWS in flattened JSON serialization, with the
// protected header carrying `alg`, `nonce`, `url`, and either `jwk` or `kid`.
// RFC 8555 §6.2 — the `url` header MUST match the request URL.
// RFC 8555 §6.2 — `jwk` is permitted only on new-account and revoke-cert.

import { canonicalJwk } from "./x509.js";

const te = new TextEncoder();

export const b64uEncode = (bytes) =>
  (bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes)).toBase64({
    alphabet: "base64url",
    omitPadding: true,
  });

export const b64uDecode = (s) => Uint8Array.fromBase64(s, { alphabet: "base64url" });

// RFC 8555 §6.2 — permitted JWS algorithms. These cover the client's account
// key, which is independent of the algorithm the CA signs certificates with.
const ALGS = {
  ES256: {
    importParams: { name: "ECDSA", namedCurve: "P-256" },
    verifyParams: { name: "ECDSA", hash: "SHA-256" },
  },
  ES384: {
    importParams: { name: "ECDSA", namedCurve: "P-384" },
    verifyParams: { name: "ECDSA", hash: "SHA-384" },
  },
  ES512: {
    importParams: { name: "ECDSA", namedCurve: "P-521" },
    verifyParams: { name: "ECDSA", hash: "SHA-512" },
  },
  RS256: {
    importParams: { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    verifyParams: { name: "RSASSA-PKCS1-v1_5" },
  },
  PS256: {
    importParams: { name: "RSA-PSS", hash: "SHA-256" },
    verifyParams: { name: "RSA-PSS", saltLength: 32 },
  },
  EdDSA: {
    importParams: { name: "Ed25519" },
    verifyParams: { name: "Ed25519" },
  },
};

// RFC 7638 — JWK thumbprint, used by RFC 8555 §8.1 for key authorization.
export const thumbprint = async (jwk) =>
  b64uEncode(await crypto.subtle.digest("SHA-256", te.encode(canonicalJwk(jwk))));

export class JwsError extends Error {
  constructor(type, message) {
    super(message);
    this.type = type;
  }
}

export async function verifyJws(body, expectedUrl, resolveKey) {
  let parsed;
  try {
    parsed = JSON.parse(body);
  } catch {
    throw new JwsError("malformed", "Request body is not valid JSON");
  }

  const { protected: protectedB64, payload: payloadB64, signature: signatureB64 } = parsed;
  if (![protectedB64, payloadB64, signatureB64].every((v) => typeof v === "string"))
    throw new JwsError("malformed", "JWS must be in flattened JSON serialization");

  let header;
  try {
    header = JSON.parse(new TextDecoder().decode(b64uDecode(protectedB64)));
  } catch {
    throw new JwsError("malformed", "JWS protected header is not valid JSON");
  }

  const { alg, url, nonce, jwk: embeddedJwk, kid } = header;
  const algSpec = ALGS[alg];
  if (!algSpec)
    throw new JwsError("badSignatureAlgorithm", `Unsupported alg: ${alg}`);

  // §6.2 — the url header prevents a signature being replayed against a
  // different endpoint.
  if (url !== expectedUrl)
    throw new JwsError("unauthorized", "JWS url header does not match request URL");

  // §6.5 — every POST must carry a nonce.
  if (!nonce)
    throw new JwsError("badNonce", "JWS is missing a nonce");

  if (!embeddedJwk && !kid)
    throw new JwsError("malformed", "JWS must carry either jwk or kid");
  if (embeddedJwk && kid)
    throw new JwsError("malformed", "JWS must not carry both jwk and kid");

  const jwk = embeddedJwk ?? (await resolveKey(kid))?.jwk;
  if (!jwk)
    throw new JwsError("accountDoesNotExist", "Unknown account");

  let key;
  try {
    key = await crypto.subtle.importKey("jwk", jwk, algSpec.importParams, false, ["verify"]);
  } catch {
    throw new JwsError("badPublicKey", "Could not import the JWS key");
  }

  const verified = await crypto.subtle
    .verify(
      algSpec.verifyParams,
      key,
      b64uDecode(signatureB64),
      te.encode(`${protectedB64}.${payloadB64}`),
    )
    .catch(() => false);
  if (!verified)
    throw new JwsError("unauthorized", "JWS signature verification failed");

  // §6.3 — POST-as-GET carries an empty payload.
  const payloadRaw = new TextDecoder().decode(b64uDecode(payloadB64));
  let payload = null;
  if (payloadRaw) {
    try {
      payload = JSON.parse(payloadRaw);
    } catch {
      throw new JwsError("malformed", "JWS payload is not valid JSON");
    }
  }

  return { header, payloadRaw, payload, jwk: embeddedJwk, kid, alg };
}
