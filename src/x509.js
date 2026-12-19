// X.509: parse the client's CSR and build the certificate.
//
// RFC 8555 §7.4 — the CSR arrives base64url-encoded in the finalize request.
// RFC 8555 §7.4.2 — the issued certificate is served as a PEM chain.

import * as der from "./asn1.js";

// Signature algorithms the CA can be configured to sign with. One is active at a
// time (CA_ALG); the CA key is generated for that algorithm and only that one.
export const SIG_ALGS = {
  ES256: {
    oid: "1.2.840.10045.4.3.2",
    importParams: { name: "ECDSA", namedCurve: "P-256" },
    signParams: { name: "ECDSA", hash: "SHA-256" },
    ecdsa: true,
  },
  ES384: {
    oid: "1.2.840.10045.4.3.3",
    importParams: { name: "ECDSA", namedCurve: "P-384" },
    signParams: { name: "ECDSA", hash: "SHA-384" },
    ecdsa: true,
  },
  Ed25519: {
    oid: "1.3.101.112",
    importParams: { name: "Ed25519" },
    signParams: { name: "Ed25519" },
  },
  RS256: {
    oid: "1.2.840.113549.1.1.11",
    importParams: { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    signParams: { name: "RSASSA-PKCS1-v1_5" },
    rsaNull: true,
  },
  "ML-DSA-44": {
    oid: "2.16.840.1.101.3.4.3.17",
    importParams: { name: "ML-DSA-44" },
    signParams: { name: "ML-DSA-44" },
  },
  "ML-DSA-65": {
    oid: "2.16.840.1.101.3.4.3.18",
    importParams: { name: "ML-DSA-65" },
    signParams: { name: "ML-DSA-65" },
  },
  "ML-DSA-87": {
    oid: "2.16.840.1.101.3.4.3.19",
    importParams: { name: "ML-DSA-87" },
    signParams: { name: "ML-DSA-87" },
  },
};

// ------------------------------------------------------- CSR (RFC 2986)

// CertificationRequest ::= SEQUENCE {
//   certificationRequestInfo, signatureAlgorithm, signature }
// certificationRequestInfo ::= SEQUENCE {
//   version, subject, subjectPKInfo, attributes [0] }
export const parseCsr = (csrDer) => {
  const { tag, ...request } = der.readTlv(csrDer, 0);
  if (tag !== 0x30)
    throw new Error("CSR is not a SEQUENCE");

  const [, , spkiTlv, attrs] = der.readChildren(der.readChildren(request)[0]);
  if (!spkiTlv)
    throw new Error("CSR info is truncated");

  const sans = [];
  for (const attr of attrs ? der.readChildren(attrs) : []) {
    const [type, values] = der.readChildren(attr);
    // extensionRequest attribute (PKCS#9)
    if (!values || der.decodeOid(type) !== "1.2.840.113549.1.9.14")
      continue;

    for (const ext of der.readChildren(der.readChildren(values)[0])) {
      const fields = der.readChildren(ext);
      // subjectAltName
      if (der.decodeOid(fields[0]) !== "2.5.29.17")
        continue;
      for (const { tag: gnTag, value } of der.readChildren(
        der.readTlv(fields.at(-1).value, 0),
      )) {
        // GeneralName: dNSName is [2] IMPLICIT IA5String -> context tag 0x82
        if (gnTag === 0x82)
          sans.push(new TextDecoder().decode(value));
      }
    }
  }

  return { spki: spkiTlv.raw, keyAlgOid: der.decodeOid(der.readChildren(spkiTlv)[0]), sans };
};

// ---------------------------------------------------------------- building

const extension = (oidStr, critical, value) =>
  critical
    ? der.seq(der.oid(oidStr), der.boolean(true), der.octetString(value))
    : der.seq(der.oid(oidStr), der.octetString(value));

// RDNSequence (RFC 5280 §4.1.2.4).
export const name = (cn, org) =>
  der.seq(
    der.setOf(der.seq(der.oid("2.5.4.10"), der.utf8String(org))),
    der.setOf(der.seq(der.oid("2.5.4.3"), der.utf8String(cn))),
  );

// RFC 5280 §4.2.1.2 method 1: hash the subjectPublicKey BIT STRING. SHA-256
// truncated to 20 bytes instead of SHA-1.
export const spkiKeyId = async (spkiDer) => {
  const [, { value }] = der.readChildren(der.readTlv(spkiDer, 0));
  const digest = await crypto.subtle.digest("SHA-256", value.subarray(1));
  return new Uint8Array(digest).slice(0, 20);
};

// Must produce the same bytes as the keyId in scripts/gen-ca.mjs, which stamps
// it into the root's subjectKeyIdentifier — otherwise the leaf's
// authorityKeyIdentifier will not match and clients cannot build the chain.
export const canonicalJwk = (jwk) =>
  jwk.kty === "EC"
    ? JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y })
    : jwk.kty === "RSA"
      ? JSON.stringify({ e: jwk.e, kty: jwk.kty, n: jwk.n })
      : jwk.kty === "OKP"
        ? JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x })
        : // AKP (ML-DSA) has no RFC 7638 definition; use a stable member order.
          JSON.stringify({ alg: jwk.alg, kty: jwk.kty, pub: jwk.pub });

export const keyIdentifier = async (jwk) =>
  new Uint8Array(
    await crypto.subtle.digest("SHA-256", der.te.encode(canonicalJwk(jwk))),
  ).slice(0, 20);

export const loadCaKey = async (jwkJson, algId) => {
  const alg = SIG_ALGS[algId];
  if (!alg)
    throw new Error(`Unsupported CA_ALG: ${algId}`);
  const jwk = JSON.parse(jwkJson);
  return {
    alg,
    key: await crypto.subtle.importKey("jwk", jwk, alg.importParams, false, ["sign"]),
    keyId: await keyIdentifier(jwk),
  };
};

// ECDSA returns r||s from WebCrypto; X.509 wants them as a DER SEQUENCE.
const ecdsaToDer = (sig) =>
  der.seq(
    der.integerFromBytes(sig.subarray(0, sig.length / 2)),
    der.integerFromBytes(sig.subarray(sig.length / 2)),
  );

export async function buildCertificate(o) {
  const { alg, caKey, caKeyId, serial, spki, issuer, subject, sans, notBefore, notAfter, caIssuerUrl } = o;
  const sigAlgId = alg.rsaNull
    ? der.seq(der.oid(alg.oid), der.nullValue())
    : der.seq(der.oid(alg.oid));

  const extensions = der.seq(
    // basicConstraints: CA:FALSE (critical)
    extension("2.5.29.19", true, der.seq()),
    // keyUsage: digitalSignature(0) + keyEncipherment(2) (critical)
    extension("2.5.29.15", true, der.bitString(new Uint8Array([0xa0]), 5)),
    // extKeyUsage: serverAuth
    extension("2.5.29.37", false, der.seq(der.oid("1.3.6.1.5.5.7.3.1"))),
    // subjectAltName (critical — the subject CN is advisory only)
    extension("2.5.29.17", true, der.seq(...sans.map((s) => der.tlv(0x82, der.te.encode(s))))),
    // subjectKeyIdentifier — the leaf's own key
    extension("2.5.29.14", false, der.octetString(await spkiKeyId(spki))),
    // authorityKeyIdentifier: [0] keyIdentifier — must equal the root's SKI
    extension("2.5.29.35", false, der.seq(der.tlv(0x80, caKeyId))),
    // authorityInfoAccess: caIssuers -> the root PEM
    extension(
      "1.3.6.1.5.5.7.1.1",
      false,
      der.seq(
        der.seq(der.oid("1.3.6.1.5.5.7.48.2"), der.tlv(0x86, der.te.encode(caIssuerUrl))),
      ),
    ),
  );

  const tbs = der.seq(
    der.explicit(0, der.smallInteger(2)), // version v3
    der.integerFromBytes(serial),
    sigAlgId,
    issuer,
    der.seq(der.time(notBefore), der.time(notAfter)),
    subject,
    spki,
    der.explicit(3, extensions),
  );

  const signature = new Uint8Array(await crypto.subtle.sign(alg.signParams, caKey, tbs));
  return der.seq(tbs, sigAlgId, der.bitString(alg.ecdsa ? ecdsaToDer(signature) : signature));
}

export const toPem = (derBytes, label = "CERTIFICATE") =>
  `-----BEGIN ${label}-----\n${derBytes
    .toBase64({ omitPadding: false })
    .match(/.{1,64}/g)
    .join("\n")}\n-----END ${label}-----\n`;
