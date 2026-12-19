// Challenge validation.
//
// RFC 8555 §8.1 — key authorization is `token || "." || base64url(thumbprint)`.
// RFC 8555 §8.3 — http-01: fetch the token back over plain HTTP.
// RFC 8555 §8.4 — dns-01: the TXT record holds base64url(SHA-256(keyAuth)).
//
// RFC 8555 §8.2 — TLS-ALPN-01 is not implemented: it requires terminating raw
// TLS on port 443, which a Worker cannot do.

import { b64uEncode } from "./jws.js";

const UA = "puella-ca/1.0 (+https://acme.magi-reco.com)";
const TIMEOUT = 10_000;

const get = (url, headers) =>
  fetch(url, { headers: { "user-agent": UA, ...headers }, signal: AbortSignal.timeout(TIMEOUT) });

// §8.3 — returns null on success, or a failure reason.
export async function validateHttp01(identifier, token, keyAuthorization) {
  const url = `http://${identifier}/.well-known/acme-challenge/${token}`;
  try {
    const res = await get(url, {});
    if (!res.ok)
      return `Fetching ${url} returned HTTP ${res.status}`;
    if ((await res.text()).trim() !== keyAuthorization)
      return `Key authorization mismatch at ${url}`;
    return null;
  } catch (e) {
    return `Could not fetch ${url}: ${e.message}`;
  }
}

// §8.4 — Workers cannot make raw UDP DNS queries, so the TXT record is resolved
// over DNS-over-HTTPS.
export async function validateDns01(identifier, keyAuthorization) {
  const expected = b64uEncode(
    await crypto.subtle.digest("SHA-256", new TextEncoder().encode(keyAuthorization)),
  );
  const name = `_acme-challenge.${identifier}`;
  const url = `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=TXT`;

  try {
    const res = await get(url, { accept: "application/dns-json" });
    if (!res.ok)
      return `DNS lookup for ${name} returned HTTP ${res.status}`;

    const answers = ((await res.json()).Answer ?? [])
      .filter(({ type }) => type === 16)
      .map(({ data }) => String(data).replace(/^"|"$/g, "").replace(/"\s*"/g, ""));

    if (!answers.length)
      return `No TXT record found at ${name}`;
    if (!answers.includes(expected))
      return `TXT record at ${name} does not contain the expected value`;
    return null;
  } catch (e) {
    return `DNS lookup for ${name} failed: ${e.message}`;
  }
}
