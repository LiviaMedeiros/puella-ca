// ACME (RFC 8555) certificate authority on Cloudflare Workers.
//
// Section references point at RFC 8555 unless stated otherwise. Every response
// carries a fresh Replay-Nonce (§6.5), including errors.

import { AcmeState, randomId } from "./state.js";
import { verifyJws, JwsError, b64uDecode, b64uEncode, thumbprint } from "./jws.js";
import { parseCsr, buildCertificate, loadCaKey, name, toPem } from "./x509.js";
import { validateHttp01, validateDns01 } from "./validate.js";
import landingHtml from "./landing.html";

export { AcmeState };

const CERT_LIFETIME_DAYS = 50;
const ORDER_LIFETIME_DAYS = 7;
const MAX_IDENTIFIERS = 50;

// §7.1.1 — the directory advertises every endpoint URL and the spec
const PATHS = {
  contract: "contract",
  newNonce: "new-nonce",
  newAccount: "new-account",
  newOrder: "new-order",
  revokeCert: "revoke-cert",
  account: "account",
  authz: "authz",
  chall: "chall",
  finalize: "finalize",
  order: "order",
  cert: "cert",
  STATIC: {
    caPem: "ca.pem",
    terms: "terms.txt",
  },
};

// §6.7 — error type to HTTP status. Everything else is 400.
const STATUS = { serverInternal: 500, userActionRequired: 403 };

const now = () => Temporal.Now.instant().epochMilliseconds;
const iso = (ms) => Temporal.Instant.fromEpochMilliseconds(ms).toString();

// The ML-DSA-87 private key JWK is ~10 kB, over the 5.1 kB text-binding limit,
// so it arrives as four secrets that are rejoined here.
const caKeyJson = ({ CA_KEY_JWK_1, CA_KEY_JWK_2, CA_KEY_JWK_3, CA_KEY_JWK_4 }) =>
  [CA_KEY_JWK_1, CA_KEY_JWK_2, CA_KEY_JWK_3, CA_KEY_JWK_4].filter(Boolean).join("");

// Importing a ~10 kB JWK costs real CPU against the 10 ms budget, and the key
// only changes when the secret does. Cache it per isolate.
let caKey;
const getCaKey = async (env) => (caKey ??= await loadCaKey(caKeyJson(env), env.CA_ALG));

// ------------------------------------------------------------- responses

// §6.5 — Replay-Nonce on every response.
// §7.1.1 — Link rel="index" points at the directory.
async function respond(ctx, body, status = 200, headers = {}) {
  return new Response(body === null ? null : JSON.stringify(body), {
    status,
    headers: {
      "content-type": "application/json",
      "replay-nonce": await ctx.stub.newNonce(),
      "cache-control": "no-store",
      link: `<${ctx.base}/${PATHS.contract}>;rel="index"`,
      ...headers,
    },
  });
}

// §6.7 — error responses use application/problem+json with a
// urn:ietf:params:acme:error:* type.
async function problem(ctx, type, detail, status = 400) {
  return new Response(JSON.stringify({ type: `urn:ietf:params:acme:error:${type}`, detail, status }), {
    status,
    headers: {
      "content-type": "application/problem+json",
      "replay-nonce": await ctx.stub.newNonce(),
      "cache-control": "no-store",
    },
  });
}

// ------------------------------------------------------------ JWS layer

// §6.2 — request authentication.
async function authenticate(ctx, url, mode) {
  const { "content-type": contentType = "" } = Object.fromEntries(ctx.request.headers);
  if (!contentType.startsWith("application/jose+json"))
    throw new JwsError("malformed", "Content-Type must be application/jose+json");

  const jws = await verifyJws(await ctx.request.text(), url, async (kid) => {
    const account = await ctx.stub.getAccount(kid.split("/").pop() || "");
    return account && { jwk: JSON.parse(account.jwk), thumbprint: account.thumbprint };
  });

  // §6.2 — jwk is only permitted where the account is not yet known.
  if (mode === "jwk" && !jws.jwk)
    throw new JwsError("malformed", "This endpoint requires a jwk");
  if (mode === "kid" && !jws.kid)
    throw new JwsError("malformed", "This endpoint requires a kid");

  // §6.5 — consume only after the signature verifies, so garbage does not burn
  // nonces.
  if (!(await ctx.stub.consumeNonce(jws.header.nonce)))
    throw new JwsError("badNonce", "Nonce is unknown or already used");

  const account = jws.kid && (await ctx.stub.getAccount(jws.kid.split("/").pop() || ""));
  if (jws.kid && !account)
    throw new JwsError("accountDoesNotExist", "Unknown account");

  return { jws, account };
}

// -------------------------------------------------- EAB (§7.3.4)

async function checkEab(ctx, eab, accountJwk, url) {
  const keys = JSON.parse(ctx.env.EAB_KEYS || "{}");
  // §7.3.4 — external account binding is OPTIONAL. With no credentials
  // configured the CA accepts open registration, and the directory reports
  // externalAccountRequired: false so clients know not to send one.
  if (!Object.keys(keys).length) return null;
  if (!eab)
    return { type: "externalAccountRequired", detail: "This CA requires an external account binding" };

  const { protected: protectedB64, payload: payloadB64, signature } = eab;
  let prot;
  try {
    prot = JSON.parse(new TextDecoder().decode(b64uDecode(protectedB64)));
  } catch {
    return { type: "malformed", detail: "EAB protected header is not valid JSON" };
  }

  const { alg, kid, url: eabUrl } = prot;
  if (alg !== "HS256")
    return { type: "malformed", detail: "EAB must be signed with HS256" };
  if (eabUrl !== url)
    return { type: "malformed", detail: "EAB url header does not match" };

  // hasOwn, not a bare lookup: "__proto__" would otherwise resolve to
  // Object.prototype and pass the truthiness check.
  const secret = Object.hasOwn(keys, kid) ? keys[kid] : null;
  if (!secret)
    return { type: "unauthorized", detail: "Unknown EAB key identifier" };

  const verified = await crypto.subtle
    .verify(
      "HMAC",
      await crypto.subtle.importKey(
        "raw",
        b64uDecode(secret),
        { name: "HMAC", hash: "SHA-256" },
        false,
        ["verify"],
      ),
      b64uDecode(signature),
      new TextEncoder().encode(`${protectedB64}.${payloadB64}`),
    )
    .catch(() => false);
  if (!verified)
    return { type: "unauthorized", detail: "EAB signature is invalid" };

  // The EAB payload must be the account key, or the binding proves nothing.
  let inner;
  try {
    inner = JSON.parse(new TextDecoder().decode(b64uDecode(payloadB64)));
  } catch {
    return { type: "malformed", detail: "EAB payload is not valid JSON" };
  }
  if ((await thumbprint(inner)) !== (await thumbprint(accountJwk)))
    return { type: "malformed", detail: "EAB payload must be the account key" };

  return null;
}

// ------------------------------------------------------------- resources

// §7.1.2 — account object. `orders` is required, not optional.
const accountObject = (ctx, { id, status, contact }) => ({
  status,
  contact: JSON.parse(contact),
  orders: `${ctx.base}/${PATHS.account}/${id}/orders`,
});

// §7.1.5 — challenge object.
const challengeObject = (ctx, { type, id, status, token, error }) => ({
  type,
  url: `${ctx.base}/${PATHS.chall}/${id}`,
  status,
  token,
  ...(error && { error: JSON.parse(error) }),
});

// §7.1.4 — authorization object.
async function authzObject(ctx, { id, status, expires_at, identifier, wildcard }) {
  return {
    status,
    expires: iso(expires_at),
    identifier: { type: "dns", value: identifier },
    challenges: (await ctx.stub.listChallenges(id)).map((c) => challengeObject(ctx, c)),
    ...(wildcard && { wildcard: true }),
  };
}

// §7.1.3 — order object.
const orderObject = (ctx, { id, status, expires_at, identifiers, authz_ids, cert_id }) => ({
  status,
  expires: iso(expires_at),
  identifiers: JSON.parse(identifiers),
  authorizations: JSON.parse(authz_ids).map((a) => `${ctx.base}/${PATHS.authz}/${a}`),
  finalize: `${ctx.base}/${PATHS.finalize}/${id}`,
  ...(cert_id && { certificate: `${ctx.base}/${PATHS.cert}/${cert_id}` }),
});

// -------------------------------------------------------------- handlers

// §7.1.1 — directory object.
const directory = (ctx) => ({
  newNonce: `${ctx.base}/${PATHS.newNonce}`,
  newAccount: `${ctx.base}/${PATHS.newAccount}`,
  newOrder: `${ctx.base}/${PATHS.newOrder}`,
  revokeCert: `${ctx.base}/${PATHS.revokeCert}`,
  meta: {
    termsOfService: ctx.env.TERMS_URL,
    website: ctx.env.CA_CERT_URL,
    caaIdentities: [new URL(ctx.base).hostname],
    // §7.3.4
    externalAccountRequired: Object.keys(JSON.parse(ctx.env.EAB_KEYS || "{}")).length > 0,
  },
});

// §7.2 — newNonce. HEAD and GET both return 200 with a Replay-Nonce.
const newNonce = async (ctx) =>
  new Response(null, {
    status: 200,
    headers: {
      "replay-nonce": await ctx.stub.newNonce(),
      "cache-control": "no-store",
      link: `<${ctx.base}/${PATHS.contract}>;rel="index"`,
    },
  });

// §7.3 — newAccount.
async function newAccount(ctx) {
  const url = `${ctx.base}/${PATHS.newAccount}`;
  const { jws } = await authenticate(ctx, url, "jwk");
  const { jwk } = jws;
  // A default only covers undefined, and an empty payload parses to null.
  const payload = jws.payload ?? {};
  const tp = await thumbprint(jwk);

  // §7.3.1 — an existing account for the same key returns 200, not a new account.
  const existing = await ctx.stub.getAccountByThumbprint(tp);
  if (existing)
    return respond(ctx, accountObject(ctx, existing), 200, {
      location: `${ctx.base}/${PATHS.account}/${existing.id}`,
    });
  if (payload.onlyReturnExisting)
    throw new JwsError("accountDoesNotExist", "No account exists for this key");

  // §7.3.3 — if the directory advertises terms of service, a new account MUST
  // agree to them before it is created.
  if (ctx.env.TERMS_URL && payload.termsOfServiceAgreed !== true)
    throw new JwsError(
      "userActionRequired",
      `You must agree to the terms of service: ${ctx.env.TERMS_URL}`,
    );

  // §7.3.4 — external account binding.
  const { type, detail } = (await checkEab(ctx, payload.externalAccountBinding, jwk, url)) ?? {};
  if (type)
    throw new JwsError(type, detail);

  const account = await ctx.stub.createAccount({
    id: randomId(),
    jwk: JSON.stringify(jwk),
    thumbprint: tp,
    contact: JSON.stringify(payload.contact ?? []),
    status: "valid",
  });

  return respond(ctx, accountObject(ctx, account), 201, {
    location: `${ctx.base}/${PATHS.account}/${account.id}`,
  });
}

// §7.1.3 — identifier validation. Only dns identifiers are supported.
const isValidDnsName = (v) => {
  if (typeof v !== "string" || !v.length || v.length > 253) return false;
  const bare = v.startsWith("*.") ? v.slice(2) : v;
  return !!bare && /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/i.test(bare);
};

// §7.4 — newOrder.
async function newOrder(ctx) {
  const { jws, account } = await authenticate(ctx, `${ctx.base}/${PATHS.newOrder}`, "kid");
  const { identifiers } = jws.payload ?? {};

  if (!Array.isArray(identifiers) || !identifiers.length)
    throw new JwsError("malformed", "identifiers is required");
  if (identifiers.length > MAX_IDENTIFIERS)
    throw new JwsError("malformed", `At most ${MAX_IDENTIFIERS} identifiers per order`);
  for (const { type, value } of identifiers) {
    if (type !== "dns")
      throw new JwsError("unsupportedIdentifier", "Only dns identifiers are supported");
    if (!isValidDnsName(value))
      throw new JwsError("rejectedIdentifier", `Invalid identifier: ${value}`);
  }

  const id = randomId();
  const expires_at = now() + ORDER_LIFETIME_DAYS * 86_400_000;
  const authzIds = [];

  for (const { value } of identifiers) {
    const wildcard = value.startsWith("*.");
    const authzId = randomId();

    // §7.1.4 — a wildcard authorization carries the base domain plus the flag.
    await ctx.stub.createAuthz({
      id: authzId,
      order_id: id,
      account_id: account.id,
      identifier: wildcard ? value.slice(2) : value,
      wildcard: wildcard ? 1 : 0,
      status: "pending",
      expires_at,
    });

    // §8.3 — http-01 cannot validate a wildcard; §8.4 dns-01 is the only option.
    for (const challengeType of wildcard ? ["dns-01"] : ["http-01", "dns-01"]) {
      await ctx.stub.createChallenge({
        id: randomId(),
        authz_id: authzId,
        type: challengeType,
        token: randomId(),
        status: "pending",
      });
    }
    authzIds.push(authzId);
  }

  const order = await ctx.stub.createOrder({
    id,
    account_id: account.id,
    status: "pending",
    identifiers: JSON.stringify(identifiers),
    authz_ids: JSON.stringify(authzIds),
    cert_id: null,
    expires_at,
  });

  return respond(ctx, orderObject(ctx, order), 201, { location: `${ctx.base}/${PATHS.order}/${id}` });
}

// §7.5 — authorization resource, fetched with POST-as-GET (§6.3).
async function handleAuthz(ctx, id) {
  const { jws, account } = await authenticate(ctx, `${ctx.base}/${PATHS.authz}/${id}`, "kid");
  if (jws.payloadRaw)
    throw new JwsError("malformed", "Authorization must be fetched with POST-as-GET");

  const authz = await ctx.stub.getAuthz(id);
  if (authz?.account_id !== account.id)
    throw new JwsError("unauthorized", "No such authorization");
  return respond(ctx, await authzObject(ctx, authz));
}

// §7.1.2.1 — order list for an account, fetched with POST-as-GET.
async function handleOrders(ctx, id) {
  const { jws, account } = await authenticate(ctx, `${ctx.base}/${PATHS.account}/${id}/orders`, "kid");
  if (jws.payloadRaw)
    throw new JwsError("malformed", "Order list must be fetched with POST-as-GET");
  if (account.id !== id)
    throw new JwsError("unauthorized", "No such account");

  const orders = await ctx.stub.listOrdersForAccount(id);
  return respond(ctx, { orders: orders.map(({ id: oid }) => `${ctx.base}/${PATHS.order}/${oid}`) });
}

// §7.5.1 — challenge resource. A POST here tells the server to validate.
async function handleChallenge(ctx, id) {
  const { account } = await authenticate(ctx, `${ctx.base}/${PATHS.chall}/${id}`, "kid");

  const challenge = await ctx.stub.getChallenge(id);
  const authz = challenge && (await ctx.stub.getAuthz(challenge.authz_id));
  if (authz?.account_id !== account.id)
    throw new JwsError("unauthorized", "No such challenge");

  if (challenge.status === "valid" || authz.status === "valid")
    return respond(ctx, challengeObject(ctx, challenge));

  await ctx.stub.setChallengeStatus(id, "processing");

  // §8.1 — key authorization.
  const keyAuthorization = `${challenge.token}.${account.thumbprint}`;
  const failure =
    challenge.type === "http-01"
      ? await validateHttp01(authz.identifier, challenge.token, keyAuthorization)
      : challenge.type === "dns-01"
        ? await validateDns01(authz.identifier, keyAuthorization)
        : `Unsupported challenge type: ${challenge.type}`;

  if (failure) {
    await ctx.stub.setChallengeStatus(
      id,
      "invalid",
      JSON.stringify({ type: "urn:ietf:params:acme:error:unauthorized", detail: failure }),
    );
    await ctx.stub.setAuthzStatus(authz.id, "invalid");
    await ctx.stub.setOrderStatus(authz.order_id, "invalid");
    return respond(ctx, challengeObject(ctx, await ctx.stub.getChallenge(id)));
  }

  await ctx.stub.setChallengeStatus(id, "valid");
  await ctx.stub.setAuthzStatus(authz.id, "valid");

  // §7.1.3 — an order becomes "ready" once every authorization is valid.
  const order = await ctx.stub.getOrder(authz.order_id);
  const authzs = await ctx.stub.listAuthzForOrder(authz.order_id);
  if (order?.status === "pending" && authzs.every(({ status }) => status === "valid"))
    await ctx.stub.setOrderStatus(authz.order_id, "ready");

  return respond(ctx, challengeObject(ctx, await ctx.stub.getChallenge(id)), 200, {
    link: `<${ctx.base}/${PATHS.authz}/${authz.id}>;rel="up"`,
  });
}

const certIdFor = async (der) =>
  b64uEncode(await crypto.subtle.digest("SHA-256", der));

// §7.4 — finalize. The CSR's subjectAltName must match the order identifiers.
async function handleFinalize(ctx, id) {
  const { jws, account } = await authenticate(ctx, `${ctx.base}/${PATHS.finalize}/${id}`, "kid");

  const order = await ctx.stub.getOrder(id);
  if (order?.account_id !== account.id)
    throw new JwsError("malformed", "No such order");
  if (order.status === "valid")
    throw new JwsError("orderNotReady", "Order is already finalized");
  if (order.status !== "ready")
    throw new JwsError("orderNotReady", `Order is ${order.status}, not ready to finalize`);
  if (order.expires_at < now())
    throw new JwsError("orderNotReady", "Order has expired");

  const { csr: csrB64 } = jws.payload ?? {};
  if (typeof csrB64 !== "string")
    throw new JwsError("badCSR", "csr is required");

  let csr;
  try {
    csr = parseCsr(b64uDecode(csrB64));
  } catch (e) {
    throw new JwsError("badCSR", `Could not parse CSR: ${e.message}`);
  }

  // order.identifiers is the stored JSON array itself, not an object wrapping it.
  const identifiers = JSON.parse(order.identifiers);
  const wanted = identifiers.map(({ value }) => value.toLowerCase()).sort();
  const got = csr.sans.map((s) => s.toLowerCase()).sort();
  if (wanted.length !== got.length || wanted.some((v, i) => v !== got[i]))
    throw new JwsError("badCSR", "CSR subjectAltName does not match the order identifiers");

  const { alg, key, keyId } = await getCaKey(ctx.env);
  const issuedAt = now();

  const der = await buildCertificate({
    alg,
    caKey: key,
    caKeyId: keyId,
    serial: crypto.getRandomValues(new Uint8Array(16)),
    spki: csr.spki,
    issuer: name(ctx.env.CA_NAME, ctx.env.CA_ORG),
    subject: name(identifiers[0].value.slice(0, 64), ctx.env.CA_ORG),
    sans: csr.sans,
    notBefore: issuedAt - 60_000,
    notAfter: issuedAt + CERT_LIFETIME_DAYS * 86_400_000,
    caIssuerUrl: ctx.env.CA_CERT_URL,
  });

  const certId = await certIdFor(der);
  if (!(await ctx.stub.getCert(certId)))
    await ctx.stub.createCert(certId, order.id, toPem(der));
  await ctx.stub.setOrderCert(order.id, certId);

  return respond(ctx, orderObject(ctx, await ctx.stub.getOrder(order.id)), 200, {
    location: `${ctx.base}/${PATHS.order}/${order.id}`,
  });
}

// §7.4 — order resource, fetched with POST-as-GET.
async function handleOrder(ctx, id) {
  const { jws, account } = await authenticate(ctx, `${ctx.base}/${PATHS.order}/${id}`, "kid");
  if (jws.payloadRaw)
    throw new JwsError("malformed", "Order must be fetched with POST-as-GET");

  const order = await ctx.stub.getOrder(id);
  if (order?.account_id !== account.id)
    throw new JwsError("unauthorized", "No such order");
  return respond(ctx, orderObject(ctx, order));
}

// §7.4.2 — certificate download, POST-as-GET, PEM chain.
async function handleCert(ctx, id) {
  const { jws, account } = await authenticate(ctx, `${ctx.base}/${PATHS.cert}/${id}`, "kid");
  if (jws.payloadRaw)
    throw new JwsError("malformed", "Certificate must be fetched with POST-as-GET");

  const cert = await ctx.stub.getCert(id);
  const order = cert && (await ctx.stub.getOrder(cert.order_id));
  if (order?.account_id !== account.id)
    throw new JwsError("unauthorized", "No such certificate");

  return new Response(cert.pem, {
    status: 200,
    headers: {
      "content-type": "application/pem-certificate-chain",
      "replay-nonce": await ctx.stub.newNonce(),
      "cache-control": "no-store",
      link: `<${ctx.base}/${PATHS.contract}>;rel="index"`,
    },
  });
}

// §7.6 — revokeCert. Only revocation signed by the issuing account is accepted;
// revocation signed with the certificate's own key is not implemented.
async function revokeCert(ctx) {
  const { jws, account } = await authenticate(ctx, `${ctx.base}/${PATHS.revokeCert}`, "either");

  const { certificate } = jws.payload ?? {};
  if (typeof certificate !== "string")
    throw new JwsError("malformed", "certificate is required");

  const certId = await certIdFor(b64uDecode(certificate));
  const cert = await ctx.stub.getCert(certId);
  if (!cert)
    throw new JwsError("malformed", "Unknown certificate");

  if (!account)
    throw new JwsError("unauthorized", "Revocation must be signed by the issuing account");
  const order = await ctx.stub.getOrder(cert.order_id);
  if (order?.account_id !== account.id)
    throw new JwsError("unauthorized", "Certificate was not issued to this account");
  if (!(await ctx.stub.revokeCert(certId)))
    throw new JwsError("alreadyRevoked", "Certificate is already revoked");

  return respond(ctx, null, 200);
}

// ---------------------------------------------------------------- router

const ROUTES = {
  [PATHS.newAccount]: newAccount, // §7.3
  [PATHS.newOrder]: newOrder, // §7.4
  [PATHS.revokeCert]: revokeCert, // §7.6
};

const RESOURCES = {
  authz: handleAuthz, // §7.5
  chall: handleChallenge, // §7.5.1
  finalize: handleFinalize, // §7.4
  order: handleOrder, // §7.4
  cert: handleCert, // §7.4.2
};

const landing = (ctx) => {
  const vars = {
    BASE: ctx.base,
    CA_NAME: ctx.env.CA_NAME,
    ORG: ctx.env.CA_ORG,
    ALG: ctx.env.CA_ALG,
    VALIDITY: `${CERT_LIFETIME_DAYS} days`,
    DIRECTORY: `${ctx.base}/${PATHS.contract}`,
    CA_PEM: `${ctx.base}/${PATHS.STATIC.caPem}`,
    TERMS: `${ctx.base}/${PATHS.STATIC.terms}`,
  };

  return new Response(
    landingHtml.replace(/\{\{(\w+)\}\}/g, (_, key) => vars[key] ?? ""),
    {
      headers: {
        "content-type": "text/html; charset=utf-8",
        "cache-control": "public, max-age=300",
      },
    },
  );
};

async function route(ctx, path) {
  const { request } = ctx;

  if (request.method === "GET") {
    if (path === PATHS.contract)
      return await respond(ctx, directory(ctx)); // §7.1.1
    if (path === "")
      return landing(ctx);
    // /ca.pem and /terms.txt are static assets served before the Worker runs.
    if (Object.values(PATHS.STATIC).includes(path))
      return new Response(`public/${path} was not deployed as a static asset.\n`, {
        status: 500,
        headers: { "content-type": "text/plain; charset=utf-8" },
      });
  }

  // §7.2
  if (path === PATHS.newNonce && (request.method === "GET" || request.method === "HEAD"))
    return await newNonce(ctx);

  if (request.method === "POST") {
    if (ROUTES[path])
      return await ROUTES[path](ctx);

    const accountOrders = path.match(new RegExp(`^${PATHS.account}/([A-Za-z0-9_-]+)/orders$`));
    if (accountOrders)
      return await handleOrders(ctx, accountOrders[1]);

    const [, resource, id] = path.match(/^([a-z]+)\/([A-Za-z0-9_-]+)$/) ?? [];
    if (Object.hasOwn(RESOURCES, resource))
      return await RESOURCES[resource](ctx, id);
  }

  return await problem(ctx, "malformed", `No such resource: /${path}`, 404);
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname.replace(/^\/+|\/+$/g, "");
    const ctx = { env, stub: env.ACME_STATE.get(env.ACME_STATE.idFromName("ca")), base: url.origin, request };

    let res;
    try {
      res = await route(ctx, path);
    } catch (e) {
      if (e instanceof JwsError) {
        console.log(`acme ${request.method} ${path} ${e.type}: ${e.message}`);
        res = await problem(ctx, e.type, e.message, STATUS[e.type] ?? 400);
      } else {
        console.error("unhandled", e);
        res = await problem(ctx, "serverInternal", e.message ?? "Internal error", 500);
      }
    }
    console.log(`acme ${request.method} ${path} ${res.status}`);
    return res;
  },
};
