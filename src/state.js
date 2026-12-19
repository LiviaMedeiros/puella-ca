// RFC 8555 state store: one SQLite-backed Durable Object.
//
// A Durable Object rather than KV because §6.5 requires nonces to be single-use,
// and KV is eventually consistent — a nonce could be replayed across colos. A
// single instance also serializes order/authz transitions.

import { DurableObject } from "cloudflare:workers";

const now = () => Temporal.Now.instant().epochMilliseconds;

const SCHEMA = [
  // §6.5 — Replay-Nonce values.
  `CREATE TABLE IF NOT EXISTS nonces (id TEXT PRIMARY KEY, created_at INTEGER NOT NULL)`,
  // §7.1.2 — Account objects.
  `CREATE TABLE IF NOT EXISTS accounts (
     id TEXT PRIMARY KEY, jwk TEXT NOT NULL, thumbprint TEXT NOT NULL UNIQUE,
     contact TEXT NOT NULL, status TEXT NOT NULL, created_at INTEGER NOT NULL)`,
  // §7.1.3 — Order objects.
  `CREATE TABLE IF NOT EXISTS orders (
     id TEXT PRIMARY KEY, account_id TEXT NOT NULL, status TEXT NOT NULL,
     identifiers TEXT NOT NULL, authz_ids TEXT NOT NULL, cert_id TEXT,
     expires_at INTEGER NOT NULL, created_at INTEGER NOT NULL)`,
  // §7.1.4 — Authorization objects.
  `CREATE TABLE IF NOT EXISTS authzs (
     id TEXT PRIMARY KEY, order_id TEXT NOT NULL, account_id TEXT NOT NULL,
     identifier TEXT NOT NULL, wildcard INTEGER NOT NULL DEFAULT 0,
     status TEXT NOT NULL, expires_at INTEGER NOT NULL)`,
  // §7.1.5 — Challenge objects.
  `CREATE TABLE IF NOT EXISTS challenges (
     id TEXT PRIMARY KEY, authz_id TEXT NOT NULL, type TEXT NOT NULL,
     token TEXT NOT NULL, status TEXT NOT NULL, error TEXT, validated_at INTEGER)`,
  // §7.4.2 — issued certificate chain.
  `CREATE TABLE IF NOT EXISTS certs (
     id TEXT PRIMARY KEY, order_id TEXT NOT NULL, pem TEXT NOT NULL,
     revoked INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL)`,
  `CREATE INDEX IF NOT EXISTS idx_authzs_order ON authzs(order_id)`,
  `CREATE INDEX IF NOT EXISTS idx_challenges_authz ON challenges(authz_id)`,
  `CREATE INDEX IF NOT EXISTS idx_orders_account ON orders(account_id)`,
];

export const randomId = () =>
  crypto.getRandomValues(new Uint8Array(16)).toBase64({
    alphabet: "base64url",
    omitPadding: true,
  });

export class AcmeState extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.sql = ctx.storage.sql;
    for (const stmt of SCHEMA)
      this.sql.exec(stmt);
  }

  // §6.5 — issue a fresh nonce.
  newNonce() {
    const id = randomId();
    this.sql.exec("INSERT INTO nonces (id, created_at) VALUES (?, ?)", id, now());
    // Opportunistic pruning keeps the table bounded without a cron trigger.
    if (Math.random() < 0.05) {
      this.sql.exec("DELETE FROM nonces WHERE created_at < ?", now() - 600_000);
    }
    return id;
  }

  // §6.5 — a nonce MUST NOT be accepted twice. DELETE ... RETURNING makes
  // consumption atomic.
  consumeNonce(id) {
    return this.sql.exec("DELETE FROM nonces WHERE id = ? RETURNING id", id).toArray().length > 0;
  }

  // §7.1.2
  createAccount(account) {
    const created_at = now();
    this.sql.exec(
      "INSERT INTO accounts (id, jwk, thumbprint, contact, status, created_at) VALUES (?,?,?,?,?,?)",
      account.id, account.jwk, account.thumbprint, account.contact, account.status, created_at,
    );
    return { ...account, created_at };
  }

  getAccount(id) {
    return this.sql.exec("SELECT * FROM accounts WHERE id = ?", id).toArray()[0] ?? null;
  }

  getAccountByThumbprint(thumbprint) {
    return this.sql.exec("SELECT * FROM accounts WHERE thumbprint = ?", thumbprint).toArray()[0] ?? null;
  }

  // §7.1.2.1 — order list for an account.
  listOrdersForAccount(accountId) {
    return this.sql.exec(
      "SELECT id FROM orders WHERE account_id = ? ORDER BY created_at DESC LIMIT 100",
      accountId,
    ).toArray();
  }

  // §7.1.3
  createOrder(order) {
    const created_at = now();
    this.sql.exec(
      "INSERT INTO orders (id, account_id, status, identifiers, authz_ids, cert_id, expires_at, created_at) VALUES (?,?,?,?,?,?,?,?)",
      order.id, order.account_id, order.status, order.identifiers,
      order.authz_ids, order.cert_id, order.expires_at, created_at,
    );
    return { ...order, created_at };
  }

  getOrder(id) {
    return this.sql.exec("SELECT * FROM orders WHERE id = ?", id).toArray()[0] ?? null;
  }

  setOrderStatus(id, status) {
    this.sql.exec("UPDATE orders SET status = ? WHERE id = ?", status, id);
  }

  setOrderCert(id, certId) {
    this.sql.exec("UPDATE orders SET cert_id = ?, status = 'valid' WHERE id = ?", certId, id);
  }

  // §7.1.4
  createAuthz(authz) {
    this.sql.exec(
      "INSERT INTO authzs (id, order_id, account_id, identifier, wildcard, status, expires_at) VALUES (?,?,?,?,?,?,?)",
      authz.id, authz.order_id, authz.account_id, authz.identifier,
      authz.wildcard, authz.status, authz.expires_at,
    );
  }

  getAuthz(id) {
    return this.sql.exec("SELECT * FROM authzs WHERE id = ?", id).toArray()[0] ?? null;
  }

  listAuthzForOrder(orderId) {
    return this.sql.exec("SELECT * FROM authzs WHERE order_id = ?", orderId).toArray();
  }

  setAuthzStatus(id, status) {
    this.sql.exec("UPDATE authzs SET status = ? WHERE id = ?", status, id);
  }

  // §7.1.5
  createChallenge(challenge) {
    this.sql.exec(
      "INSERT INTO challenges (id, authz_id, type, token, status) VALUES (?,?,?,?,?)",
      challenge.id, challenge.authz_id, challenge.type, challenge.token, challenge.status,
    );
  }

  getChallenge(id) {
    return this.sql.exec("SELECT * FROM challenges WHERE id = ?", id).toArray()[0] ?? null;
  }

  listChallenges(authzId) {
    return this.sql.exec("SELECT * FROM challenges WHERE authz_id = ?", authzId).toArray();
  }

  setChallengeStatus(id, status, error = null) {
    this.sql.exec(
      "UPDATE challenges SET status = ?, error = ?, validated_at = ? WHERE id = ?",
      status, error, status === "valid" ? now() : null, id,
    );
  }

  // §7.4.2
  createCert(id, orderId, pem) {
    this.sql.exec(
      "INSERT INTO certs (id, order_id, pem, revoked, created_at) VALUES (?,?,?,0,?)",
      id, orderId, pem, now(),
    );
  }

  getCert(id) {
    return this.sql.exec("SELECT * FROM certs WHERE id = ?", id).toArray()[0] ?? null;
  }

  // §7.6
  revokeCert(id) {
    return (
      this.sql
        .exec("UPDATE certs SET revoked = 1 WHERE id = ? AND revoked = 0 RETURNING id", id)
        .toArray().length > 0
    );
  }
}
