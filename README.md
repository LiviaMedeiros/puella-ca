# Puella Certificate Authority

An ACME (RFC 8555) certificate authority running entirely on Cloudflare Workers.
Issues certificates from a private root, signed with **ML-DSA-87** (FIPS 204,
NIST security category 5).

Not publicly trusted.

## Architecture

```
client ──HTTPS──> Worker (acme.magi-reco.com)
                     │
                     ├─ JWS verify (§6.2)              WebCrypto
                     ├─ RFC 8555 state machine
                     ├─ challenge validation (§8.3/§8.4) fetch / DoH
                     └─ X.509 build + ML-DSA-87 sign    hand-rolled DER
                            │
                            ▼
                  Durable Object "ca" (SQLite)
                  nonces · accounts · orders · authzs · certs
```

## Access control

Registration is **open by default**. Every ACME client registers an account
automatically on first use, so a user only has to point their client at the
directory URL — there is no signup step.

RFC 8555 §7.3.4 makes external account binding optional. The CA requires it only
when `EAB_KEYS` contains at least one credential; the directory reports
`meta.externalAccountRequired` accordingly.

| `EAB_KEYS` | Behaviour |
|---|---|
| `{}` (or unset) | Open registration. Any client can get certificates. |
| `{"sudachi":"<base64url>"}` | Registration requires a matching EAB credential. |

## Terms of service

The terms live in `public/terms.txt` and are served at
[`/terms.txt`](https://acme.magi-reco.com/terms.txt). The directory advertises
that URL as `meta.termsOfService` (§7.3.3), and `/new-account` rejects a
registration that does not carry `"termsOfServiceAgreed": true` with a
`403 userActionRequired`.

## Issuing a certificate

```bash
acme.sh --server https://acme.magi-reco.com/directory --issue -d example.com
# Or use ngx-acme, certbot, lego, etc.
# DNS-01 challenge and wildcard certificates are supported as well
```

Install [the root](https://acme.magi-reco.com/ca.pem) so the issued certificate
validates:

```bash
sudo cp ca.pem /usr/local/share/ca-certificates/puella-ca.crt
sudo update-ca-certificates
```

**Your ACME client must support ML-DSA-87 to verify the chain.** OpenSSL 3.5+
does; older OpenSSL, GnuTLS and most pre-2025 TLS stacks do not.

## Known limitations

- **No TLS-ALPN-01.** §8.2 requires terminating raw TLS on :443, which a Worker
  cannot do. HTTP-01 and DNS-01 are implemented.
- **Revocation by certificate key is not implemented.** §7.6 allows revocation
  signed either by the issuing account or by the certificate's own key; only the
  account path works here. That is the path every client uses by default.
- **No CRL or OCSP.** Revocation is recorded but not published.
- **DNS-01 uses DNS-over-HTTPS**, so resolution reflects what Cloudflare's
  resolver sees.
