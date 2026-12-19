import { bindings, defineConfig, exports } from "cf/config";
import * as entrypoint from "./src/index.js" with { type: "cf-worker" };

export default defineConfig({
  worker: {
    name: "puella-ca",
    entrypoint,
    compatibilityDate: "2026-12-18",
    // Required for ML-DSA-87 in WebCrypto.
    compatibilityFlags: ["webcrypto_modern_algorithms"],
    observability: { enabled: true },

    // Custom domain. If `cf deploy` rejects this field, add the domain from the
    // dashboard instead: Workers & Pages -> puella-ca -> Settings -> Domains & Routes.
    domains: ["acme.magi-reco.com"],

    // RFC 8555 state lives in one SQLite-backed Durable Object.
    exports: {
      AcmeState: exports.durableObject({ storage: "sqlite" }),
    },

    env: {
      ACME_STATE: bindings.durableObject({
        worker: "puella-ca",
        exportName: "AcmeState",
      }),
      // Must match the CA_NAME / CA_ORG used when running `npm run gen-ca`.
      // The Worker stamps these into every issued certificate as the issuer
      // name; if they differ from the root's subject, clients cannot build
      // the chain.
      // Signature algorithm the CA signs with. Must match the CA_ALG used when
      // running `npm run gen-ca`, and changing it requires a new CA key and a
      // new root. One of: ML-DSA-87, ML-DSA-65, ML-DSA-44, ES256, ES384,
      // Ed25519, RS256.
      CA_ALG: bindings.text("ML-DSA-87"),
      CA_NAME: bindings.text("Puella CA"),
      CA_ORG: bindings.text("PuellaCare"),
      CA_CERT_URL: bindings.text("https://acme.magi-reco.com/ca.pem"),
      // Advertised in the directory as meta.termsOfService (§7.3.3). Served
      // from public/terms.txt, so updating the terms is a file edit plus a
      // redeploy. Setting this to an empty string disables the requirement.
      TERMS_URL: bindings.text("https://acme.magi-reco.com/terms.txt"),

      // Supplied at deploy time via `cf deploy --secrets-file .env.secrets`.
      //
      // The ML-DSA-87 private key JWK is ~10 kB, over the 5.1 kB text-binding
      // limit, so gen-ca splits it across four secrets and the Worker rejoins
      // them.
      CA_KEY_JWK_1: bindings.secret(),
      CA_KEY_JWK_2: bindings.secret(),
      CA_KEY_JWK_3: bindings.secret(),
      CA_KEY_JWK_4: bindings.secret(),
      EAB_KEYS: bindings.secret(),

      // The root certificate is NOT a binding. It is a static asset at
      // public/ca.pem, served at /ca.pem. It is ~10 kB, also over the limit.
    },
  },
});
