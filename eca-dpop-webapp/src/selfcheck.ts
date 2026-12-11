// Verifies our DPoP proofs offline: signature, thumbprint and claims. No Salesforce needed.
import { createHash, createPublicKey, verify } from "node:crypto";
import { createProof, decodeJwt, generateDpopKey } from "./dpop.js";

const key = generateDpopKey();
const token = "example-access-token";
const proof = createProof(key, { method: "get", url: "https://x.my.salesforce.com/services/data/v63.0/query?q=1#f", accessToken: token, nonce: "n1" });
const [h, p, s] = proof.split(".");
const d = decodeJwt(proof)!;
const pub = createPublicKey({ key: key.jwk, format: "jwk" });
const ok = verify("sha256", Buffer.from(`${h}.${p}`), { key: pub, dsaEncoding: "ieee-p1363" }, Buffer.from(s, "base64url"));
const pl = d.payload as Record<string, string>;
const checks: [string, boolean][] = [
  ["signature verifies against embedded jwk", ok],
  ["typ is dpop+jwt", (d.header as { typ: string }).typ === "dpop+jwt"],
  ["htm upper-cased", pl.htm === "GET"],
  ["htu has no query or fragment", pl.htu === "https://x.my.salesforce.com/services/data/v63.0/query"],
  ["ath = sha256(access token)", pl.ath === createHash("sha256").update(token).digest("base64url")],
  ["nonce carried", pl.nonce === "n1"],
  ["thumbprint is 43 chars base64url", /^[A-Za-z0-9_-]{43}$/.test(key.thumbprint)],
];
for (const [n, v] of checks) console.log(`${v ? "ok  " : "FAIL"} ${n}`);
process.exit(checks.every(([, v]) => v) ? 0 : 1);
