import { createHash, generateKeyPairSync, randomUUID, sign, type KeyObject } from "node:crypto";

/** RFC 9449 (DPoP) with ES256, using only node:crypto. */

export interface DpopKey {
  privateKey: KeyObject;
  jwk: { kty: string; crv: string; x: string; y: string };
  /** RFC 7638 JWK thumbprint. Sent as dpop_jkt on the authorize request. */
  thumbprint: string;
}

const b64u = (v: Buffer | string) => Buffer.from(v).toString("base64url");

export function generateDpopKey(): DpopKey {
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const j = publicKey.export({ format: "jwk" });
  const jwk = { kty: j.kty!, crv: j.crv!, x: j.x!, y: j.y! };
  // Required members in lexicographic order, no whitespace (RFC 7638).
  const canonical = JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y });
  const thumbprint = createHash("sha256").update(canonical).digest("base64url");
  return { privateKey, jwk, thumbprint };
}

/** htu is the target URI without query and fragment. */
export function htu(url: string): string {
  const u = new URL(url);
  u.search = "";
  u.hash = "";
  return u.toString();
}

export interface ProofInput {
  method: string;
  url: string;
  /** Set when calling a resource server: binds the proof to the access token (ath claim). */
  accessToken?: string;
  /** Server-issued nonce, if Salesforce has asked for one. */
  nonce?: string;
}

export function createProof(key: DpopKey, input: ProofInput): string {
  const header = { typ: "dpop+jwt", alg: "ES256", jwk: key.jwk };
  const payload: Record<string, unknown> = {
    jti: randomUUID(),
    htm: input.method.toUpperCase(),
    htu: htu(input.url),
    iat: Math.floor(Date.now() / 1000),
  };
  if (input.nonce) payload.nonce = input.nonce;
  if (input.accessToken) {
    payload.ath = createHash("sha256").update(input.accessToken).digest("base64url");
  }
  const signingInput = `${b64u(JSON.stringify(header))}.${b64u(JSON.stringify(payload))}`;
  // ieee-p1363 gives the raw r||s signature JWS expects, not DER.
  const signature = sign("sha256", Buffer.from(signingInput), {
    key: key.privateKey,
    dsaEncoding: "ieee-p1363",
  });
  return `${signingInput}.${b64u(signature)}`;
}

export function decodeJwt(jwt: string): { header: unknown; payload: unknown } | null {
  const parts = jwt.split(".");
  if (parts.length !== 3) return null;
  try {
    return {
      header: JSON.parse(Buffer.from(parts[0], "base64url").toString()),
      payload: JSON.parse(Buffer.from(parts[1], "base64url").toString()),
    };
  } catch {
    return null;
  }
}
