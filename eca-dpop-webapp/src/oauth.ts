/**
 * The OAuth 2.0 web server flow (authorization code + PKCE), kept as small as possible and
 * deliberately DPoP-agnostic. DPoP enters in exactly two places, both supplied by the caller:
 *   - extra authorize parameters (dpop_jkt)
 *   - the Transport used for token requests (a DPoP-aware one adds the proof header)
 */
import { createHash, randomBytes } from "node:crypto";
import type { Transport } from "./http.js";

export interface OAuthConfig {
  loginUrl: string;
  clientId: string;
  clientSecret?: string;
  redirectUri: string;
  scope: string;
}

export interface TokenResponse {
  access_token: string;
  refresh_token?: string;
  instance_url: string;
  token_type: string;
  scope?: string;
}

/** RFC 7636: a high-entropy verifier and its S256 challenge. */
export function createPkce() {
  const verifier = randomBytes(48).toString("base64url");
  return { verifier, challenge: createHash("sha256").update(verifier).digest("base64url") };
}

/** Step 1: where to send the browser. */
export function buildAuthorizeUrl(cfg: OAuthConfig, extra: Record<string, string> = {}) {
  const pkce = createPkce();
  const state = randomBytes(16).toString("base64url");
  const p = new URLSearchParams({
    response_type: "code",
    client_id: cfg.clientId,
    redirect_uri: cfg.redirectUri,
    scope: cfg.scope,
    state,
    code_challenge: pkce.challenge,
    code_challenge_method: "S256",
    ...extra,
  });
  return { url: `${cfg.loginUrl}/services/oauth2/authorize?${p}`, verifier: pkce.verifier, state };
}

const FORM = { "Content-Type": "application/x-www-form-urlencoded", Accept: "application/json" };

async function tokenRequest(send: Transport, cfg: OAuthConfig, title: string, params: Record<string, string>) {
  const body = new URLSearchParams({ ...params, client_id: cfg.clientId });
  if (cfg.clientSecret) body.set("client_secret", cfg.clientSecret);
  const res = await send(title, "POST", `${cfg.loginUrl}/services/oauth2/token`, { headers: FORM, body: body.toString() });
  let json: Partial<TokenResponse> = {};
  try {
    json = JSON.parse(res.text);
  } catch {
    /* error body, already logged */
  }
  return res.status === 200 && json.access_token ? (json as TokenResponse) : null;
}

/** Step 2: trade the code for tokens. */
export const exchangeCode = (send: Transport, cfg: OAuthConfig, code: string, verifier: string) =>
  tokenRequest(send, cfg, "2. Token request (authorization_code)", {
    grant_type: "authorization_code",
    code,
    redirect_uri: cfg.redirectUri,
    code_verifier: verifier,
  });

/** Step 4: refresh. With rotation the response carries a new refresh token. */
export const refreshTokens = (send: Transport, cfg: OAuthConfig, refreshToken: string, title: string) =>
  tokenRequest(send, cfg, title, { grant_type: "refresh_token", refresh_token: refreshToken });
