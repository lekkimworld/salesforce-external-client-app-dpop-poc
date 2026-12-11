/** Wiring: session state plus the steps the server routes call. OAuth lives in oauth.ts, DPoP in dpop-client.ts. */
import { config } from "./config.js";
import { DpopClient } from "./dpop-client.js";
import { loggedFetch, type Transport } from "./http.js";
import { note } from "./log.js";
import { buildAuthorizeUrl, exchangeCode, refreshTokens, type OAuthConfig, type TokenResponse } from "./oauth.js";

const oauthCfg: OAuthConfig = {
  loginUrl: config.loginUrl,
  clientId: config.clientId,
  clientSecret: config.clientSecret || undefined,
  redirectUri: config.redirectUri,
  scope: config.scope,
};

export const dpop = new DpopClient();
/** The only place the two parts meet: which transport the OAuth code sends token requests through. */
const tokenTransport = (): Transport => (config.useDpop ? dpop.transport : loggedFetch);

export interface Tokens extends TokenResponse {
  issuedAt: string;
}
export const session: { verifier?: string; state?: string; tokens?: Tokens; previousRefreshToken?: string } = {};

export function reset(): void {
  dpop.reset();
  for (const k of Object.keys(session)) delete (session as Record<string, unknown>)[k];
}

export function login(): string {
  dpop.reset(); // new login, new key: the code gets bound to it
  const a = buildAuthorizeUrl(oauthCfg, config.useDpop ? { dpop_jkt: dpop.key.thumbprint } : {});
  session.verifier = a.verifier;
  session.state = a.state;
  note(
    "1. Authorize redirect",
    "Browser goes to the authorize endpoint with a PKCE code_challenge" +
      (config.useDpop ? ` and dpop_jkt=${dpop.key.thumbprint} (thumbprint of this session's DPoP public key).` : "."),
  );
  return a.url;
}

function keep(t: TokenResponse, previous?: Tokens): void {
  if (previous?.refresh_token) session.previousRefreshToken = previous.refresh_token;
  session.tokens = {
    ...t,
    refresh_token: t.refresh_token ?? previous?.refresh_token, // no rotation: keep the old one
    issuedAt: new Date().toISOString(),
  };
}

export async function callback(code: string, state: string | null): Promise<void> {
  if (!session.state || state !== session.state) return note("2. Callback", "State mismatch: ignored (CSRF protection).");
  const t = await exchangeCode(tokenTransport(), oauthCfg, code, session.verifier ?? "");
  session.verifier = undefined; // single use
  if (t) {
    keep(t);
    note("2. Result", `token_type=${t.token_type}, refresh token ${t.refresh_token ? "issued" : "NOT issued"}.`);
  }
}

export async function refresh(useOld: boolean): Promise<void> {
  const t = session.tokens;
  const rt = useOld ? session.previousRefreshToken : t?.refresh_token;
  const title = useOld ? "4b. Replay of the previous (rotated-out) refresh token" : "4. Refresh token request";
  if (!t || !rt) return note(title, useOld ? "No previous refresh token yet: refresh once first." : "Not logged in or no refresh token.");
  const n = await refreshTokens(tokenTransport(), oauthCfg, rt, title);
  if (n) {
    const rotated = !!n.refresh_token && n.refresh_token !== rt;
    keep(n, t);
    note("4. Result", rotated ? "Rotation: new refresh token issued, the old one is spent." : "No new refresh token returned: rotation is not active for this app.");
  }
}

export type ApiMode = "proper" | "bearer" | "dpop-no-proof" | "bearer-with-proof";

/**
 * A REST call with the access token. "proper" is the correct DPoP call. The others use the token
 * without a valid DPoP binding, to see what Salesforce does with each:
 *   bearer             Authorization: Bearer, no proof        (what a thief with only the token can do)
 *   dpop-no-proof      Authorization: DPoP, no proof header   (right scheme, nothing proving key possession)
 *   bearer-with-proof  Authorization: Bearer plus a valid proof (right proof, wrong scheme)
 */
export async function callApi(mode: ApiMode): Promise<void> {
  const t = session.tokens;
  if (!t) return note("3. API call", "Not logged in.");
  const q = encodeURIComponent("SELECT Id, Name FROM Organization LIMIT 1");
  const url = `${t.instance_url}/services/data/${config.apiVersion}/query?q=${q}`;
  const accept = { Accept: "application/json" };
  if (mode === "bearer") {
    await loggedFetch("3b. Same token as Bearer, no proof (expected to fail when the token is DPoP-bound)", "GET", url, {
      headers: { Authorization: `Bearer ${t.access_token}`, ...accept },
    });
  } else if (mode === "dpop-no-proof") {
    await loggedFetch("3c. DPoP scheme but no DPoP proof header", "GET", url, {
      headers: { Authorization: `DPoP ${t.access_token}`, ...accept },
    });
  } else if (mode === "bearer-with-proof") {
    await dpop.api("3d. Valid DPoP proof but Bearer scheme", "GET", url, t.access_token, { headers: accept }, "Bearer");
  } else if (t.token_type.toLowerCase() === "dpop") {
    await dpop.api("3. API call with DPoP", "GET", url, t.access_token, { headers: { Accept: "application/json" } });
  } else {
    await loggedFetch("3. API call (Bearer token)", "GET", url, {
      headers: { Authorization: `Bearer ${t.access_token}`, Accept: "application/json" },
    });
  }
}
