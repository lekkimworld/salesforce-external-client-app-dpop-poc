# ECA DPoP web app (PoC)

A small local web app that logs in to Salesforce through an **External Client App** using the **OAuth web server flow** (authorization code + PKCE), with **DPoP** and **refresh token rotation**, using plain `fetch` and Node's built-in `crypto`. No OAuth or DPoP library. Every request and response is shown in the page and in the console, with secrets masked and DPoP proofs decoded.

## Layout: DPoP is kept apart from OAuth

| File | Role |
|---|---|
| `src/dpop-client.ts` | **The DPoP part.** A fetch wrapper that signs a proof per request and handles `use_dpop_nonce`. Start reading here. |
| `src/dpop.ts` | DPoP primitives: ES256 key, RFC 7638 thumbprint, proof JWT. |
| `src/oauth.ts` | The web server flow (authorize URL, PKCE, code exchange, refresh). Knows nothing about DPoP; it gets `dpop_jkt` as an extra parameter and a transport to send through. |
| `src/app.ts` | Wiring: the one place the two meet (which transport the token requests use), plus the REST call. |
| `src/http.ts`, `src/log.ts` | Logged plain fetch and masking. |
| `src/server.ts` | The local web UI. |

## Setup

1. Node 20.6 or newer. `npm install`.
2. `cp .env.example .env` and fill in `SF_LOGIN_URL`, `SF_CLIENT_ID` and, if the app requires it, `SF_CLIENT_SECRET`. `.env` is gitignored. You can choose the key and secret yourself and set them in the ECA metadata before deployment: see `../eca-scratch-org/README.md`.
3. Create the External Client App. Easiest: deploy `../eca-scratch-org/` (see its README). Or by hand in Setup > External Client App Manager (labels may differ by release, not verified in the UI). Settings needed:
   - Callback URL: `http://localhost:8080/callback` (same port as `PORT` in `.env`)
   - Scopes: `api`, `refresh_token`
   - Flow: Authorization Code and Credentials Flow (web server flow)
   - Require PKCE
   - Enable Refresh Token Rotation
   - Require DPoP
   - The secret is optional only if "Require secret for web server flow" is off
4. `npm start`, open http://localhost:8080.

## Using it

1. **Log in**: the browser goes to the authorize endpoint carrying `code_challenge` (PKCE) and `dpop_jkt` (thumbprint of the DPoP public key). The code is bound to that key.
2. The callback exchanges the code. The token request carries a `DPoP` proof. Salesforce is expected to answer `use_dpop_nonce` with a `DPoP-Nonce` header, and the client retries with the nonce. The token comes back with `token_type: DPoP`.
3. **Call REST API**: `Authorization: DPoP <token>` plus a fresh proof whose `ath` claim is the hash of the token.
4. **Use the token without a valid DPoP binding** (negative tests, each expected to be rejected, the exact errors may differ): **3b** `Authorization: Bearer`, no proof. **3c** `Authorization: DPoP` but no proof header. **3d** a valid proof but `Authorization: Bearer`.
5. **Refresh**: with rotation a new refresh token comes back and the old one is spent.
6. **Replay old refresh token**: shows reuse detection. It may revoke the current token, so log in again afterwards.

`USE_DPOP=false` skips `dpop_jkt` and all proofs, for comparing against an app that doesn't require DPoP.

`npm run selfcheck` verifies the proof generation offline (signature, thumbprint, `htm`, `htu`, `ath`, nonce). `npm run typecheck` runs the compiler.

## Status

Typechecks and the self-check passes. Run against a scratch org with an ECA deployed from `../eca-scratch-org/`: login and the DPoP-bound API call work. The DPoP details (nonce handling, `dpop_jkt`, `ath`) follow RFC 9449 and Salesforce's DPoP guide as summarised from search results, not read in full.

`node_modules` is platform specific (esbuild). If it was installed on another OS, run `rm -rf node_modules && npm ci`.

A full explanation of how it works is in [`../docs/how-dpop-works.md`](../docs/how-dpop-works.md).
