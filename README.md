# Salesforce External Client App with PKCE, DPoP and refresh token rotation (proof of concept)

Two small projects that together show, end to end and with every request visible, how an OAuth client logs in to Salesforce through an **External Client App (ECA)** with the three controls Salesforce is moving to require:

- **PKCE** (RFC 7636): protects the authorization code.
- **Refresh token rotation**: every refresh returns a new refresh token and spends the old one.
- **DPoP** (RFC 9449): binds the tokens to a key pair the client holds, so a stolen token is useless on its own.

| Project | What it is | Use it to |
|---|---|---|
| [`eca-scratch-org/`](eca-scratch-org/) | SFDX source for the External Client App `DpopPoc`: four metadata files, a scratch org definition. | Create the app in a scratch org with all three controls on, and with a consumer key and secret you choose. |
| [`eca-dpop-webapp/`](eca-dpop-webapp/) | A local TypeScript web app (plain `fetch`, no OAuth or DPoP library) that runs the web server flow against that app. | Log in, call the REST API with DPoP, and watch each request, response and decoded DPoP proof in the browser. |

The web app is the demo. The scratch org project is what it logs in to. The consumer key and secret are the one thing the two share, through the web app's `.env` file.

## What you will see

The web app has one page with buttons and a log, newest first. Secrets are masked and DPoP proofs are shown decoded.

| Button | What it does | What to look for |
|---|---|---|
| 1. Log in | Redirects to Salesforce with `code_challenge` (PKCE) and `dpop_jkt` (fingerprint of this session's DPoP public key). | The code is bound to your key. The token request that follows carries a `DPoP` proof and Salesforce answers with a nonce. |
| 3. Call REST API | `Authorization: DPoP <token>` plus a fresh proof containing `ath`, the hash of the token. | HTTP 200. |
| 3b. Bearer, no proof | The same token as a plain Bearer. | Rejected, 401 `INVALID_SESSION_ID`. |
| 3c. DPoP scheme, no proof | Right scheme, no proof header. | Rejected, 401 `INVALID_AUTH_HEADER` (`INVALID_JWT_FORMAT`). |
| 3d. Bearer scheme, with proof | A valid proof on a Bearer request. | Rejected, 401 `INVALID_SESSION_ID`: the proof is ignored. |
| 4. Refresh | Refresh token request. | With rotation: a new refresh token, the old one is spent. |
| 4b. Replay old refresh token | Reuses the spent refresh token. | Reuse detection. This may revoke the current token, so log in again afterwards. |

Setting `USE_DPOP=false` in `.env` skips `dpop_jkt` and all proofs, to compare with an app that does not require DPoP.

## Quick start

You need Node 20.6 or newer, the Salesforce CLI (`sf`), and a Dev Hub to create a scratch org (or any org where you may deploy External Client Apps).

1. **Choose a consumer key and secret** and put them in the web app's `.env`:
   ```bash
   cd eca-dpop-webapp
   cp .env.example .env
   KEY="3MVG9$(openssl rand -base64 90 | tr -d '\n=+/' | cut -c1-80)"
   SECRET="$(openssl rand -hex 32 | tr a-f A-F)"
   # edit .env: SF_CLIENT_ID=$KEY, SF_CLIENT_SECRET=$SECRET, SF_LOGIN_URL=<your org URL>, SF_API_VERSION=v68.0
   ```
2. **Create the scratch org and deploy the app** (details and the exact steps for adding the key and secret to the deploy are in [`eca-scratch-org/README.md`](eca-scratch-org/README.md)):
   ```bash
   cd ../eca-scratch-org
   sf org create scratch --definition-file config/project-scratch-def.json --alias eca-dpop --duration-days 3 --set-default
   # add <consumerKey> and <consumerSecret> to a COPY of the global OAuth settings file, then:
   sf project deploy start --source-dir force-app --target-org eca-dpop
   ```
   Set a password for the scratch org's user (`sf org generate password --target-org eca-dpop`) so you can log in in the browser.
3. **Run the web app**:
   ```bash
   cd ../eca-dpop-webapp
   npm ci
   npm start
   ```
   Open <http://localhost:8080>, click **1. Log in**, then work down the buttons.

Run `npm ci` on the machine where you run the app. `node_modules` contains a platform specific esbuild binary and fails if it was installed on another operating system.

## Things to know

- **API version 68.0 or newer.** `isDPopEnabled` is rejected at 62.0. Keep `sourceApiVersion` in `eca-scratch-org/sfdx-project.json` at 68.0 or newer.
- **The consumer secret is not kept in source.** It can be set in the metadata only when the app is created and cannot be read back. The repository files contain no key or secret; `.env` is gitignored. Do not commit either.
- **Callback URL** is `http://localhost:8080/callback`. If you change `PORT`, change the callback URL in the metadata too.
- **A scratch org is for experiments.** Do not use real credentials, real users or real data.
- **Not production code.** Tokens live in memory, there is one session, and the aim is to make the protocol visible, not to be a template for a hardened client.

## How it works, in depth

An explanation of the whole flow, the proof JWT claim by claim, the key maths (what `d`, `x`, `y` and the thumbprint are), the nonce handshake, rotation, the ECA metadata and what was observed in a real scratch org is in [`docs/how-dpop-works.md`](docs/how-dpop-works.md).
