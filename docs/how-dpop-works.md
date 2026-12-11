# How DPoP works with an External Client App

Reading guide for the two projects in this repository: `eca-scratch-org/` (the External Client App) and `eca-dpop-webapp/` (the demo app). Read this to understand the mechanics, then run the app and watch each step happen.

**Evidence labels used below:**
- **Code** means the PoC does exactly this, see the file named.
- **RFC** means RFC 9449 (DPoP), RFC 7636 (PKCE) or RFC 6749 (OAuth).
- **Observed** means seen in a Salesforce org. Where a section says *not yet recorded*, the PoC shows it on screen but the result is not written down here yet.

## 1. The problem these controls solve

An OAuth access token is a **bearer token**: whoever holds it can use it. If it leaks (logs, a proxy, malware, a stolen laptop), the thief calls the API as the user. Salesforce now requires three layers, each closing a different hole:

| Control | Hole it closes | Where it acts |
|---|---|---|
| **PKCE** | An attacker steals the authorization *code* in the redirect and exchanges it for tokens | Authorize and token request |
| **Refresh token rotation** | A stolen *refresh token* works for ever | Refresh requests |
| **Proof of possession** (DPoP, or a refresh token IP allowlist) | A stolen *access or refresh token* is replayed from another machine | Every token and API request |

DPoP makes the token **sender-constrained**: it is bound to a key pair that only the legitimate client holds. A leaked token without the private key is useless.

## 2. The whole flow in one picture

```
 Browser / Client app                          Salesforce
 --------------------                          ----------
 0. make DPoP key pair (ES256)                  
    make PKCE verifier + challenge
                                       
 1. browser -> /services/oauth2/authorize
      code_challenge=<hash of verifier>   (PKCE)
      dpop_jkt=<thumbprint of public key> (DPoP)   --> user logs in, consents
    <-- redirect to callback ?code=...&state=...

 2. POST /services/oauth2/token
      grant_type=authorization_code, code, code_verifier   (PKCE proof)
      header  DPoP: <proof JWT>                            (DPoP proof)
                                                   <-- 400 use_dpop_nonce + DPoP-Nonce header
    POST again, same body, new proof including nonce
                                                   <-- 200 access_token, refresh_token,
                                                       token_type=DPoP

 3. GET /services/data/vNN.N/query?q=...
      Authorization: DPoP <access_token>
      header  DPoP: <proof JWT incl. ath = hash of token>
                                                   <-- 200 data

 3b. same token as "Authorization: Bearer"  ------>  rejected

 4. POST /token, grant_type=refresh_token
      header  DPoP: <proof>                        <-- new access token AND new refresh token
                                                       (rotation: the old refresh token is spent)
```

The PoC numbers its log entries 1, 2, 3, 3b, 3c, 3d, 4 and 4b to match this picture.

## 3. PKCE (RFC 7636)

**Idea:** the client invents a secret (`code_verifier`) before login, sends only its hash (`code_challenge`) on the authorize request, and reveals the secret on the token request. Someone who steals the code from the redirect does not know the verifier, so the token endpoint refuses them.

Code: `createPkce()` in `src/oauth.ts`.

```
code_verifier  = 48 random bytes, base64url          (kept in the session, single use)
code_challenge = base64url( SHA-256( code_verifier ) )
code_challenge_method = S256
```

Authorize request (shape; `state` is a CSRF check the app verifies on the callback):

```
GET https://<my-domain>/services/oauth2/authorize
  ?response_type=code
  &client_id=<consumer key>
  &redirect_uri=http://localhost:8080/callback
  &scope=api refresh_token
  &state=<random>
  &code_challenge=<hash>
  &code_challenge_method=S256
  &dpop_jkt=<thumbprint>          <- only with DPoP, see section 4
```

## 4. DPoP (RFC 9449)

### 4.1 The key pair and the thumbprint

Per login the app makes a fresh **ES256 key pair** (P-256 elliptic curve). Code: `generateDpopKey()` in `src/dpop.ts`. The private key never leaves the app. The public key is sent as a JWK inside every proof.

The **thumbprint** (`dpop_jkt`) is a short fingerprint of the public key (RFC 7638): SHA-256 of the JWK's required members in alphabetical order, base64url encoded.

```
canonical = {"crv":"P-256","kty":"EC","x":"<x>","y":"<y>"}
dpop_jkt  = base64url( SHA-256( canonical ) )
```

Worked example. A freshly generated throwaway key (not the key of any real login):

```
1. Public key as Node exports it (JWK, member order arbitrary):
   {"kty":"EC","x":"wKG8ee34c_cm3GUiLKpjBILRsFueN6M1mECGsIbkl-g","y":"8SqxUuCqGd45lsWpfRTiPMK5kXq89xpzuKeBnzPkWgU","crv":"P-256"}

2. Canonical JSON, the exact string that is hashed (4 required members, alphabetical, no whitespace):
   {"crv":"P-256","kty":"EC","x":"wKG8ee34c_cm3GUiLKpjBILRsFueN6M1mECGsIbkl-g","y":"8SqxUuCqGd45lsWpfRTiPMK5kXq89xpzuKeBnzPkWgU"}

3. dpop_jkt = base64url( SHA-256( canonical JSON ) ):
   wKh64rwzW3ItVh6B8UUG2IKS9dCFhrN4D6FHZBdjuGA
```

The fixed form in step 2 matters: without it two parties hashing the same key would get different thumbprints. To check your own login, expand the token request in the app, read `x` and `y` in the decoded proof header's `jwk`, build the string in step 2 and hash it. The result equals the `dpop_jkt` of that same login. The app makes a new key on every login.

Sending `dpop_jkt` on the authorize request **binds the authorization code to this key**. Only the holder of the matching private key can then redeem it. Whether Salesforce requires or merely allows `dpop_jkt` on authorize is still open (see section 8).

### 4.1b What the key actually is (the maths, briefly)

- **Curve and base point.** P-256 is a standard curve. `G` is a fixed, published point on it, the same for every P-256 key in the world.
- **Private key `d`.** A random 256-bit number, the *secret multiplier*. It stays in the app's memory (`privateKey` in `src/dpop.ts`) and is never sent.
- **Public key `Q = (x, y)`.** The point you get by adding `G` to itself `d` times: `Q = d · G`. Computing it is fast. Recovering `d` from `Q` and `G` is the elliptic curve discrete logarithm problem, which nobody can solve at this size.

| Value | Secret? | Where it goes |
|---|---|---|
| `d` | **Yes**, the only secret | Only used inside `sign(...)`. Never sent, never logged. |
| `x`, `y` | No | In the `jwk` header of every proof |
| `dpop_jkt` | No | On the authorize request. A hash of `x` and `y` |

Signing: ECDSA uses `d` plus a fresh random number per signature to produce `(r, s)`. Verifying: Salesforce uses only `Q` and `G` with `(r, s)` and checks the result matches, which only someone who knows `d` can produce. So an attacker who steals a token and sees the proofs learns `Q` but cannot sign a new proof. In the old flows the consumer secret is shared by both sides; `d` is held by one side only.

The key lives only in memory. Restarting the app, or clicking Log in or Reset, creates a new `d`, and tokens bound to the old key can no longer be used.

### 4.2 The proof JWT

On every request the client sends a `DPoP` header holding a **signed JWT** that says "I, the holder of this key, am making *this exact request* right now". Code: `createProof()` in `src/dpop.ts`.

Decoded, the proof looks like this (illustrative values; the app shows the real decoded ones in its page):

```jsonc
// header
{
  "typ": "dpop+jwt",
  "alg": "ES256",
  "jwk": { "kty": "EC", "crv": "P-256", "x": "...", "y": "..." }   // the PUBLIC key
}
// payload
{
  "jti": "5c1c0d1e-....",          // unique id, stops replay of the same proof
  "htm": "POST",                   // HTTP method of THIS request
  "htu": "https://<my-domain>/services/oauth2/token",   // URL without query or fragment
  "iat": 1797000000,               // issued-at, server checks it is fresh
  "nonce": "...",                  // only once the server has issued one
  "ath": "..."                     // only on API calls: base64url(SHA-256(access token))
}
```

The signature is made with the private key. The server verifies it with the `jwk` in the header, so it learns that the sender holds the private key, and (via `dpop_jkt` or the token binding) that it is the *same* key as at login.

| Claim | What it prevents |
|---|---|
| `htm`, `htu` | A proof captured for one call being reused for a different method or URL |
| `iat`, `jti` | Replaying an old proof |
| `nonce` | Pre-computing proofs: the server must have issued the nonce recently |
| `ath` | Using a proof with a different token than the one it was made for |

A subtle point in the code: the JWS signature must be the raw `r || s` form, not the DER form Node produces by default. `dsaEncoding: "ieee-p1363"` in `createProof()` does that.

### 4.3 The nonce handshake

Salesforce makes the server choose a nonce (valid 24 hours, according to Salesforce's description). So the first token request fails on purpose, and the client retries:

```
POST /services/oauth2/token      DPoP: <proof without nonce>
  <-- 400  {"error":"use_dpop_nonce", ...}
      DPoP-Nonce: <nonce>

POST /services/oauth2/token      DPoP: <new proof, nonce = that value>
  <-- 200 {"access_token":"...","token_type":"DPoP", ...}
```

Code: the loop in `DpopClient.send()` in `src/dpop-client.ts`. It remembers the latest nonce **per origin**, because the token endpoint and the API host can hand out different ones. The log shows the retry as "(retry with nonce)". The retry builds a *new* proof (new `jti`, new `iat`), it does not resend the old one.

### 4.4 Calling the API

Observed proof for a call (key values are public; `<signature>` shortened):

```
GET https://<instance>/services/data/v68.0/query?q=SELECT Id, Name FROM Organization LIMIT 1
Authorization: DPoP 00D…v7J                      (112 characters, masked in the app)
DPoP: { "typ":"dpop+jwt", "alg":"ES256",
        "jwk":{"kty":"EC","crv":"P-256","x":"8xzBgzUv…Evz8w","y":"aZw61boQ…AViAc"} }
    . { "jti":"82f9a01f-…", "htm":"GET",
        "htu":"https://<instance>/services/data/v68.0/query",     <- no query string
        "iat":1796977773,
        "nonce":"z9mkwnKq…a4cHM",
        "ath":"1G5FL5Dck9dC6iShK5BobCbP_UElFkBgamMIdeEnz6Q" }     <- hash of the access token
    . <signature>
-> 200  {"totalSize":1, "records":[{"Id":"00D…","Name":"<scratch org name>"}]}
```

Note the `nonce` in the API proof. The client only stores a nonce when a `DPoP-Nonce` response header arrives, and keeps it per origin. In a scratch org the login host and the instance host are the same origin, so the nonce Salesforce issued earlier was reused here. That the server issues a nonce is therefore observed indirectly. Whether an API call *requires* one, or would answer `use_dpop_nonce` without it, is not tested. In a production org the login URL and the instance URL may be different origins, with their own nonces.

```
GET /services/data/v68.0/query?q=SELECT Id, Name FROM Organization LIMIT 1
Authorization: DPoP <access_token>        <- scheme is DPoP, not Bearer
DPoP: <proof with htm=GET, htu=.../query, ath=hash of access_token>
```

Code: `DpopClient.api()`.

### 4.5 The negative tests: using the token without a valid DPoP binding

Three buttons use the same access token in ways that should fail. Code: `callApi(mode)` in `src/app.ts`.

| Button | `Authorization` header | `DPoP` proof header | What it simulates |
|---|---|---|---|
| 3 (correct) | `DPoP <token>` | valid, with `ath` | The legitimate client |
| 3b | `Bearer <token>` | none | A thief with only the stolen token |
| 3c | `DPoP <token>` | none | Right scheme, nothing proving key possession |
| 3d | `Bearer <token>` | valid | Right proof, wrong scheme |

**Observed (scratch org, API v68.0, 2026-12-11):**

| Button | HTTP | `errorCode` | `message` |
|---|---|---|---|
| 3 (correct) | 200 | | Returned the Organization record |
| 3b Bearer, no proof | 401 | `INVALID_SESSION_ID` | `Session expired or invalid` |
| 3c DPoP scheme, no proof | 401 | `INVALID_AUTH_HEADER` | `INVALID_JWT_FORMAT` |
| 3d Bearer scheme, valid proof | 401 | `INVALID_SESSION_ID` | `Session expired or invalid` |

What this tells us:
- **Salesforce decides by the scheme in the `Authorization` header first.**
- With `Bearer` it looks for an ordinary session. A DPoP-bound token is not one, so the answer is the generic `INVALID_SESSION_ID`, the same as for an expired token. **It does not say "DPoP required".** A developer who forgets to switch scheme gets a misleading error.
- In 3d the proof was perfectly valid (same key, correct `htm`, `htu`, `ath` and nonce) and was **ignored**. A proof cannot rescue a Bearer request.
- With `DPoP` it requires a proof and then reads it. A missing proof gives `INVALID_AUTH_HEADER` with `INVALID_JWT_FORMAT`, the first check that fails.
- A thief with only the stolen token (3b) gets nothing. That is the whole point of the control, observed.
- The Bearer rejection is what the documentation says. Only the error code is unexpected: it is generic (`INVALID_SESSION_ID`), not DPoP-specific. The documented `INVALID_AUTH_HEADER` case is a different one, a proof sent together with a token that is *not* DPoP-bound. That case is not tested (it needs a token from an app without DPoP).

Still unobserved: errors for a wrong `ath`, wrong `htu` or `htm`, an expired `iat`, a reused `jti`, a missing or stale nonce, or a proof signed by a different key. Each can be added as another button the same way.

## 5. Refresh token rotation

With rotation on, every refresh returns a **new refresh token** and the old one is spent. If a spent token is presented again, Salesforce treats it as theft and revokes the current one.

```
POST /token  grant_type=refresh_token&refresh_token=RT1   (+ DPoP proof)
  <-- access_token=AT2, refresh_token=RT2     RT1 is now spent

POST /token  ... refresh_token=RT1 again
  <-- invalid_grant        and RT2 is revoked too (after a short window, see below)
```

Code: `refresh()` in `src/app.ts` keeps the previous refresh token so button "4b. Replay old refresh token" can demonstrate this. The result line says "Rotation" if a different refresh token came back, and "rotation is not active" if not.

What a third party measured in a dev org (from the Estuary issue, not by us):
- Reusing the old token after 26 seconds returned the same new tokens; after 60 seconds it gave `invalid_grant` and revoked the current token. No documented grace period.
- Two simultaneous refreshes: one got `concurrent_request`. So: store the new token atomically and never refresh in parallel.
- A refresh token unused for 30 days is invalidated.

*Our own run of 4 and 4b: not yet recorded.* Replaying the old token may kill your session, so log in again afterwards.

## 6. Why DPoP and not the IP allowlist

Both are valid proof-of-possession controls. The allowlist checks the source IP of refresh requests (server-to-server, known static egress, up to 10.000 addresses in total). It cannot work for CLIs, desktop or mobile apps, whose IPs are unknown, so DPoP is the realistic choice there. This is my inference; the partner FAQ does not say it.

## 7. The External Client App itself

The app is not made in the UI but deployed as metadata to a scratch org. Four files, all named `DpopPoc`, in `eca-scratch-org/force-app/main/default/`:

| Type | Folder | Holds |
|---|---|---|
| `ExternalClientApplication` | `externalClientApps/` | Label, description, contact email, distribution state `Local` |
| `ExtlClntAppGlobalOauthSettings` | `extlClntAppGlobalOauthSets/` | Callback URL, **consumer key and secret**, `isPkceRequired`, `isRefreshTokenRotationEnabled`, `isDPopEnabled`, `isConsumerSecretOptional` |
| `ExtlClntAppOauthSettings` | `extlClntAppOauthSettings/` | Scopes (`Api, RefreshToken`) |
| `ExtlClntAppOauthConfigurablePolicies` | `extlClntAppOauthPolicies/` | Who may use it (`AllSelfAuthorized`), refresh token lifetime (`Infinite`) |

The three flags in the global settings are the three requirements. The PoC turns all on.

**Lessons from deploying it (observed, scratch org on API 68.0):**
- `isDPopEnabled` is **rejected at API 62.0**. Deploy with `sourceApiVersion` 68.0. If your deploy tool generates its own `sfdx-project.json`, make sure it uses 68.0 or newer.
- The `ExternalClientApplication` header **requires `contactEmail`**.
- Errors about a missing "parent external client application" are knock-on errors when the header fails. Fix the header first.
- **`consumerKey` and `consumerSecret` can be set in the metadata on create** (verified: the web app logged in with generated values). Like the old connected apps, you cannot read the secret back afterwards, so supply your own values and keep them in `.env`. That removes the Setup copy-paste step. The key and secret are deliberately not in the files in this repository, only in the copy used for the deploy. The step-by-step procedure, with the commands, is in `eca-scratch-org/README.md`, section "Setting the consumer key and secret before deployment".
- A scratch org needs country US to come up in English (the scratch org definition in `eca-scratch-org/config/` sets it).
- The plain web server flow has no separate switch in the metadata docs. Authorization code with PKCE is what the callback URL plus scopes give you.

## 8. Established versus open

| Topic | Status |
|---|---|
| Proof structure, thumbprint, `ath`, nonce retry | In code per RFC 9449. Offline self-check passes (`npm run selfcheck`). |
| ECA deploys with all three controls on | Observed |
| Login, token with `token_type: DPoP`, API call | Works (verified in a scratch org). |
| Nonce handshake on the token endpoint | A nonce was issued (it appears in the API proof). The `use_dpop_nonce` response itself is *not yet recorded* |
| Token used without a valid DPoP binding (3b, 3c, 3d) | Observed, see section 4.5. All rejected with 401. Bearer gives the misleading `INVALID_SESSION_ID`. |
| Proof sent with a token that is not DPoP-bound (documented as `INVALID_AUTH_HEADER`) | Not tested. Needs a token from an app without DPoP. |
| Other proof failures (wrong `ath`, `htu`, key, reused `jti`, stale nonce) | Not tested |
| Rotation and replay of the old refresh token | *Not yet recorded* |
| Is `dpop_jkt` required or optional on authorize | Open. Test by running with and without. |
| DPoP with client credentials (no user, no refresh token) | Open. Not covered by the PoC. |

## 9. Run it and read it

1. Org and app: see `eca-scratch-org/` and `eca-dpop-webapp/`.
2. `cd eca-dpop-webapp && npm ci && npm start`, open `http://localhost:8080`. Run `npm ci` on the machine you run it on: `node_modules` is platform specific (esbuild), so one installed on another operating system fails.
3. Click through 1, 3, 3b, 3c, 3d, 4, 4b and expand each log entry. Secrets are masked, proofs are decoded.
4. Suggested experiments: set `USE_DPOP=false` in `.env` and compare with the DPoP run; click 3b; click 4b.

**Where to read the code, in order:** `src/dpop-client.ts` (the whole DPoP idea in about 50 lines), then `src/dpop.ts` (the proof), then `src/oauth.ts` (PKCE and the flow, which knows nothing about DPoP), then `src/app.ts` (the one place they meet: which transport the token requests use).

## Sources

- RFC 9449 (DPoP), RFC 7636 (PKCE), RFC 7638 (JWK thumbprint)
- Salesforce Help: OAuth 2.0 DPoP guide and Partner App FAQs
- Metadata API reference for the four ECA types
