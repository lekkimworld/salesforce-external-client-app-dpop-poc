/**
 * THE DPoP PART. A fetch wrapper that proves possession of a private key on every request.
 *
 * Per request it adds a `DPoP` header holding a short-lived signed JWT (the proof) with:
 *   htm  HTTP method          htu  target URL (no query)       iat/jti  freshness and replay protection
 *   ath  hash of the access token (resource requests only)     nonce    server-issued, if Salesforce asks
 * and the public key (jwk) to verify it with. A stolen token is useless without the private key.
 */
import { createProof, generateDpopKey, type DpopKey } from "./dpop.js";
import { loggedFetch, type Init, type Sent, type Transport } from "./http.js";

export class DpopClient {
  key: DpopKey = generateDpopKey();
  /** Latest DPoP-Nonce per origin. Token endpoint and API hosts have their own. */
  private nonces = new Map<string, string>();

  reset(): void {
    this.key = generateDpopKey();
    this.nonces.clear();
  }

  /** Use as a Transport for token requests: proof without ath. */
  readonly transport: Transport = (title, method, url, init) => this.send(title, method, url, init ?? {});

  /**
   * For resource requests: Authorization: DPoP <token> and a proof bound to that token via ath.
   * `scheme` is only changed by the negative tests (a valid proof sent with a Bearer header).
   */
  api(title: string, method: string, url: string, accessToken: string, init: Init = {}, scheme = "DPoP"): Promise<Sent> {
    return this.send(title, method, url, {
      ...init,
      headers: { ...init.headers, Authorization: `${scheme} ${accessToken}` },
    }, accessToken);
  }

  private async send(title: string, method: string, url: string, init: Init, accessToken?: string): Promise<Sent> {
    const origin = new URL(url).origin;
    for (let attempt = 1; ; attempt++) {
      const proof = createProof(this.key, { method, url, accessToken, nonce: this.nonces.get(origin) });
      const res = await loggedFetch(attempt === 1 ? title : `${title} (retry with nonce)`, method, url, {
        ...init,
        headers: { ...init.headers, DPoP: proof },
      });
      const nonce = res.headers["dpop-nonce"];
      if (nonce) this.nonces.set(origin, nonce);
      // RFC 9449 section 8: the server answers use_dpop_nonce with a nonce; retry once with it.
      if (attempt === 1 && nonce && /use_dpop_nonce/i.test(res.text + (res.headers["www-authenticate"] ?? ""))) continue;
      return res;
    }
  }
}
