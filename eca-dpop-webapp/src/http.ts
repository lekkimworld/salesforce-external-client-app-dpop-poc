import { record } from "./log.js";

export interface Sent {
  status: number;
  headers: Record<string, string>;
  text: string;
}

export interface Init {
  headers?: Record<string, string>;
  body?: string;
}

/** Anything that can send a request. The OAuth code only knows this shape, so it works with or without DPoP. */
export type Transport = (title: string, method: string, url: string, init?: Init) => Promise<Sent>;

/** Plain fetch plus logging. No DPoP in here. */
export const loggedFetch: Transport = async (title, method, url, init = {}) => {
  const res = await fetch(url, { method, headers: init.headers, body: init.body });
  const text = await res.text();
  const headers: Record<string, string> = {};
  res.headers.forEach((v, k) => (headers[k] = v));
  record({
    title,
    request: { method, url, headers: init.headers ?? {}, body: init.body },
    response: { status: res.status, headers, body: text },
  });
  return { status: res.status, headers, text };
};
