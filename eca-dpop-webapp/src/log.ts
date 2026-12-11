import { decodeJwt } from "./dpop.js";

export interface LogEntry {
  time: string;
  title: string;
  request: { method: string; url: string; headers: Record<string, string>; body?: string };
  response?: { status: number; headers: Record<string, string>; body: string };
  note?: string;
}

export const entries: LogEntry[] = [];

/** Show enough of a secret to recognise it, never all of it. */
export function mask(value: string): string {
  if (value.length <= 12) return "***";
  return `${value.slice(0, 6)}…${value.slice(-3)} (${value.length} chars)`;
}

const SECRET_FIELDS = new Set([
  "access_token",
  "refresh_token",
  "id_token",
  "client_secret",
  "code",
  "code_verifier",
]);

function maskForm(body: string): string {
  const p = new URLSearchParams(body);
  const out: string[] = [];
  for (const [k, v] of p) out.push(`${k}=${SECRET_FIELDS.has(k) ? mask(v) : v}`);
  return out.join("\n");
}

function maskJson(body: string): string {
  try {
    const o = JSON.parse(body) as Record<string, unknown>;
    for (const k of Object.keys(o)) {
      if (SECRET_FIELDS.has(k) && typeof o[k] === "string") o[k] = mask(o[k] as string);
    }
    return JSON.stringify(o, null, 2);
  } catch {
    return body.length > 1500 ? `${body.slice(0, 1500)}…` : body;
  }
}

export function maskHeaders(h: Record<string, string>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(h)) {
    const lk = k.toLowerCase();
    if (lk === "authorization") {
      const [scheme, ...rest] = v.split(" ");
      out[k] = `${scheme} ${mask(rest.join(" "))}`;
    } else if (lk === "dpop") {
      // Show the proof decoded: this is the interesting part.
      const d = decodeJwt(v);
      out[k] = d ? `${JSON.stringify(d.header)}\n.${JSON.stringify(d.payload)}\n.<signature>` : mask(v);
    } else out[k] = v;
  }
  return out;
}

export function record(entry: Omit<LogEntry, "time">): void {
  const e: LogEntry = {
    ...entry,
    time: new Date().toISOString(),
    request: {
      ...entry.request,
      headers: maskHeaders(entry.request.headers),
      body: entry.request.body ? maskForm(entry.request.body) : undefined,
    },
    response: entry.response && {
      ...entry.response,
      body: maskJson(entry.response.body),
    },
  };
  entries.unshift(e);
  console.log(`\n== ${e.title}`);
  console.log(`${e.request.method} ${e.request.url}`);
  for (const [k, v] of Object.entries(e.request.headers)) console.log(`  ${k}: ${v}`);
  if (e.request.body) console.log(`  body:\n${e.request.body.replace(/^/gm, "    ")}`);
  if (e.response) {
    console.log(`-> ${e.response.status}`);
    console.log(e.response.body.replace(/^/gm, "    "));
  }
  if (e.note) console.log(`  note: ${e.note}`);
}

export function note(title: string, text: string): void {
  entries.unshift({
    time: new Date().toISOString(),
    title,
    request: { method: "-", url: "-", headers: {} },
    note: text,
  });
  console.log(`\n== ${title}\n  ${text}`);
}
