/**
 * The envelope: one webhook request as plain JSON, for storing, filtering and
 * handing on. It never holds U+0000, which Postgres jsonb refuses.
 */

const MAX_HEADER_COUNT = 64;
const MAX_HEADER_VALUE_LENGTH = 1024;

export type FilterVerdict = { outcome: "passed" | "filtered" | "error"; error?: string };

export type RequestEnvelope = {
  method: string;
  /** The public URL the sender posted to, query included. */
  url: string;
  query: Record<string, string>;
  headers: Record<string, string>;
  content_type: string | null;
  body: string;
  body_encoding: "utf8" | "base64";
  received_at: string;
};

export type WebhookEnvelope = RequestEnvelope & {
  kind: "event" | "handshake";
  /** Which registration handshake it was; handshakes only. */
  handshake_type?: string;
  verified: boolean;
  /** Set when a scheme other than an HMAC profile verified it. */
  verification_algorithm?: string;
  /** The endpoint's filter's verdict; absent when it has no filter. */
  filter?: FilterVerdict;
};

function stripNul(value: string): string {
  return value.replaceAll("\u0000", "");
}

function headersToEnvelope(headers: Headers, omitAuthorization: boolean): Record<string, string> {
  const out: Record<string, string> = {};
  let count = 0;
  for (const [key, value] of headers.entries()) {
    if (omitAuthorization && key.toLowerCase() === "authorization") continue;
    if (count >= MAX_HEADER_COUNT) break;
    out[key] = stripNul(value.length > MAX_HEADER_VALUE_LENGTH ? value.slice(0, MAX_HEADER_VALUE_LENGTH) : value);
    count += 1;
  }
  return out;
}

function queryToEnvelope(query: URLSearchParams): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [key, value] of query.entries()) {
    const cleanKey = stripNul(key);
    if (!(cleanKey in out)) out[cleanKey] = stripNul(value);
  }
  return out;
}

function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

/** UTF-8 when it round-trips exactly (a leading BOM included) and holds no NUL, base64 otherwise. */
export function decodeBody(bytes: Uint8Array): { body: string; encoding: "utf8" | "base64" } {
  try {
    const text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
    if (!text.includes("\u0000")) return { body: text, encoding: "utf8" };
  } catch {
    // Not UTF-8.
  }
  return { body: bytesToBase64(bytes), encoding: "base64" };
}

export function requestEnvelope(input: {
  request: Request;
  publicUrl: string;
  query: URLSearchParams;
  body: string;
  encoding: "utf8" | "base64";
  receivedAt: Date;
  /** Leaves out the Authorization header, where it is a credential that must be kept nowhere. */
  omitAuthorization: boolean;
}): RequestEnvelope {
  const { request } = input;
  return {
    method: request.method.toUpperCase(),
    url: input.publicUrl,
    query: queryToEnvelope(input.query),
    headers: headersToEnvelope(request.headers, input.omitAuthorization),
    content_type: request.headers.get("content-type") ?? null,
    body: input.body,
    body_encoding: input.encoding,
    received_at: input.receivedAt.toISOString(),
  };
}
