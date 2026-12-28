/**
 * The ingest pipeline: one HTTP request to a webhook endpoint in, the answer
 * for its sender out.
 *
 *   id check (404) → endpoint lookup (404 unknown or disabled, identically)
 *   → rate limit (429) → body cap (413)
 *   → registration handshake reply (not for Teams endpoints)
 *   → verification (HMAC profile → 401; Teams token → 401/403/…)
 *   → filter (fails open) → keep → 200
 *
 * What a request is kept in, how it is counted and where endpoints live are
 * the caller's, passed in as `IngestDeps`. Inbound garbage never throws: every
 * answer is a deliberate 2xx/4xx, and a 5xx only means the receiver could not
 * take the delivery now.
 */

import { MAX_BODY_BYTES, readBodyCapped } from "./body.js";
import { ENDPOINT_ID } from "./endpoints.js";
import { decodeBody, requestEnvelope, type FilterVerdict, type WebhookEnvelope } from "./envelope.js";
import { evaluateFilter, filterContextFromEnvelope } from "./filter.js";
import { detectHandshake } from "./handshake.js";
import {
  TEAMS_ALGORITHM,
  usesTeamsVerification,
  verifyTeamsActivity,
  type TeamsSigningKeys,
} from "./microsoft-teams.js";
import { jsonMessage, plainOk, trimTrailing } from "./util.js";
import { verifySignature } from "./verification.js";

/** What the pipeline reads of an endpoint; the caller's own record can hold more. */
export interface IngestEndpoint {
  id: string;
  /** Anything but "active" is answered exactly as an unknown endpoint. */
  status: string;
  /** A stored verification profile, or null for none. */
  verification: unknown;
  /** A CEL expression, or null for none. */
  filterExp: string | null;
}

export interface IngestDelivery<E extends IngestEndpoint = IngestEndpoint> {
  endpoint: E;
  envelope: WebhookEnvelope;
  /** The filter withheld it: worth recording, never to be delivered. */
  filtered: boolean;
}

export interface IngestDeps<E extends IngestEndpoint = IngestEndpoint> {
  lookupEndpoint(id: string): Promise<E | null>;
  /**
   * Counts a request against its endpoint's rate limit; false when it is over.
   * `beforeLookup` spares the lookup in a flood, but is called with well-formed
   * ids nobody minted, so only use it with a limiter that keeps no memory per
   * id. A limiter that throws admits the request.
   */
  rateLimit?: { beforeLookup?: boolean; admit(id: string): boolean | Promise<boolean> };
  /**
   * Keeps a delivery. Anything but true means it could not be kept: a Response
   * is the sender's answer, and false or a throw is answered 502. The answer to
   * a handshake, or to a delivery the filter withheld, never depends on it.
   */
  keep(delivery: IngestDelivery<E>): boolean | Response | Promise<boolean | Response>;
  /** The URL the sender posted to, as it signed it. Never build it from the Host header. */
  publicUrl(id: string, search: string): string;
  teamsKeys: TeamsSigningKeys;
  /** The clock; defaults to the system's. */
  nowSecs?(): number;
  /** One entry per notable step. Never holds a body, a secret or a header. */
  log?(entry: IngestLogEntry, endpoint: E | null): void;
}

export type IngestLogEntry = { event: `hooks_${string}`; endpoint_id: string; [field: string]: unknown };

export type IngestOutcome =
  | "verified"
  | "unverified"
  | "handshake"
  | "filtered"
  | "signature_rejected"
  | "activity_rejected"
  | "verification_unavailable"
  | "rate_limited"
  | "not_found"
  | "too_large"
  | "bad_body"
  | "lookup_error"
  | "not_kept";

export interface IngestResult<E extends IngestEndpoint = IngestEndpoint> {
  response: Response;
  outcome: IngestOutcome;
  /** The endpoint the id names, a disabled one included; null when it names none or wasn't looked up. */
  endpoint: E | null;
}

/**
 * Handles one request to `rawId`, the path segment that names the endpoint.
 * The request's own URL supplies only the query.
 */
export async function ingestWebhook<E extends IngestEndpoint>(
  request: Request,
  rawId: string,
  deps: IngestDeps<E>,
): Promise<IngestResult<E>> {
  const method = request.method.toUpperCase();
  const nowSecs = deps.nowSecs ?? (() => Date.now() / 1000);
  let endpoint: E | null = null;
  const done = (response: Response, outcome: IngestOutcome): IngestResult<E> => ({ response, outcome, endpoint });

  let url: URL;
  let id: string;
  try {
    url = new URL(request.url);
    id = decodeURIComponent(trimTrailing(rawId, "/"));
  } catch {
    return done(jsonMessage("Not found", 404), "not_found");
  }
  if (!ENDPOINT_ID.test(id)) return done(jsonMessage("Not found", 404), "not_found");
  const log = (event: IngestLogEntry["event"], fields: Record<string, unknown> = {}) =>
    deps.log?.({ event, endpoint_id: id, ...fields }, endpoint);

  const overLimit = async (): Promise<boolean> => {
    if (!deps.rateLimit) return false;
    try {
      if (await deps.rateLimit.admit(id)) return false;
    } catch (e) {
      // Best-effort abuse protection, never an availability gate.
      log("hooks_endpoint_rate_limit_error", { error: String(e) });
      return false;
    }
    log("hooks_rate_limited");
    return true;
  };
  const tooMany = () => done(jsonMessage("Too many requests", 429, { "retry-after": "60" }), "rate_limited");
  const limitFirst = deps.rateLimit?.beforeLookup === true;
  if (limitFirst && (await overLimit())) return tooMany();

  try {
    endpoint = await deps.lookupEndpoint(id);
  } catch (e) {
    log("hooks_lookup_error", { error: String(e) });
    return done(jsonMessage("Webhook processing failed", 502), "lookup_error");
  }
  if (!endpoint || endpoint.status !== "active") {
    // Unknown and disabled are indistinguishable to the sender. Only the
    // disabled case is worth a log line: probes for unknown ids stay quiet.
    if (endpoint) log("hooks_endpoint_disabled_hit");
    return done(jsonMessage("Not found", 404), "not_found");
  }
  if (!limitFirst && (await overLimit())) return tooMany();

  // The header first (cheap), then a capped read, for a sender that leaves the
  // length out or lies about it.
  const contentLength = parseInt(request.headers.get("content-length") ?? "", 10);
  if (Number.isFinite(contentLength) && contentLength > MAX_BODY_BYTES) {
    log("hooks_body_too_large", { content_length: contentLength });
    return done(jsonMessage("Payload too large", 413), "too_large");
  }
  const read = await readBodyCapped(request, MAX_BODY_BYTES);
  if (!read.ok) {
    if (read.reason === "too_large") {
      log("hooks_body_too_large");
      return done(jsonMessage("Payload too large", 413), "too_large");
    }
    log("hooks_body_unreadable", { error: read.error });
    return done(jsonMessage("Unreadable request body", 400), "bad_body");
  }

  const { body, encoding } = decodeBody(read.bytes);
  const publicUrl = deps.publicUrl(id, url.search);
  const teamsProfile = usesTeamsVerification(endpoint.verification) ? endpoint.verification : null;
  const base = requestEnvelope({
    request,
    publicUrl,
    query: url.searchParams,
    body,
    encoding,
    receivedAt: new Date(nowSecs() * 1000),
    // Microsoft's bearer token is checked below and kept nowhere.
    omitAuthorization: teamsProfile !== null,
  });
  const keep = async (delivery: Omit<IngestDelivery<E>, "endpoint">): Promise<true | Response> => {
    try {
      const kept = await deps.keep({ endpoint: endpoint as E, ...delivery });
      if (kept !== false) return kept;
    } catch (e) {
      log("hooks_store_error", { error: String(e) });
    }
    return jsonMessage("Failed to store webhook event", 502);
  };

  // Teams authenticates every request, handshake-shaped ones included.
  const handshake = teamsProfile
    ? null
    : detectHandshake(method, url.searchParams, request.headers, encoding === "utf8" ? body : null);
  if (handshake) {
    // Kept so whoever set the endpoint up can see registration arrived. Not
    // being able to keep it never breaks the registration reply.
    const envelope = { kind: "handshake" as const, handshake_type: handshake.type, verified: false, ...base };
    if ((await keep({ envelope, filtered: false })) !== true) {
      log("hooks_handshake_store_failed", { handshake_type: handshake.type });
    }
    log("hooks_handshake", { handshake_type: handshake.type });
    return done(handshake.response, "handshake");
  }

  let verified = false;
  let teamsAcknowledgement: Response | undefined;
  if (teamsProfile) {
    const authorization = request.headers.get("authorization");
    const teams = await verifyTeamsActivity(teamsProfile, method, authorization, body, nowSecs(), deps.teamsKeys);
    if (!teams.ok) {
      log("hooks_teams_rejected", { reason: teams.reason });
      const outcome =
        teams.status === 503
          ? "verification_unavailable"
          : teams.status === 401 || teams.status === 403
            ? "signature_rejected"
            : "activity_rejected";
      return done(jsonMessage(teams.reason, teams.status), outcome);
    }
    verified = true;
    teamsAcknowledgement = teams.acknowledgement;
  } else if (endpoint.verification !== null && endpoint.verification !== undefined) {
    const check = await verifySignature(endpoint.verification, {
      bodyBytes: read.bytes,
      headers: request.headers,
      url: publicUrl,
      method,
      nowSecs: nowSecs(),
    });
    if (check.outcome === "failed") {
      log("hooks_signature_rejected", { reason: check.reason });
      return done(jsonMessage("Invalid webhook signature", 401), "signature_rejected");
    }
    // A stored profile this engine can't honor soft-fails: the event still
    // flows, explicitly unverified.
    if (check.outcome === "unsupported") log("hooks_verification_unsupported", { reason: check.reason });
    verified = check.outcome === "verified";
  }

  // Fails open: only an explicit false withholds a delivery. An error rides
  // along in the envelope, so the expression can be fixed.
  let filter: FilterVerdict | undefined;
  if (typeof endpoint.filterExp === "string" && endpoint.filterExp.trim()) {
    const context = filterContextFromEnvelope({ kind: "event", verified, ...base });
    filter = context
      ? evaluateFilter(endpoint.filterExp, context)
      : { outcome: "error", error: "could not build filter context" };
    if (filter.outcome === "error") log("hooks_filter_error", { error: filter.error });
  }
  const filtered = filter?.outcome === "filtered";

  const kept = await keep({
    envelope: {
      kind: "event",
      verified,
      ...(teamsAcknowledgement ? { verification_algorithm: TEAMS_ALGORITHM } : {}),
      ...(filter ? { filter } : {}),
      ...base,
    },
    filtered,
  });
  if (kept !== true) {
    if (filtered && !teamsAcknowledgement) {
      // Only the record of it is lost: it was never going to be delivered, and
      // a retry would be filtered again.
      log("hooks_filtered_store_failed");
      return done(plainOk(), "filtered");
    }
    log("hooks_event_store_failed");
    return done(kept, "not_kept");
  }

  log("hooks_received", { verified, filtered, body_bytes: read.bytes.length });
  const outcome = filtered ? "filtered" : verified ? "verified" : "unverified";
  // Microsoft shows the answer to whoever pressed the button, so a filtered
  // action must not claim to have been taken.
  if (filtered && teamsAcknowledgement) {
    return done(jsonMessage("Teams activity excluded by webhook filter", 403), outcome);
  }
  return done(teamsAcknowledgement ?? plainOk(), outcome);
}
