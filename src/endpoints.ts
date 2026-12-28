/** Rules for managing endpoints and inspecting their deliveries, the same wherever they are stored. */

import { evaluateFilter, filterContextFromEnvelope, type FilterEvaluation } from "./filter.js";
import { isRecord } from "./util.js";

/** An endpoint id. It is unguessable, and is the URL's only credential. */
export const ENDPOINT_ID = /^whep_[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
export const MAX_ENDPOINT_NAME_LENGTH = 200;

/** Inspection answers stay small: bodies are previews, never payloads. */
export const MAX_BODY_PREVIEW_LENGTH = 2048;
const DEFAULT_INSPECTION_LIMIT = 20;
const MAX_INSPECTION_LIMIT = 50;

export function validateEndpointName(value: unknown): { ok: true; name: string } | { ok: false; error: string } {
  const name = typeof value === "string" ? value.trim() : "";
  if (!name) return { ok: false, error: "name is required" };
  if (name.length > MAX_ENDPOINT_NAME_LENGTH) {
    return { ok: false, error: `name exceeds ${MAX_ENDPOINT_NAME_LENGTH} characters` };
  }
  return { ok: true, name };
}

/** A stored profile as it may be shown: `has_secret` in place of the signing secret. */
export function redactVerification(profile: unknown): ({ has_secret: boolean } & Record<string, unknown>) | null {
  if (!isRecord(profile)) return null;
  const { secret, ...shown } = profile;
  return { ...shown, has_secret: typeof secret === "string" && secret.length > 0 };
}

/** A kept delivery, as an inspection reads it back. `payload` is its envelope. */
export interface KeptDelivery {
  id: string;
  created_at: string;
  status: string;
  payload: unknown;
}

/** How many deliveries an inspection covers, from what the caller asked for. */
export function inspectionLimit(value: unknown): number {
  const parsed = typeof value === "string" ? parseInt(value, 10) : typeof value === "number" ? value : NaN;
  if (!Number.isFinite(parsed)) return DEFAULT_INSPECTION_LIMIT;
  return Math.min(Math.max(Math.trunc(parsed), 1), MAX_INSPECTION_LIMIT);
}

export type DeliveryPreview = {
  id: string;
  created_at: string;
  status: string;
  kind: string | null;
  verified: boolean;
  filter: Record<string, unknown> | null;
  method: string | null;
  content_type: string | null;
  headers: Record<string, unknown> | null;
  query: Record<string, unknown> | null;
  body: string | null;
  body_truncated: boolean;
  body_encoding: string | null;
};

/** A delivery as an inspection shows it, tolerating an envelope that was scrubbed or is older. */
export function previewDelivery(delivery: KeptDelivery): DeliveryPreview {
  const envelope = isRecord(delivery.payload) ? delivery.payload : {};
  const text = (value: unknown) => (typeof value === "string" ? value : null);
  const record = (value: unknown) => (isRecord(value) ? value : null);
  const body = text(envelope.body);
  return {
    id: delivery.id,
    created_at: delivery.created_at,
    status: delivery.status,
    kind: text(envelope.kind),
    verified: envelope.verified === true,
    filter: record(envelope.filter),
    method: text(envelope.method),
    content_type: text(envelope.content_type),
    headers: record(envelope.headers),
    query: record(envelope.query),
    body: body === null ? null : body.slice(0, MAX_BODY_PREVIEW_LENGTH),
    body_truncated: body !== null && body.length > MAX_BODY_PREVIEW_LENGTH,
    body_encoding: text(envelope.body_encoding),
  };
}

export type FilterTestResult = {
  filter_exp: string;
  evaluated: number;
  summary: Record<FilterEvaluation["outcome"] | "skipped", number>;
  results: Array<{
    event_id: string;
    created_at: string;
    stored_status: string;
    outcome: FilterEvaluation["outcome"] | "skipped";
    error?: string;
  }>;
};

/**
 * Dry-runs a filter over kept deliveries with the evaluator ingest uses.
 * Validate the expression first (`validateFilterExpression`). Handshakes and
 * scrubbed envelopes are skipped: no filter sees them at ingest either.
 */
export function testFilter(expression: string, deliveries: readonly KeptDelivery[]): FilterTestResult {
  const summary = { passed: 0, filtered: 0, error: 0, skipped: 0 };
  const results = deliveries.map((delivery) => {
    const context = filterContextFromEnvelope(delivery.payload);
    const evaluation = context ? evaluateFilter(expression, context) : { outcome: "skipped" as const };
    summary[evaluation.outcome] += 1;
    return {
      event_id: delivery.id,
      created_at: delivery.created_at,
      stored_status: delivery.status,
      outcome: evaluation.outcome,
      ...(evaluation.outcome === "error" ? { error: evaluation.error } : {}),
    };
  });
  return { filter_exp: expression, evaluated: deliveries.length, summary, results };
}
