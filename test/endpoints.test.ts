import { describe, expect, it } from "vitest";
import {
  inspectionLimit,
  previewDelivery,
  redactVerification,
  testFilter,
  validateEndpointName,
  type KeptDelivery,
} from "../src/endpoints.js";

function kept(id: string, payload: unknown, status = "consumed"): KeptDelivery {
  return { id, created_at: "2026-01-01T00:00:00.000Z", status, payload };
}
const event = (body: string) => ({
  kind: "event",
  verified: true,
  method: "POST",
  body,
  body_encoding: "utf8",
  headers: {},
  query: {},
});

describe("validateEndpointName", () => {
  it("trims a name, and refuses one that is missing or too long", () => {
    expect(validateEndpointName("  Orders ")).toEqual({ ok: true, name: "Orders" });
    for (const value of [undefined, 3, "", "   "])
      expect(validateEndpointName(value)).toEqual({ ok: false, error: "name is required" });
    expect(validateEndpointName("x".repeat(200))).toMatchObject({ ok: true });
    expect(validateEndpointName("x".repeat(201))).toEqual({ ok: false, error: "name exceeds 200 characters" });
  });
});

describe("redactVerification", () => {
  it("shows a profile without its secret", () => {
    expect(redactVerification({ algorithm: "hmac-sha256", secret: "s" })).toEqual({
      algorithm: "hmac-sha256",
      has_secret: true,
    });
    expect(redactVerification({ algorithm: "microsoft-teams", app_id: "a" })).toEqual({
      algorithm: "microsoft-teams",
      app_id: "a",
      has_secret: false,
    });
    expect(redactVerification({ secret: "" })).toEqual({ has_secret: false });
    expect(redactVerification(null)).toBeNull();
  });
});

describe("inspectionLimit", () => {
  it("defaults to 20 and stays within 1 and 50", () => {
    expect([undefined, null, "x", NaN].map(inspectionLimit)).toEqual([20, 20, 20, 20]);
    expect(["5", 5.9, 0, -3, 500].map(inspectionLimit)).toEqual([5, 5, 1, 1, 50]);
  });
});

describe("previewDelivery", () => {
  it("caps the body and says so", () => {
    expect(previewDelivery(kept("a", event("x".repeat(3000))))).toMatchObject({
      body: "x".repeat(2048),
      body_truncated: true,
      verified: true,
    });
    expect(previewDelivery(kept("a", event("short")))).toMatchObject({ body: "short", body_truncated: false });
  });

  it("tolerates an envelope that was scrubbed", () => {
    expect(previewDelivery(kept("a", null))).toEqual({
      id: "a",
      created_at: "2026-01-01T00:00:00.000Z",
      status: "consumed",
      kind: null,
      verified: false,
      filter: null,
      method: null,
      content_type: null,
      headers: null,
      query: null,
      body: null,
      body_truncated: false,
      body_encoding: null,
    });
  });
});

describe("testFilter", () => {
  it("evaluates kept events as ingest would, and skips what no filter sees", () => {
    const result = testFilter("body.n > 1.0", [
      kept("pass", event('{"n":2.5}')),
      kept("drop", event('{"n":0.5}'), "filtered"),
      kept("broken", event("{}")),
      kept("handshake", { kind: "handshake", verified: false }),
      kept("scrubbed", null),
    ]);
    expect(result).toMatchObject({
      filter_exp: "body.n > 1.0",
      evaluated: 5,
      summary: { passed: 1, filtered: 1, error: 1, skipped: 2 },
    });
    expect(result.results.map((r) => [r.event_id, r.stored_status, r.outcome])).toEqual([
      ["pass", "consumed", "passed"],
      ["drop", "filtered", "filtered"],
      ["broken", "consumed", "error"],
      ["handshake", "consumed", "skipped"],
      ["scrubbed", "consumed", "skipped"],
    ]);
    expect(result.results[2].error).toBeTruthy();
    expect(result.results[0]).not.toHaveProperty("error");
  });
});
