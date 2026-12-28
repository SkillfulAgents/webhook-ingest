/**
 * Conformance: every fixture in fixtures/hooks is a request, the endpoint it
 * goes to, and what the sender is answered and the receiver keeps. Adding a
 * service or an edge case is data: add it to scripts/generate-fixtures.ts and
 * run `npm run fixtures`.
 */

import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { MAX_BODY_BYTES } from "../src/body.js";
import {
  ingestWebhook,
  type IngestDelivery,
  type IngestDeps,
  type IngestEndpoint,
  type IngestLogEntry,
} from "../src/ingest.js";
import type { TeamsSigningKeys } from "../src/microsoft-teams.js";

const FIXTURES_DIR = fileURLToPath(new URL("./fixtures/hooks", import.meta.url));
const EXTERNAL_URL = "https://hooks.example.test";
const PATH_PREFIX = "/v1/hooks/";

interface FixtureRequest {
  method: string;
  path: string;
  headers: Record<string, string>;
  bodyBase64: string;
  nowSecs: number;
}

interface FixtureExpect {
  status: number;
  responseBody?: string;
  responseHeaders?: Record<string, string>;
  outcome?: string;
  kept: {
    count: number;
    envelope?: Record<string, unknown>;
    filtered?: true;
    absentKeys?: string[];
  };
}

interface Fixture {
  name: string;
  request: FixtureRequest;
  endpoint: IngestEndpoint | null;
  expect: FixtureExpect;
}

function loadFixtures(): Fixture[] {
  return readdirSync(FIXTURES_DIR, { withFileTypes: true })
    .filter((entry) => entry.isDirectory())
    .map((entry) => {
      const dir = join(FIXTURES_DIR, entry.name);
      const read = (file: string) => JSON.parse(readFileSync(join(dir, file), "utf8"));
      return {
        name: entry.name,
        request: read("request.json"),
        endpoint: read("endpoint.json"),
        expect: read("expect.json"),
      };
    });
}

const fixtures = loadFixtures();

/**
 * A minimal Request exposing what ingest reads, built by hand so a fixture
 * can pin headers fetch would refuse (content-length).
 */
function buildRequest(fx: FixtureRequest, bodyOverride?: Uint8Array): { request: Request; rawId: string } {
  const bytes = bodyOverride ?? new Uint8Array(Buffer.from(fx.bodyBase64, "base64"));
  const request = {
    method: fx.method,
    url: `${EXTERNAL_URL}${fx.path}`,
    headers: new Headers(fx.headers),
    body: null,
    arrayBuffer: async () => bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength),
  } as unknown as Request;
  return { request, rawId: fx.path.slice(PATH_PREFIX.length).split("?")[0] };
}

const noTeamsKeys: TeamsSigningKeys = {
  getKey: async () => {
    throw new Error("no Teams fixtures here");
  },
  endorsementsOf: () => [],
};

function harness(endpoint: IngestEndpoint | null, nowSecs: number, overrides: Partial<IngestDeps> = {}) {
  const kept: IngestDelivery[] = [];
  const logged: IngestLogEntry[] = [];
  const deps: IngestDeps = {
    lookupEndpoint: async (id) => (endpoint?.id === id ? endpoint : null),
    keep: (delivery) => {
      kept.push(delivery);
      return true;
    },
    publicUrl: (id, search) => `${EXTERNAL_URL}${PATH_PREFIX}${id}${search}`,
    teamsKeys: noTeamsKeys,
    nowSecs: () => nowSecs,
    log: (entry) => void logged.push(entry),
    ...overrides,
  };
  return { deps, kept, logged };
}

async function run(
  fx: FixtureRequest,
  endpoint: IngestEndpoint | null,
  overrides: Partial<IngestDeps> = {},
  body?: Uint8Array,
) {
  const h = harness(endpoint, fx.nowSecs, overrides);
  const { request, rawId } = buildRequest(fx, body);
  const result = await ingestWebhook(request, rawId, h.deps);
  return { ...h, ...result };
}

beforeEach(() => {
  // Deps are injected, so ingest must never touch the network: this also
  // proves an SNS SubscribeURL is never fetched.
  vi.stubGlobal(
    "fetch",
    vi.fn(() => {
      throw new Error("conformance harness: unexpected outbound fetch");
    }),
  );
});

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("ingest conformance", () => {
  it("has fixtures to run", () => {
    expect(fixtures.length).toBeGreaterThan(30);
  });

  for (const fixture of fixtures) {
    it(fixture.name, async () => {
      const { response, kept, outcome } = await run(fixture.request, fixture.endpoint);

      expect(response.status).toBe(fixture.expect.status);
      if (fixture.expect.responseBody !== undefined) expect(await response.text()).toBe(fixture.expect.responseBody);
      for (const [header, value] of Object.entries(fixture.expect.responseHeaders ?? {})) {
        expect(response.headers.get(header)).toBe(value);
      }

      if (fixture.expect.outcome !== undefined) expect(outcome).toBe(fixture.expect.outcome);

      expect(kept).toHaveLength(fixture.expect.kept.count);
      if (fixture.expect.kept.count > 0 && fixture.expect.kept.envelope) {
        const [delivery] = kept;
        expect(delivery.endpoint).toBe(fixture.endpoint);
        expect(delivery.envelope).toMatchObject(fixture.expect.kept.envelope);
        expect(delivery.filtered).toBe(fixture.expect.kept.filtered ?? false);
        for (const key of fixture.expect.kept.absentKeys ?? []) expect(delivery.envelope).not.toHaveProperty(key);
        expect(delivery.envelope.url).toBe(`${EXTERNAL_URL}${fixture.request.path}`);
      }
    });
  }
});

describe("ingest robustness", () => {
  const event = fixtures.find((f) => f.name === "no-handshake-first-delivery")!;
  const handshake = fixtures.find((f) => f.name === "slack-url-verification")!;
  const filtered = fixtures.find((f) => f.name === "linear-filter-drop")!;
  const unknownPath = "/v1/hooks/whep_00000000-0000-4000-8000-000000000000";

  it("rejects a body just over the cap with 413 and accepts one just under", async () => {
    const headers = Object.fromEntries(
      Object.entries(event.request.headers).filter(([name]) => name !== "content-length"),
    );
    const over = await run(
      { ...event.request, headers },
      event.endpoint,
      {},
      new Uint8Array(MAX_BODY_BYTES + 1).fill(0x61),
    );
    expect(over.response.status).toBe(413);
    expect(over.kept).toHaveLength(0);
    const under = await run(
      { ...event.request, headers },
      event.endpoint,
      {},
      new Uint8Array(MAX_BODY_BYTES).fill(0x61),
    );
    expect(under.response.status).toBe(200);
    expect(under.kept).toHaveLength(1);
  });

  it("cancels a stream body at the cap instead of buffering it whole", async () => {
    const chunk = new Uint8Array(64 * 1024).fill(0x61);
    let pulls = 0;
    const stream = new ReadableStream<Uint8Array>({
      pull(controller) {
        pulls++;
        controller.enqueue(chunk);
      },
    });
    const h = harness(event.endpoint, event.request.nowSecs);
    const request = new Request(`${EXTERNAL_URL}${event.request.path}`, {
      method: "POST",
      body: stream,
      duplex: "half",
    } as RequestInit);
    const { response } = await ingestWebhook(request, event.endpoint!.id, h.deps);
    expect(response.status).toBe(413);
    expect(h.kept).toHaveLength(0);
    expect(pulls).toBeLessThanOrEqual(Math.ceil((MAX_BODY_BYTES + 1) / chunk.byteLength) + 3);
  });

  it("still answers 413 when the oversized stream refuses to be cancelled", async () => {
    const stream = new ReadableStream<Uint8Array>({
      pull: (controller) => controller.enqueue(new Uint8Array(MAX_BODY_BYTES + 1)),
      cancel: () => Promise.reject(new Error("already gone")),
    });
    const h = harness(event.endpoint, event.request.nowSecs);
    const request = new Request(`${EXTERNAL_URL}${event.request.path}`, {
      method: "POST",
      body: stream,
      duplex: "half",
    } as RequestInit);
    const { response } = await ingestWebhook(request, event.endpoint!.id, h.deps);
    expect(response.status).toBe(413);
  });

  it("answers 400 when the body cannot be read", async () => {
    const stream = new ReadableStream<Uint8Array>({
      pull: (controller) => controller.error(new Error("sender hung up")),
    });
    const h = harness(event.endpoint, event.request.nowSecs);
    const request = new Request(`${EXTERNAL_URL}${event.request.path}`, {
      method: "POST",
      body: stream,
      duplex: "half",
    } as RequestInit);
    const { response, outcome } = await ingestWebhook(request, event.endpoint!.id, h.deps);
    expect(response.status).toBe(400);
    expect(outcome).toBe("bad_body");
  });

  it("keeps NUL-containing input NUL-free (Postgres jsonb refuses U+0000)", async () => {
    const { response, kept } = await run(
      { ...event.request, path: `${event.request.path}?x=%00ok` },
      event.endpoint,
      {},
      new Uint8Array([0x00]),
    );
    expect(response.status).toBe(200);
    expect(kept[0].envelope.body_encoding).toBe("base64");
    expect(kept[0].envelope.body).toBe(Buffer.from([0x00]).toString("base64"));
    expect(kept[0].envelope.query.x).toBe("ok");
    expect(JSON.stringify(kept[0].envelope)).not.toContain("\\u0000");
  });

  it("caps what it keeps of the headers", async () => {
    const many = Object.fromEntries(Array.from({ length: 100 }, (_, i) => [`x-h-${i}`, "v".repeat(2000)]));
    const { kept } = await run({ ...event.request, headers: many }, event.endpoint);
    expect(Object.keys(kept[0].envelope.headers)).toHaveLength(64);
    expect(new Set(Object.values(kept[0].envelope.headers).map((value) => value.length))).toEqual(new Set([1024]));
  });

  it("keeps a replayed identical request twice (no dedup)", async () => {
    const h = harness(event.endpoint, event.request.nowSecs);
    for (let i = 0; i < 2; i++) {
      const { request, rawId } = buildRequest(event.request);
      await ingestWebhook(request, rawId, h.deps);
    }
    expect(h.kept).toHaveLength(2);
  });

  it("answers a disabled endpoint exactly as an unknown one, and tells the caller which it was", async () => {
    const endpoint = { ...event.endpoint!, status: "disabled" };
    const disabled = await run(event.request, endpoint);
    const unknown = await run({ ...event.request, path: unknownPath }, event.endpoint);
    expect(disabled.response.status).toBe(404);
    expect(await disabled.response.text()).toBe(await unknown.response.text());
    expect(disabled.endpoint).toBe(endpoint);
    expect(unknown.endpoint).toBeNull();
    expect(disabled.logged.map((entry) => entry.event)).toEqual(["hooks_endpoint_disabled_hit"]);
    expect(unknown.logged).toEqual([]);
  });

  it.each(["%", "..%2F..%2Fetc", "", "whep_short"])(
    "answers 404 for the malformed id %j without looking it up",
    async (rawId) => {
      const lookupEndpoint = vi.fn(async () => event.endpoint);
      const { deps } = harness(event.endpoint, event.request.nowSecs, { lookupEndpoint });
      const { response } = await ingestWebhook(new Request(`${EXTERNAL_URL}/`), rawId, deps);
      expect(response.status).toBe(404);
      expect(lookupEndpoint).not.toHaveBeenCalled();
    },
  );

  it("answers 502 when the lookup fails", async () => {
    const { response, outcome } = await run(event.request, event.endpoint, {
      lookupEndpoint: async () => {
        throw new Error("db down");
      },
    });
    expect(response.status).toBe(502);
    expect(outcome).toBe("lookup_error");
  });

  it("works with no clock, limiter or log of its own", async () => {
    const { response, kept } = await run(event.request, event.endpoint, { nowSecs: undefined, log: undefined });
    expect(response.status).toBe(200);
    expect(Math.abs(Date.now() - Date.parse(kept[0].envelope.received_at))).toBeLessThan(60_000);
  });

  describe("rate limit", () => {
    it("answers 429 with retry-after over the limit, and keeps nothing", async () => {
      const { response, kept, outcome } = await run(event.request, event.endpoint, {
        rateLimit: { admit: () => false },
      });
      expect(response.status).toBe(429);
      expect(response.headers.get("retry-after")).toBe("60");
      expect(outcome).toBe("rate_limited");
      expect(kept).toHaveLength(0);
    });

    it("counts only endpoints that exist, by default", async () => {
      const admit = vi.fn(() => true);
      expect(
        (await run({ ...event.request, path: unknownPath }, event.endpoint, { rateLimit: { admit } })).response.status,
      ).toBe(404);
      expect(
        (await run(event.request, { ...event.endpoint!, status: "disabled" }, { rateLimit: { admit } })).response
          .status,
      ).toBe(404);
      expect(admit).not.toHaveBeenCalled();
      await run(event.request, event.endpoint, { rateLimit: { admit } });
      expect(admit).toHaveBeenCalledExactlyOnceWith(event.endpoint!.id);
    });

    it("spares the lookup when asked to count before it, but still never counts a malformed id", async () => {
      const admit = vi.fn(() => false);
      const lookupEndpoint = vi.fn(async () => event.endpoint);
      const options = { rateLimit: { beforeLookup: true, admit }, lookupEndpoint };
      expect((await run({ ...event.request, path: unknownPath }, null, options)).response.status).toBe(429);
      expect(admit).toHaveBeenCalledTimes(1);
      expect((await run({ ...event.request, path: "/v1/hooks/nope" }, null, options)).response.status).toBe(404);
      expect(admit).toHaveBeenCalledTimes(1);
      expect(lookupEndpoint).not.toHaveBeenCalled();
    });

    it("counts once per request when it counts before the lookup", async () => {
      const admit = vi.fn(async () => true);
      expect(
        (await run(event.request, event.endpoint, { rateLimit: { beforeLookup: true, admit } })).response.status,
      ).toBe(200);
      expect(admit).toHaveBeenCalledTimes(1);
    });

    it.each([true, false])("admits the request when the limiter throws (beforeLookup: %s)", async (beforeLookup) => {
      const admit = () => {
        throw new Error("limiter unavailable");
      };
      const { response, logged } = await run(event.request, event.endpoint, { rateLimit: { beforeLookup, admit } });
      expect(response.status).toBe(200);
      expect(logged[0]).toMatchObject({ event: "hooks_endpoint_rate_limit_error", endpoint_id: event.endpoint!.id });
    });
  });

  describe("a delivery that cannot be kept", () => {
    it("gives the sender the caller's answer", async () => {
      const busy = new Response("later", { status: 503, headers: { "retry-after": "60" } });
      const { response, outcome } = await run(event.request, event.endpoint, { keep: () => busy });
      expect(response).toBe(busy);
      expect(outcome).toBe("not_kept");
    });

    it.each([
      async () => false,
      async () => {
        throw new Error("storage disconnected");
      },
    ])("is answered 502 when there is none", async (keep) => {
      const { response, outcome } = await run(event.request, event.endpoint, { keep });
      expect(response.status).toBe(502);
      expect(outcome).toBe("not_kept");
    });

    it.each([
      async () => false,
      async () => {
        throw new Error("storage disconnected");
      },
    ])("never breaks a registration handshake", async (keep) => {
      const { response, outcome, logged } = await run(handshake.request, handshake.endpoint, { keep });
      expect(response.status).toBe(200);
      expect(await response.text()).toBe(handshake.expect.responseBody);
      expect(outcome).toBe("handshake");
      expect(logged.map((entry) => entry.event)).toContain("hooks_handshake_store_failed");
    });

    it("is still acknowledged when the filter withheld it: a retry would be filtered again", async () => {
      const { response, outcome } = await run(filtered.request, filtered.endpoint, { keep: () => false });
      expect(response.status).toBe(200);
      expect(outcome).toBe("filtered");
    });
  });

  it("never logs a body, a header value or a secret", async () => {
    for (const fixture of fixtures) {
      const { logged } = await run(fixture.request, fixture.endpoint);
      const text = JSON.stringify(logged);
      const secret = (fixture.endpoint?.verification as { secret?: string } | null)?.secret;
      if (secret) expect(text).not.toContain(secret);
      for (const [name, value] of Object.entries(fixture.request.headers)) {
        if (/signature|hmac/i.test(name) && value.trim().length > 8) expect(text).not.toContain(value);
      }
    }
  });

  type Mutation = { label: string; mutate: (fx: FixtureRequest) => FixtureRequest };
  const mutations: Mutation[] = [
    {
      label: "body byte flipped",
      mutate: (fx) => {
        const bytes = Buffer.from(fx.bodyBase64, "base64");
        if (bytes.length > 0) bytes[0] = bytes[0] ^ 0xff;
        return { ...fx, bodyBase64: bytes.toString("base64") };
      },
    },
    { label: "all headers dropped", mutate: (fx) => ({ ...fx, headers: {} }) },
    {
      label: "garbage query appended",
      mutate: (fx) => ({ ...fx, path: `${fx.path}${fx.path.includes("?") ? "&" : "?"}%00fuzz=%ff%fe&challenge` }),
    },
    { label: "method swapped to PUT", mutate: (fx) => ({ ...fx, method: "PUT" }) },
    {
      label: "body replaced with truncated JSON",
      mutate: (fx) => ({ ...fx, bodyBase64: Buffer.from('{"unterminated":').toString("base64") }),
    },
    {
      label: "signature-ish headers set to garbage",
      mutate: (fx) => ({
        ...fx,
        headers: Object.fromEntries(
          Object.entries(fx.headers).map(([k, v]) => [k, /signature|timestamp/i.test(k) ? ",,v1,== garbage" : v]),
        ),
      }),
    },
  ];

  for (const mutation of mutations) {
    it(`survives: ${mutation.label}`, async () => {
      for (const fixture of fixtures) {
        const { response, kept } = await run(mutation.mutate(fixture.request), fixture.endpoint);
        expect(response.status, `${fixture.name} under "${mutation.label}" returned ${response.status}`).toBeLessThan(
          500,
        );
        expect(response.status).toBeGreaterThanOrEqual(200);
        // A flipped body never verifies.
        if (mutation.label === "body byte flipped" && fixture.request.bodyBase64.length > 0) {
          for (const stored of kept) {
            if (stored.envelope.kind === "event" && fixture.endpoint?.verification) {
              expect(stored.envelope.verified, `${fixture.name}: flipped body must not verify`).toBe(false);
            }
          }
        }
      }
    });
  }
});
