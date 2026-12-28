/**
 * Deterministic generator for the conformance fixtures in test/fixtures/hooks,
 * which test/conformance.test.ts runs. Run manually, output committed:
 *
 *   npm run fixtures
 *
 * Every fixture folder holds request.json / endpoint.json / expect.json /
 * README.md. Bodies travel as base64 so multibyte/CRLF/binary payloads stay
 * byte-exact. Where a provider publishes a worked signature example (GitHub),
 * this script ASSERTS our generated value matches it — a drift check on the
 * reference implementation itself. Other signatures are produced with
 * node:crypto reference code per each provider's documented recipe; vectors
 * signed by the vendors' own SDKs would be stronger still.
 *
 * All secrets are obviously-fake harness constants. Timestamps are pinned
 * (nowSecs in request.json) — the ingest handler takes an injected clock.
 */

import { createHmac, createHash } from "node:crypto";
import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const OUT_DIR = join(dirname(fileURLToPath(import.meta.url)), "../test/fixtures/hooks");

/** Must match the public URL the conformance runner hands to ingest. */
const EXTERNAL_URL = "https://hooks.example.test";
/** Pinned "now" for every fixture unless overridden. */
const NOW_SECS = 1_720_000_000;

/** Deterministic whep_ token per fixture name (md5 → uuid-v4-shaped). */
function tokenFor(name: string): string {
  const hex = createHash("md5").update(`hooks-fixture:${name}`).digest("hex");
  const uuid =
    hex.slice(0, 8) +
    "-" +
    hex.slice(8, 12) +
    "-4" +
    hex.slice(13, 16) +
    "-8" +
    hex.slice(17, 20) +
    "-" +
    hex.slice(20, 32);
  return `whep_${uuid}`;
}

function hookUrl(token: string, search = ""): string {
  return `${EXTERNAL_URL}/v1/hooks/${token}${search}`;
}

const hmacHex = (secret: string | Buffer, msg: string | Buffer) =>
  createHmac("sha256", secret).update(msg).digest("hex");
const hmacB64 = (secret: string | Buffer, msg: string | Buffer) =>
  createHmac("sha256", secret).update(msg).digest("base64");

type Fixture = {
  name: string;
  readme: string;
  request: {
    method: string;
    /** Path + search, exactly as sent (raw, percent-encoding preserved). */
    path: string;
    headers: Record<string, string>;
    bodyBase64: string;
    nowSecs: number;
  };
  /** The endpoint the lookup answers; null for an unknown id. */
  endpoint: {
    id: string;
    name: string;
    status: string;
    verification: unknown;
    filterExp: string | null;
  } | null;
  expect: {
    status: number;
    /** Exact response body string (challenge echoes). */
    responseBody?: string;
    /** Subset match on response headers. */
    responseHeaders?: Record<string, string>;
    kept: {
      count: number;
      /** Subset match on the envelope. */
      envelope?: Record<string, unknown>;
      /** The filter withheld it. */
      filtered?: true;
      /** Envelope keys that must be ABSENT (e.g. no filter annotation). */
      absentKeys?: string[];
    };
    outcome?: string;
  };
};

const fixtures: Fixture[] = [];

function addFixture(f: Omit<Fixture, "endpoint"> & { endpoint: Fixture["endpoint"] }): void {
  fixtures.push(f);
}

function endpointRow(name: string, verification: unknown = null, status = "active") {
  return {
    id: tokenFor(name),
    name: `harness: ${name}`,
    status,
    verification,
    filterExp: null as string | null,
  };
}

const b64 = (data: string | Buffer) => Buffer.from(data).toString("base64");

// ============================================================================
// Signature matrix
// ============================================================================

{
  // GitHub — the one provider with a published worked example; assert it.
  // https://docs.github.com/en/webhooks/using-webhooks/validating-webhook-deliveries
  const name = "github-basic";
  const secret = "It's a Secret to Everybody";
  const body = "Hello, World!";
  const sig = hmacHex(secret, body);
  const documented = "757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17";
  if (sig !== documented) {
    throw new Error(`GitHub docs vector mismatch: got ${sig}`);
  }
  addFixture({
    name,
    readme: `# github-basic

Provenance: GitHub webhook validation docs worked example —
https://docs.github.com/en/webhooks/using-webhooks/validating-webhook-deliveries
(secret "It's a Secret to Everybody", payload "Hello, World!", documented digest
757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17). The
generator script ASSERTS the computed signature equals the documented value —
this fixture cross-validates the reference implementation against the vendor.

Knobs: hex · {body} · sha256= prefix · no timestamp (no replay window).`,
    request: {
      method: "POST",
      path: `/v1/hooks/${tokenFor(name)}`,
      headers: {
        "content-type": "text/plain",
        "x-hub-signature-256": `sha256=${sig}`,
      },
      bodyBase64: b64(body),
      nowSecs: NOW_SECS,
    },
    endpoint: endpointRow(name, {
      algorithm: "hmac-sha256",
      encoding: "hex",
      header: "x-hub-signature-256",
      prefix: "sha256=",
      template: "{body}",
      secret,
    }),
    expect: {
      status: 200,
      kept: { count: 1, envelope: { kind: "event", verified: true, body_encoding: "utf8" } },
    },
  });
}

{
  // Standard Webhooks / svix — spec example vector.
  const name = "standard-webhooks-basic";
  const secret = "MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw"; // key = base64-decoded
  const msgId = "msg_p5jXN8AQM9LWM0D4loKWxJek";
  const timestamp = "1614265330";
  const body = '{"test": 2432232314}';
  const sig = hmacB64(Buffer.from(secret, "base64"), `${msgId}.${timestamp}.${body}`);
  addFixture({
    name,
    readme: `# standard-webhooks-basic

Provenance: Standard Webhooks spec / svix docs example
(https://www.standardwebhooks.com/ — secret whsec_${secret},
msg id ${msgId}, timestamp ${timestamp}, payload {"test": 2432232314}).
Signature generated with node:crypto per the spec recipe
(HMAC-SHA256 over "{id}.{timestamp}.{body}" with the base64-decoded secret).

Knobs: base64 · {webhook_id}.{timestamp}.{body} · "v1," scheme prefix ·
secret_encoding=base64 · pinned now inside tolerance of the vector timestamp.`,
    request: {
      method: "POST",
      path: `/v1/hooks/${tokenFor(name)}`,
      headers: {
        "content-type": "application/json",
        "webhook-id": msgId,
        "webhook-timestamp": timestamp,
        "webhook-signature": `v1,${sig}`,
      },
      bodyBase64: b64(body),
      nowSecs: Number(timestamp) + 60,
    },
    endpoint: endpointRow(name, {
      algorithm: "hmac-sha256",
      encoding: "base64",
      header: "webhook-signature",
      template: "{webhook_id}.{timestamp}.{body}",
      timestamp_header: "webhook-timestamp",
      webhook_id_header: "webhook-id",
      secret,
      secret_encoding: "base64",
    }),
    expect: {
      status: 200,
      kept: { count: 1, envelope: { kind: "event", verified: true } },
    },
  });

  // Multi-signature list: second of two entries matches (key rotation).
  const wrongSig = hmacB64(Buffer.from(secret, "base64"), "different message entirely");
  addFixture({
    name: "standard-webhooks-multisig",
    readme: `# standard-webhooks-multisig

Provenance: same vector as standard-webhooks-basic; the header carries a
space-separated list where only the SECOND "v1," entry matches (key-rotation
shape per the Standard Webhooks spec). Pins any-of matching.`,
    request: {
      method: "POST",
      path: `/v1/hooks/${tokenFor("standard-webhooks-multisig")}`,
      headers: {
        "content-type": "application/json",
        "webhook-id": msgId,
        "webhook-timestamp": timestamp,
        "webhook-signature": `v1,${wrongSig} v1,${sig}`,
      },
      bodyBase64: b64(body),
      nowSecs: Number(timestamp) + 60,
    },
    endpoint: endpointRow("standard-webhooks-multisig", {
      algorithm: "hmac-sha256",
      encoding: "base64",
      header: "webhook-signature",
      template: "{webhook_id}.{timestamp}.{body}",
      timestamp_header: "webhook-timestamp",
      webhook_id_header: "webhook-id",
      secret,
      secret_encoding: "base64",
    }),
    expect: {
      status: 200,
      kept: { count: 1, envelope: { kind: "event", verified: true } },
    },
  });
}

{
  // Stripe — structured "t=...,v1=..." header, embedded timestamp.
  const name = "stripe-basic";
  const secret = "whsec_harness_stripe_secret";
  const body = '{"id":"evt_harness_0001","object":"event","type":"payment_intent.succeeded"}';
  const t = String(NOW_SECS - 30);
  const sig = hmacHex(secret, `${t}.${body}`);
  const profile = {
    algorithm: "hmac-sha256",
    encoding: "hex",
    header: "stripe-signature",
    template: "{timestamp}.{body}",
    secret,
  };
  addFixture({
    name,
    readme: `# stripe-basic

Provenance: Stripe's documented scheme (https://docs.stripe.com/webhooks —
"Verify webhook signatures manually"): signed_payload = "{timestamp}.{body}",
HMAC-SHA256 hex, header "Stripe-Signature: t=<ts>,v1=<sig>". Signature
generated with node:crypto per that recipe.

Knobs: hex · {timestamp}.{body} · structured t=/v1= header parsing with the
replay timestamp embedded in the signature header itself.`,
    request: {
      method: "POST",
      path: `/v1/hooks/${tokenFor(name)}`,
      headers: {
        "content-type": "application/json",
        "stripe-signature": `t=${t},v1=${sig}`,
      },
      bodyBase64: b64(body),
      nowSecs: NOW_SECS,
    },
    endpoint: endpointRow(name, profile),
    expect: {
      status: 200,
      kept: { count: 1, envelope: { kind: "event", verified: true } },
    },
  });

  const wrong = hmacHex(secret, `${t}.tampered`);
  addFixture({
    name: "stripe-rotation",
    readme: `# stripe-rotation

Provenance: same recipe as stripe-basic; header carries TWO v1 entries
(t=<ts>,v1=<stale-key sig>,v1=<current sig>) as Stripe sends during signing-
secret rotation. Pins that the SECOND v1 entry matching is sufficient.`,
    request: {
      method: "POST",
      path: `/v1/hooks/${tokenFor("stripe-rotation")}`,
      headers: {
        "content-type": "application/json",
        "stripe-signature": `t=${t},v1=${wrong},v1=${sig}`,
      },
      bodyBase64: b64(body),
      nowSecs: NOW_SECS,
    },
    endpoint: endpointRow("stripe-rotation", profile),
    expect: {
      status: 200,
      kept: { count: 1, envelope: { kind: "event", verified: true } },
    },
  });
}

{
  // Slack — form-encoded body, "v0=" prefix, v0:{timestamp}:{body} template.
  const name = "slack-event";
  const secret = "8f742231b10e8888abcd99yyyzzz85a5"; // Slack docs tutorial constant
  const body =
    "token=harness0token&team_id=T1DC2JH3J&team_domain=testteamnow&channel_id=C2CD22Q0U&command=%2Fweather&text=94070";
  const ts = String(NOW_SECS - 10);
  const sig = hmacHex(secret, `v0:${ts}:${body}`);
  const profile = {
    algorithm: "hmac-sha256",
    encoding: "hex",
    header: "x-slack-signature",
    prefix: "v0=",
    template: "v0:{timestamp}:{body}",
    timestamp_header: "x-slack-request-timestamp",
    secret,
  };
  addFixture({
    name,
    readme: `# slack-event

Provenance: Slack "Verifying requests from Slack" docs recipe
(https://api.slack.com/authentication/verifying-requests-from-slack) with the
tutorial's example signing secret and form body; basestring
"v0:{timestamp}:{body}", HMAC-SHA256 hex, header "X-Slack-Signature: v0=...".
Signature generated with node:crypto per that recipe.

Knobs: hex · v0:{timestamp}:{body} · v0= prefix · form-encoded body ·
timestamp header replay window.`,
    request: {
      method: "POST",
      path: `/v1/hooks/${tokenFor(name)}`,
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        "x-slack-request-timestamp": ts,
        "x-slack-signature": `v0=${sig}`,
      },
      bodyBase64: b64(body),
      nowSecs: NOW_SECS,
    },
    endpoint: endpointRow(name, profile),
    expect: {
      status: 200,
      kept: { count: 1, envelope: { kind: "event", verified: true, body_encoding: "utf8" } },
    },
  });

  // Timestamp boundary + staleness pins on the same profile.
  const mk = (fixName: string, tsOffset: number, ok: boolean, readme: string) => {
    const ts2 = String(NOW_SECS + tsOffset);
    const sig2 = hmacHex(secret, `v0:${ts2}:${body}`);
    addFixture({
      name: fixName,
      readme,
      request: {
        method: "POST",
        path: `/v1/hooks/${tokenFor(fixName)}`,
        headers: {
          "content-type": "application/x-www-form-urlencoded",
          "x-slack-request-timestamp": ts2,
          "x-slack-signature": `v0=${sig2}`,
        },
        bodyBase64: b64(body),
        nowSecs: NOW_SECS,
      },
      endpoint: endpointRow(fixName, profile),
      expect: ok
        ? { status: 200, kept: { count: 1, envelope: { kind: "event", verified: true } } }
        : { status: 401, kept: { count: 0 }, outcome: "signature_rejected" },
    });
  };
  mk(
    "timestamp-stale",
    -301,
    false,
    `# timestamp-stale\n\nSlack-profile request whose timestamp is 301s old (tolerance 300s) →\n401, nothing kept. Correctly signed — only the replay\nwindow fails.`,
  );
  mk(
    "timestamp-boundary",
    -300,
    true,
    `# timestamp-boundary\n\nTimestamp EXACTLY at the 300s tolerance boundary → passes (window is\ninclusive). Pins the boundary so an off-by-one can't silently reject.`,
  );
  mk(
    "timestamp-future-skew",
    200,
    true,
    `# timestamp-future-skew\n\nTimestamp 200s in the FUTURE (sender clock ahead) but within tolerance →\npasses. The window is symmetric (abs(now - ts)).`,
  );
}

{
  // Zoom — same knob shape as Slack (proves knob reuse), different headers.
  const name = "zoom-event";
  const secret = "harness_zoom_webhook_secret_token";
  const body = '{"event":"meeting.started","payload":{"object":{"id":"987654321"}}}';
  const ts = String(NOW_SECS - 5);
  const sig = hmacHex(secret, `v0:${ts}:${body}`);
  addFixture({
    name,
    readme: `# zoom-event

Provenance: Zoom "Verify webhook events" docs recipe
(message = "v0:{x-zm-request-timestamp}:{body}", HMAC-SHA256 hex, header
"x-zm-signature: v0=<sig>"). Same knob shape as Slack — proves the generic
profile covers both without provider-specific code.`,
    request: {
      method: "POST",
      path: `/v1/hooks/${tokenFor(name)}`,
      headers: {
        "content-type": "application/json",
        "x-zm-request-timestamp": ts,
        "x-zm-signature": `v0=${sig}`,
      },
      bodyBase64: b64(body),
      nowSecs: NOW_SECS,
    },
    endpoint: endpointRow(name, {
      algorithm: "hmac-sha256",
      encoding: "hex",
      header: "x-zm-signature",
      prefix: "v0=",
      template: "v0:{timestamp}:{body}",
      timestamp_header: "x-zm-request-timestamp",
      secret,
    }),
    expect: {
      status: 200,
      kept: { count: 1, envelope: { kind: "event", verified: true } },
    },
  });
}

{
  // Shopify — base64 of {body}.
  const name = "shopify-order";
  const secret = "harness_shopify_shared_secret";
  const body = '{"id":820982911946154508,"email":"jon@example.com","total_price":"11.00"}';
  addFixture({
    name,
    readme: `# shopify-order

Provenance: Shopify webhook verification docs recipe (HMAC-SHA256 over the raw
body, base64, header "X-Shopify-Hmac-Sha256"). Signature generated with
node:crypto per that recipe.

Knobs: base64 · {body} · no prefix · no timestamp.`,
    request: {
      method: "POST",
      path: `/v1/hooks/${tokenFor(name)}`,
      headers: {
        "content-type": "application/json",
        "x-shopify-hmac-sha256": hmacB64(secret, body),
      },
      bodyBase64: b64(body),
      nowSecs: NOW_SECS,
    },
    endpoint: endpointRow(name, {
      algorithm: "hmac-sha256",
      encoding: "base64",
      header: "x-shopify-hmac-sha256",
      template: "{body}",
      secret,
    }),
    expect: {
      status: 200,
      kept: { count: 1, envelope: { kind: "event", verified: true } },
    },
  });
}

{
  // Linear — hex {body}; replay timestamp lives INSIDE the JSON body.
  const name = "linear-issue";
  const secret = "harness_linear_signing_secret";
  const body = `{"action":"create","type":"Issue","webhookTimestamp":${(NOW_SECS - 86_400) * 1000},"data":{"id":"lin_harness"}}`;
  addFixture({
    name,
    readme: `# linear-issue

Provenance: Linear webhook docs recipe (HMAC-SHA256 hex of the raw body in the
"linear-signature" header; replay timestamp is a webhookTimestamp FIELD INSIDE
the body). Known-limitation ledger entry: the signature verifies but the
engine's replay window only reads headers, so a day-old webhookTimestamp still
passes — pinned here so the limitation is explicit, not accidental.`,
    request: {
      method: "POST",
      path: `/v1/hooks/${tokenFor(name)}`,
      headers: {
        "content-type": "application/json",
        "linear-signature": hmacHex(secret, body),
      },
      bodyBase64: b64(body),
      nowSecs: NOW_SECS,
    },
    endpoint: endpointRow(name, {
      algorithm: "hmac-sha256",
      encoding: "hex",
      header: "linear-signature",
      template: "{body}",
      secret,
    }),
    expect: {
      status: 200,
      kept: { count: 1, envelope: { kind: "event", verified: true } },
    },
  });
}

{
  // Square — {url}{body} template ({url} var).
  const name = "square-payment";
  const secret = "harness_square_signature_key";
  const body = '{"merchant_id":"MH5HARNESS","type":"payment.created","data":{"id":"pay_1"}}';
  const url = hookUrl(tokenFor(name));
  addFixture({
    name,
    readme: `# square-payment

Provenance: Square webhook signature docs recipe (HMAC-SHA256 base64 over
notification_url + raw body, header "x-square-hmacsha256-signature").
Exercises the {url} template variable — the sender signs the URL WE minted, so
url-inclusive schemes work at our edge.`,
    request: {
      method: "POST",
      path: `/v1/hooks/${tokenFor(name)}`,
      headers: {
        "content-type": "application/json",
        "x-square-hmacsha256-signature": hmacB64(secret, `${url}${body}`),
      },
      bodyBase64: b64(body),
      nowSecs: NOW_SECS,
    },
    endpoint: endpointRow(name, {
      algorithm: "hmac-sha256",
      encoding: "base64",
      header: "x-square-hmacsha256-signature",
      template: "{url}{body}",
      secret,
    }),
    expect: {
      status: 200,
      kept: { count: 1, envelope: { kind: "event", verified: true } },
    },
  });
}

{
  // HubSpot v3 — {method}{url}{body}{timestamp} with MILLISECOND timestamp.
  const name = "hubspot-v3";
  const secret = "harness_hubspot_client_secret";
  const body = '[{"eventId":1,"subscriptionType":"contact.creation"}]';
  const tsMs = String(NOW_SECS * 1000 - 5000);
  const url = hookUrl(tokenFor(name));
  addFixture({
    name,
    readme: `# hubspot-v3

Provenance: HubSpot v3 request-signature docs recipe (HMAC-SHA256 base64 over
method + URL + body + x-hubspot-request-timestamp, timestamp in MILLISECONDS,
5-minute tolerance). Exercises the {method} and {url} template variables and
the millisecond-timestamp normalization in the replay window.`,
    request: {
      method: "POST",
      path: `/v1/hooks/${tokenFor(name)}`,
      headers: {
        "content-type": "application/json",
        "x-hubspot-request-timestamp": tsMs,
        "x-hubspot-signature-v3": hmacB64(secret, `POST${url}${body}${tsMs}`),
      },
      bodyBase64: b64(body),
      nowSecs: NOW_SECS,
    },
    endpoint: endpointRow(name, {
      algorithm: "hmac-sha256",
      encoding: "base64",
      header: "x-hubspot-signature-v3",
      template: "{method}{url}{body}{timestamp}",
      timestamp_header: "x-hubspot-request-timestamp",
      secret,
    }),
    expect: {
      status: 200,
      kept: { count: 1, envelope: { kind: "event", verified: true } },
    },
  });
}

// ============================================================================
// Handshake matrix
// ============================================================================

{
  const challengeValue = "3eZbrw1aBm2rZgRNFdxV2595E9CY3gmdALWMmHkvFXO7tYXAYM8P";
  const slackBody = JSON.stringify({
    token: "harness-slack-token",
    challenge: challengeValue,
    type: "url_verification",
  });
  addFixture({
    name: "slack-url-verification",
    readme: `# slack-url-verification

Provenance: Slack Events API "url_verification" handshake (docs example
challenge string). POST JSON {type:"url_verification", challenge} → echo the
challenge, and a kind:"handshake" row is stored so registration is auditable.`,
    request: {
      method: "POST",
      path: `/v1/hooks/${tokenFor("slack-url-verification")}`,
      headers: { "content-type": "application/json" },
      bodyBase64: b64(slackBody),
      nowSecs: NOW_SECS,
    },
    endpoint: endpointRow("slack-url-verification"),
    expect: {
      status: 200,
      responseBody: challengeValue,
      responseHeaders: {
        "content-type": "text/plain; charset=utf-8",
        "x-content-type-options": "nosniff",
      },
      kept: {
        count: 1,
        envelope: { kind: "handshake", handshake_type: "slack_url_verification", verified: false },
      },
    },
  });

  // Same handshake but the endpoint HAS a profile — must still be answered
  // (handshake precedes verification; pins the ordering).
  addFixture({
    name: "slack-url-verification-with-profile",
    readme: `# slack-url-verification-with-profile

Same Slack handshake as slack-url-verification, but the endpoint has a
verification profile configured and the request is UNSIGNED. Pins the
ordering: the handshake auto-responder runs BEFORE verification, so
registration still succeeds after a secret is attached.`,
    request: {
      method: "POST",
      path: `/v1/hooks/${tokenFor("slack-url-verification-with-profile")}`,
      headers: { "content-type": "application/json" },
      bodyBase64: b64(slackBody),
      nowSecs: NOW_SECS,
    },
    endpoint: endpointRow("slack-url-verification-with-profile", {
      algorithm: "hmac-sha256",
      encoding: "hex",
      header: "x-slack-signature",
      prefix: "v0=",
      template: "v0:{timestamp}:{body}",
      timestamp_header: "x-slack-request-timestamp",
      secret: "harness-signing-secret",
    }),
    expect: {
      status: 200,
      responseBody: challengeValue,
      kept: {
        count: 1,
        envelope: { kind: "handshake", handshake_type: "slack_url_verification", verified: false },
      },
    },
  });
}

addFixture({
  name: "dropbox-challenge",
  readme: `# dropbox-challenge

Provenance: Dropbox webhook docs — verification request is
GET ?challenge=<value>; the app must echo the value with
Content-Type: text/plain and X-Content-Type-Options: nosniff (both are
Dropbox's own documented requirements).`,
  request: {
    method: "GET",
    path: `/v1/hooks/${tokenFor("dropbox-challenge")}?challenge=abc123harness456`,
    headers: {},
    bodyBase64: "",
    nowSecs: NOW_SECS,
  },
  endpoint: endpointRow("dropbox-challenge"),
  expect: {
    status: 200,
    responseBody: "abc123harness456",
    responseHeaders: {
      "content-type": "text/plain; charset=utf-8",
      "x-content-type-options": "nosniff",
    },
    kept: {
      count: 1,
      envelope: { kind: "handshake", handshake_type: "dropbox_challenge" },
    },
  },
});

addFixture({
  name: "meta-hub-challenge",
  readme: `# meta-hub-challenge

Provenance: Meta (Graph API) webhook docs — verification request is
GET ?hub.mode=subscribe&hub.challenge=<int>&hub.verify_token=<token>; docs
example challenge 1158201444. We echo hub.challenge UNCONDITIONALLY: the
capability URL is our gate; hub.verify_token is the registrant's own check.`,
  request: {
    method: "GET",
    path: `/v1/hooks/${tokenFor("meta-hub-challenge")}?hub.mode=subscribe&hub.challenge=1158201444&hub.verify_token=meatyhamhock`,
    headers: {},
    bodyBase64: "",
    nowSecs: NOW_SECS,
  },
  endpoint: endpointRow("meta-hub-challenge"),
  expect: {
    status: 200,
    responseBody: "1158201444",
    kept: {
      count: 1,
      envelope: { kind: "handshake", handshake_type: "meta_hub_challenge" },
    },
  },
});

addFixture({
  name: "msgraph-validation-token",
  readme: `# msgraph-validation-token

Provenance: Microsoft Graph change-notification docs — subscription
validation POSTs ?validationToken=<url-encoded text>; the endpoint must echo
the URL-DECODED token as text/plain within 10s. Token here contains %20 and
"+" (both decode to a space in a query string) to pin the decoding path.`,
  request: {
    method: "POST",
    path: `/v1/hooks/${tokenFor("msgraph-validation-token")}?validationToken=Validation%3A%20Testing+client%20application`,
    headers: { "content-type": "text/plain" },
    bodyBase64: "",
    nowSecs: NOW_SECS,
  },
  endpoint: endpointRow("msgraph-validation-token"),
  expect: {
    status: 200,
    responseBody: "Validation: Testing client application",
    responseHeaders: { "content-type": "text/plain; charset=utf-8" },
    kept: {
      count: 1,
      envelope: { kind: "handshake", handshake_type: "msgraph_validation_token" },
    },
  },
});

addFixture({
  name: "challenge-xss-reflection",
  readme: `# challenge-xss-reflection

Adversarial: a challenge echo is attacker-controlled reflection. The value
(<script>...</script>) must be echoed VERBATIM (registrations depend on exact
echo) but always as text/plain with X-Content-Type-Options: nosniff so no
browser will ever execute it.`,
  request: {
    method: "GET",
    path: `/v1/hooks/${tokenFor("challenge-xss-reflection")}?challenge=%3Cscript%3Ealert(1)%3C%2Fscript%3E`,
    headers: {},
    bodyBase64: "",
    nowSecs: NOW_SECS,
  },
  endpoint: endpointRow("challenge-xss-reflection"),
  expect: {
    status: 200,
    responseBody: "<script>alert(1)</script>",
    responseHeaders: {
      "content-type": "text/plain; charset=utf-8",
      "x-content-type-options": "nosniff",
    },
    kept: { count: 1, envelope: { kind: "handshake" } },
  },
});

addFixture({
  name: "zoom-url-validation",
  readme: `# zoom-url-validation

Deferred-class handshake: Zoom's endpoint.url_validation expects an
encryptedToken HMAC'd with a pre-shared secret we don't have at registration
time. Pinned v1 behavior: the attempt is recorded as a handshake row and the
response is a generic 200 {"ok":true} WITHOUT encryptedToken — Zoom
registration fails visibly on Zoom's side instead of silently succeeding.`,
  request: {
    method: "POST",
    path: `/v1/hooks/${tokenFor("zoom-url-validation")}`,
    headers: { "content-type": "application/json" },
    bodyBase64: b64(
      JSON.stringify({ event: "endpoint.url_validation", payload: { plainToken: "qgg8vlvZRS6UYooatFL8Aw" } }),
    ),
    nowSecs: NOW_SECS,
  },
  endpoint: endpointRow("zoom-url-validation"),
  expect: {
    status: 200,
    responseBody: '{"ok":true}',
    kept: {
      count: 1,
      envelope: { kind: "handshake", handshake_type: "zoom_url_validation" },
    },
  },
});

addFixture({
  name: "sns-subscription-confirmation",
  readme: `# sns-subscription-confirmation

Deferred-class handshake: AWS SNS SubscriptionConfirmation asks the receiver
to FETCH SubscribeURL — an SSRF vector, deliberately unsupported in v1. Pinned
behavior: recognized via the x-amz-sns-message-type header, recorded as a
handshake row, answered 200 {"ok":true}, and SubscribeURL is NEVER fetched
(the conformance runner stubs global fetch to prove no outbound request).`,
  request: {
    method: "POST",
    path: `/v1/hooks/${tokenFor("sns-subscription-confirmation")}`,
    headers: {
      "content-type": "text/plain; charset=UTF-8",
      "x-amz-sns-message-type": "SubscriptionConfirmation",
    },
    bodyBase64: b64(
      JSON.stringify({
        Type: "SubscriptionConfirmation",
        Token: "harness-token",
        SubscribeURL: "https://sns.us-east-1.amazonaws.com/?Action=ConfirmSubscription",
      }),
    ),
    nowSecs: NOW_SECS,
  },
  endpoint: endpointRow("sns-subscription-confirmation"),
  expect: {
    status: 200,
    responseBody: '{"ok":true}',
    kept: {
      count: 1,
      envelope: { kind: "handshake", handshake_type: "sns_subscription_confirmation" },
    },
  },
});

addFixture({
  name: "no-handshake-first-delivery",
  readme: `# no-handshake-first-delivery

The majority case: providers like Stripe/GitHub/Linear send no registration
handshake — the first delivery is an ordinary event. No profile configured →
stored as kind:"event", verified:false (capability URL only).`,
  request: {
    method: "POST",
    path: `/v1/hooks/${tokenFor("no-handshake-first-delivery")}`,
    headers: { "content-type": "application/json" },
    bodyBase64: b64('{"hello":"world","n":1}'),
    nowSecs: NOW_SECS,
  },
  endpoint: endpointRow("no-handshake-first-delivery"),
  expect: {
    status: 200,
    kept: {
      count: 1,
      envelope: { kind: "event", verified: false, body_encoding: "utf8" },
    },
  },
});

// ============================================================================
// Adversarial & byte-exactness
// ============================================================================

{
  const secret = "harness-signing-secret";
  const profile = {
    algorithm: "hmac-sha256",
    encoding: "hex",
    header: "x-harness-signature",
    template: "{body}",
    secret,
  };
  const signed = (name: string, bodyBuf: Buffer) => ({
    name,
    profile,
    sig: hmacHex(secret, bodyBuf),
    bodyBuf,
  });

  {
    // Tampered body: signed over one body, delivered with one byte flipped.
    const original = Buffer.from('{"amount":100}');
    const sig = hmacHex(secret, original);
    const tampered = Buffer.from('{"amount":900}');
    addFixture({
      name: "tampered-body",
      readme: `# tampered-body\n\nSignature computed over {"amount":100}; delivered body says 900. → 401,\nnothing kept.`,
      request: {
        method: "POST",
        path: `/v1/hooks/${tokenFor("tampered-body")}`,
        headers: { "content-type": "application/json", "x-harness-signature": sig },
        bodyBase64: tampered.toString("base64"),
        nowSecs: NOW_SECS,
      },
      endpoint: endpointRow("tampered-body", profile),
      expect: { status: 401, kept: { count: 0 }, outcome: "signature_rejected" },
    });
  }

  {
    const body = Buffer.from('{"ok":true}');
    addFixture({
      name: "wrong-secret",
      readme: `# wrong-secret\n\nCorrect construction, signed with a DIFFERENT secret. → 401.`,
      request: {
        method: "POST",
        path: `/v1/hooks/${tokenFor("wrong-secret")}`,
        headers: {
          "content-type": "application/json",
          "x-harness-signature": hmacHex("some-other-secret", body),
        },
        bodyBase64: body.toString("base64"),
        nowSecs: NOW_SECS,
      },
      endpoint: endpointRow("wrong-secret", profile),
      expect: { status: 401, kept: { count: 0 }, outcome: "signature_rejected" },
    });

    addFixture({
      name: "missing-signature-header",
      readme: `# missing-signature-header\n\nProfile configured but the request carries no signature header at all. → 401.`,
      request: {
        method: "POST",
        path: `/v1/hooks/${tokenFor("missing-signature-header")}`,
        headers: { "content-type": "application/json" },
        bodyBase64: body.toString("base64"),
        nowSecs: NOW_SECS,
      },
      endpoint: endpointRow("missing-signature-header", profile),
      expect: { status: 401, kept: { count: 0 }, outcome: "signature_rejected" },
    });

    addFixture({
      name: "empty-signature-header",
      readme: `# empty-signature-header\n\nSignature header present but empty/whitespace. → 401 (malformed), nothing kept.`,
      request: {
        method: "POST",
        path: `/v1/hooks/${tokenFor("empty-signature-header")}`,
        headers: { "content-type": "application/json", "x-harness-signature": "   " },
        bodyBase64: body.toString("base64"),
        nowSecs: NOW_SECS,
      },
      endpoint: endpointRow("empty-signature-header", profile),
      expect: { status: 401, kept: { count: 0 }, outcome: "signature_rejected" },
    });

    // Cross-wiring guard: a valid signature — for a DIFFERENT fixture's body.
    addFixture({
      name: "cross-wired-signature",
      readme: `# cross-wired-signature\n\nThe signature is valid HMAC output for ANOTHER fixture's body (guards\nagainst fixtures accidentally sharing vectors). → 401.`,
      request: {
        method: "POST",
        path: `/v1/hooks/${tokenFor("cross-wired-signature")}`,
        headers: {
          "content-type": "application/json",
          "x-harness-signature": hmacHex(secret, '{"amount":100}'),
        },
        bodyBase64: body.toString("base64"),
        nowSecs: NOW_SECS,
      },
      endpoint: endpointRow("cross-wired-signature", profile),
      expect: { status: 401, kept: { count: 0 }, outcome: "signature_rejected" },
    });

    addFixture({
      name: "duplicate-signature-header",
      readme: `# duplicate-signature-header\n\nThe signature header sent twice (arrives comma-joined). Pinned behavior:\ncandidates are any-of across both values, so the request verifies when the\nFIRST copy is the valid one.`,
      request: {
        method: "POST",
        path: `/v1/hooks/${tokenFor("duplicate-signature-header")}`,
        headers: {
          "content-type": "application/json",
          "x-harness-signature": `${hmacHex(secret, body)}, ${hmacHex("stale-key", body)}`,
        },
        bodyBase64: body.toString("base64"),
        nowSecs: NOW_SECS,
      },
      endpoint: endpointRow("duplicate-signature-header", profile),
      expect: { status: 200, kept: { count: 1, envelope: { kind: "event", verified: true } } },
    });

    addFixture({
      name: "uppercase-hex-signature",
      readme: `# uppercase-hex-signature\n\nHex digest sent in UPPERCASE (seen in the wild). Pinned: hex comparison is\ncase-insensitive.`,
      request: {
        method: "POST",
        path: `/v1/hooks/${tokenFor("uppercase-hex-signature")}`,
        headers: {
          "content-type": "application/json",
          "X-HARNESS-SIGNATURE": hmacHex(secret, body).toUpperCase(),
        },
        bodyBase64: body.toString("base64"),
        nowSecs: NOW_SECS,
      },
      endpoint: endpointRow("uppercase-hex-signature", profile),
      expect: { status: 200, kept: { count: 1, envelope: { kind: "event", verified: true } } },
    });
  }

  // Encoding traps — all must PASS when signed correctly over the exact bytes.
  const traps: Array<{ name: string; bodyBuf: Buffer; note: string; expectEncoding: "utf8" | "base64" }> = [
    {
      name: "multibyte-utf8-body",
      bodyBuf: Buffer.from('{"name":"日本語テスト 🚀 émojis"}'),
      note: "multibyte UTF-8 body",
      expectEncoding: "utf8",
    },
    {
      name: "crlf-body",
      bodyBuf: Buffer.from('line one\r\nline two\r\n{"a":1}'),
      note: "CRLF line endings",
      expectEncoding: "utf8",
    },
    {
      name: "trailing-newline-body",
      bodyBuf: Buffer.from('{"a":1}\n'),
      note: "trailing newline (a classic re-serialization casualty)",
      expectEncoding: "utf8",
    },
    {
      name: "utf8-bom-body",
      bodyBuf: Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from('{"a":1}')]),
      note: "UTF-8 BOM prefix",
      expectEncoding: "utf8",
    },
    {
      name: "binary-body",
      bodyBuf: Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0xff, 0xfe, 0x01]),
      note: "binary (invalid UTF-8) body — envelope stores base64",
      expectEncoding: "base64",
    },
  ];
  for (const trap of traps) {
    const { sig, bodyBuf } = signed(trap.name, trap.bodyBuf);
    addFixture({
      name: trap.name,
      readme: `# ${trap.name}\n\nByte-exactness trap: ${trap.note}. Signed over the exact bytes → must\nverify; any re-encoding between receipt and HMAC breaks this fixture.`,
      request: {
        method: "POST",
        path: `/v1/hooks/${tokenFor(trap.name)}`,
        headers: { "content-type": "application/octet-stream", "x-harness-signature": sig },
        bodyBase64: bodyBuf.toString("base64"),
        nowSecs: NOW_SECS,
      },
      endpoint: endpointRow(trap.name, profile),
      expect: {
        status: 200,
        kept: {
          count: 1,
          envelope: {
            kind: "event",
            verified: true,
            body_encoding: trap.expectEncoding,
            // Exactly what was sent, a byte order mark included.
            body: bodyBuf.toString(trap.expectEncoding as BufferEncoding),
          },
        },
      },
    });
  }
}

// ============================================================================
// Ingest robustness
// ============================================================================

addFixture({
  name: "unknown-token",
  readme: `# unknown-token\n\nWell-formed whep_ token that names no endpoint. → 404, nothing kept.\n(Unknown and disabled are indistinguishable — no information leak.)`,
  request: {
    method: "POST",
    path: `/v1/hooks/whep_00000000-dead-4bee-8fee-000000000000`,
    headers: { "content-type": "application/json" },
    bodyBase64: b64('{"probe":true}'),
    nowSecs: NOW_SECS,
  },
  endpoint: null,
  expect: { status: 404, kept: { count: 0 } },
});

addFixture({
  name: "malformed-token",
  readme: `# malformed-token\n\nPath segment that is not whep_<uuid>-shaped. → 404 before any lookup.`,
  request: {
    method: "POST",
    path: `/v1/hooks/not-a-real-token`,
    headers: { "content-type": "application/json" },
    bodyBase64: b64("{}"),
    nowSecs: NOW_SECS,
  },
  endpoint: null,
  expect: { status: 404, kept: { count: 0 } },
});

addFixture({
  name: "disabled-endpoint",
  readme: `# disabled-endpoint\n\nRegistry row exists but status='disabled' (agent cancelled the trigger).\n→ 404 — disabling stops ingest at the edge.`,
  request: {
    method: "POST",
    path: `/v1/hooks/${tokenFor("disabled-endpoint")}`,
    headers: { "content-type": "application/json" },
    bodyBase64: b64('{"late":"event"}'),
    nowSecs: NOW_SECS,
  },
  endpoint: endpointRow("disabled-endpoint", null, "disabled"),
  expect: { status: 404, kept: { count: 0 } },
});

addFixture({
  name: "body-over-cap",
  readme: `# body-over-cap\n\nContent-Length declares 1,000,001 bytes (cap is 1,000,000). → 413, nothing\nkept. The runner additionally sends a REAL >1MB body programmatically (too\nlarge to commit as a fixture) to cover the post-read byte check.`,
  request: {
    method: "POST",
    path: `/v1/hooks/${tokenFor("body-over-cap")}`,
    headers: { "content-type": "application/json", "content-length": "1000001" },
    bodyBase64: b64('{"declared":"huge"}'),
    nowSecs: NOW_SECS,
  },
  endpoint: endpointRow("body-over-cap"),
  expect: { status: 413, kept: { count: 0 } },
});

addFixture({
  name: "garbage-content-type",
  readme: `# garbage-content-type\n\nUnparseable Content-Type with a JSON-ish body and no profile. Never-500:\nstored as an ordinary unverified event.`,
  request: {
    method: "POST",
    path: `/v1/hooks/${tokenFor("garbage-content-type")}`,
    headers: { "content-type": "#$%^&*(no/such; type=" },
    bodyBase64: b64('{"still":"stored"}'),
    nowSecs: NOW_SECS,
  },
  endpoint: endpointRow("garbage-content-type"),
  expect: {
    status: 200,
    kept: { count: 1, envelope: { kind: "event", verified: false } },
  },
});

addFixture({
  name: "unsupported-profile-softfail",
  readme: `# unsupported-profile-softfail\n\nRegistry row carries a verification profile this engine can't express (an\nasymmetric scheme, e.g. SendGrid's ECDSA) — the write boundary rejects these\ntoday, but rows may predate engine changes. Pinned soft-fail: the event flows\nverified:false; never a 500, never verified:true.`,
  request: {
    method: "POST",
    path: `/v1/hooks/${tokenFor("unsupported-profile-softfail")}`,
    headers: {
      "content-type": "application/json",
      "x-twilio-email-event-webhook-signature": "MEUCIQDdoc-not-hmac",
    },
    bodyBase64: b64('{"event":"processed"}'),
    nowSecs: NOW_SECS,
  },
  endpoint: endpointRow("unsupported-profile-softfail", {
    algorithm: "ecdsa-p256",
    encoding: "base64",
    header: "x-twilio-email-event-webhook-signature",
    template: "{body}",
    secret: "harness-public-key",
  }),
  expect: {
    status: 200,
    kept: { count: 1, envelope: { kind: "event", verified: false } },
  },
});

// ============================================================================
// Filter matrix — an endpoint's CEL filter, evaluated at ingest.
// Filtered deliveries are STORED (status 'filtered') but never delivered;
// eval errors FAIL OPEN. Bodies modeled on real captured vendor payloads.
// ============================================================================

{
  // Realistic Linear issue-update body, modeled on a real capture (ids and
  // emails harness-anonymized, structure preserved): nested assignee/state,
  // updatedFrom carrying the previous values of changed fields.
  const linearSecret = "harness_linear_signing_secret";
  const linearBody = JSON.stringify({
    action: "update",
    type: "Issue",
    actor: { id: "66202dc3-0000-4000-8000-000000000001", name: "Harness User", email: "user@example.test" },
    createdAt: "2026-07-07T20:45:19.092Z",
    data: {
      id: "6643e12a-0000-4000-8000-000000000002",
      number: 365,
      title: "Allow deleting accounts from in-session view",
      priority: 0,
      labelIds: [],
      teamId: "93e6567d-0000-4000-8000-000000000003",
      assigneeId: "48845615-0000-4000-8000-000000000004",
      identifier: "HAR-365",
      assignee: { id: "48845615-0000-4000-8000-000000000004", name: "Harness Agent", email: "agent@example.test" },
      state: { id: "66c1a700-0000-4000-8000-000000000005", name: "Todo", type: "unstarted" },
      team: { id: "93e6567d-0000-4000-8000-000000000003", key: "HAR", name: "Harness" },
    },
    updatedFrom: { updatedAt: "2026-07-07T20:16:25.681Z", assigneeId: null },
    webhookTimestamp: (NOW_SECS - 30) * 1000,
    webhookId: "47197a31-0000-4000-8000-000000000006",
  });
  const linearProfile = {
    algorithm: "hmac-sha256",
    encoding: "hex",
    header: "linear-signature",
    template: "{body}",
    secret: linearSecret,
  };
  const linearHeaders = () => ({
    "content-type": "application/json; charset=utf-8",
    "user-agent": "Linear-Webhook",
    "linear-event": "Issue",
    "linear-delivery": "1a6861ec-0000-4000-8000-000000000007",
    "linear-signature": hmacHex(linearSecret, linearBody),
  });

  addFixture({
    name: "linear-filter-pass",
    readme: `# linear-filter-pass

Provenance: Linear Issue-update webhook modeled on a real capture (structure
preserved, ids anonymized). The filter is the canonical "assignee changed"
predicate — Linear can't subscribe that narrowly, so the endpoint filter is
what makes the trigger precise: header event kind + action + has() on
updatedFrom.assigneeId (Linear puts previous values of changed fields there).
Passes → delivered as a normal pending row with filter.outcome "passed".`,
    request: {
      method: "POST",
      path: `/v1/hooks/${tokenFor("linear-filter-pass")}`,
      headers: linearHeaders(),
      bodyBase64: b64(linearBody),
      nowSecs: NOW_SECS,
    },
    endpoint: {
      ...endpointRow("linear-filter-pass", linearProfile),
      filterExp: 'headers["linear-event"] == "Issue" && body.action == "update" && has(body.updatedFrom.assigneeId)',
    },
    expect: {
      status: 200,
      kept: {
        count: 1,
        envelope: { kind: "event", verified: true, filter: { outcome: "passed" } },
      },
    },
  });

  addFixture({
    name: "linear-filter-drop",
    readme: `# linear-filter-drop

Same real-shaped Linear delivery as linear-filter-pass, but the filter wants
issue CREATES and this is an update. → stored as a status 'filtered' row
(logged, never claimable), sender still gets 200 (withholding is our policy,
not the sender's error), receive counter bumps as a normal receipt.`,
    request: {
      method: "POST",
      path: `/v1/hooks/${tokenFor("linear-filter-drop")}`,
      headers: linearHeaders(),
      bodyBase64: b64(linearBody),
      nowSecs: NOW_SECS,
    },
    endpoint: {
      ...endpointRow("linear-filter-drop", linearProfile),
      filterExp: 'body.type == "Issue" && body.action == "create"',
    },
    expect: {
      status: 200,
      kept: {
        count: 1,
        filtered: true,
        envelope: { kind: "event", verified: true, filter: { outcome: "filtered" } },
      },
    },
  });

  addFixture({
    name: "linear-filter-missing-field-fail-open",
    readme: `# linear-filter-missing-field-fail-open

Same Linear delivery; the filter dereferences body.data.parent.id, which this
payload doesn't carry, WITHOUT a has() guard. CEL errors on missing map keys
→ FAIL OPEN: delivered as a normal pending row with filter.outcome "error"
and the eval error recorded so the agent can fix the expression. A broken
filter must degrade to noise, never to silently dropped events.`,
    request: {
      method: "POST",
      path: `/v1/hooks/${tokenFor("linear-filter-missing-field-fail-open")}`,
      headers: linearHeaders(),
      bodyBase64: b64(linearBody),
      nowSecs: NOW_SECS,
    },
    endpoint: {
      ...endpointRow("linear-filter-missing-field-fail-open", linearProfile),
      filterExp: 'body.data.parent.id == "some-parent"',
    },
    expect: {
      status: 200,
      kept: {
        count: 1,
        envelope: { kind: "event", verified: true, filter: { outcome: "error" } },
      },
    },
  });
}

{
  // GitHub issues event — the event KIND travels in a header, not the body,
  // so header-based filtering is the only way to express "issues only".
  const githubBody = JSON.stringify({
    action: "opened",
    issue: {
      number: 1347,
      title: "Found a bug",
      state: "open",
      labels: [{ name: "bug" }],
      assignee: null,
      user: { login: "octocat" },
    },
    repository: { full_name: "octocat/Hello-World", private: false },
    sender: { login: "octocat" },
  });

  addFixture({
    name: "github-filter-header-pass",
    readme: `# github-filter-header-pass

Provenance: GitHub "issues" webhook payload shape (docs example fields). The
event kind is the X-GitHub-Event HEADER — filtering on the body alone cannot
express "issues only", which is why the filter context includes headers.
No verification profile: filter and HMAC knobs are independent.`,
    request: {
      method: "POST",
      path: `/v1/hooks/${tokenFor("github-filter-header-pass")}`,
      headers: {
        "content-type": "application/json",
        "x-github-event": "issues",
        "x-github-delivery": "72d3162e-0000-4000-8000-000000000008",
        "user-agent": "GitHub-Hookshot/harness",
      },
      bodyBase64: b64(githubBody),
      nowSecs: NOW_SECS,
    },
    endpoint: {
      ...endpointRow("github-filter-header-pass"),
      filterExp: 'headers["x-github-event"] == "issues" && body.action == "opened"',
    },
    expect: {
      status: 200,
      kept: {
        count: 1,
        envelope: { kind: "event", verified: false, filter: { outcome: "passed" } },
      },
    },
  });

  addFixture({
    name: "github-filter-header-drop",
    readme: `# github-filter-header-drop

Same GitHub delivery but sent as a "push" event (X-GitHub-Event header). The
filter wants issues → 'filtered' row. Pins that HEADER values drive the
verdict even when the body would satisfy the body-side clauses.`,
    request: {
      method: "POST",
      path: `/v1/hooks/${tokenFor("github-filter-header-drop")}`,
      headers: {
        "content-type": "application/json",
        "x-github-event": "push",
        "x-github-delivery": "72d3162e-0000-4000-8000-000000000009",
        "user-agent": "GitHub-Hookshot/harness",
      },
      bodyBase64: b64(githubBody),
      nowSecs: NOW_SECS,
    },
    endpoint: {
      ...endpointRow("github-filter-header-drop"),
      filterExp: 'headers["x-github-event"] == "issues" && body.action == "opened"',
    },
    expect: {
      status: 200,
      kept: {
        count: 1,
        filtered: true,
        envelope: { kind: "event", verified: false, filter: { outcome: "filtered" } },
      },
    },
  });
}

{
  // Stripe + filter — verification and filtering compose; `verified` is a
  // filter-context variable, so "only act on verified events" is expressible.
  const secret = "whsec_harness_stripe_secret";
  const body = JSON.stringify({
    id: "evt_harness_0002",
    object: "event",
    type: "invoice.payment_failed",
    data: { object: { id: "in_harness_1", customer: "cus_harness", amount_due: 2500 } },
  });
  const t = String(NOW_SECS - 30);
  addFixture({
    name: "stripe-filter-verified-pass",
    readme: `# stripe-filter-verified-pass

Stripe-signed delivery where the filter combines the verification result with
a body predicate: 'verified && body.type == "invoice.payment_failed"'. Pins
that the filter runs AFTER verification and sees its outcome.`,
    request: {
      method: "POST",
      path: `/v1/hooks/${tokenFor("stripe-filter-verified-pass")}`,
      headers: {
        "content-type": "application/json",
        "stripe-signature": `t=${t},v1=${hmacHex(secret, `${t}.${body}`)}`,
      },
      bodyBase64: b64(body),
      nowSecs: NOW_SECS,
    },
    endpoint: {
      ...endpointRow("stripe-filter-verified-pass", {
        algorithm: "hmac-sha256",
        encoding: "hex",
        header: "stripe-signature",
        template: "{timestamp}.{body}",
        secret,
      }),
      filterExp: 'verified && body.type == "invoice.payment_failed"',
    },
    expect: {
      status: 200,
      kept: {
        count: 1,
        envelope: { kind: "event", verified: true, filter: { outcome: "passed" } },
      },
    },
  });
}

addFixture({
  name: "filter-non-json-body-fail-open",
  readme: `# filter-non-json-body-fail-open

A body-referencing filter against a NON-JSON (form-encoded) body: the filter
context gets body=null, the dereference errors → FAIL OPEN, delivered with
filter.outcome "error". Header-only filters still work on non-JSON bodies;
body-referencing ones degrade to deliver-everything.`,
  request: {
    method: "POST",
    path: `/v1/hooks/${tokenFor("filter-non-json-body-fail-open")}`,
    headers: { "content-type": "application/x-www-form-urlencoded" },
    bodyBase64: b64("payload=not-json&level=info"),
    nowSecs: NOW_SECS,
  },
  endpoint: {
    ...endpointRow("filter-non-json-body-fail-open"),
    filterExp: 'body.action == "update"',
  },
  expect: {
    status: 200,
    kept: {
      count: 1,
      envelope: { kind: "event", verified: false, filter: { outcome: "error" } },
    },
  },
});

addFixture({
  name: "filter-non-boolean-fail-open",
  readme: `# filter-non-boolean-fail-open

The stored expression evaluates to a STRING (body.action) — statically dyn,
so the write boundary can't reject it. Pinned: non-boolean results FAIL OPEN
with filter.outcome "error" naming the offending type, never a truthiness
coercion (CEL has no truthiness; neither do we).`,
  request: {
    method: "POST",
    path: `/v1/hooks/${tokenFor("filter-non-boolean-fail-open")}`,
    headers: { "content-type": "application/json" },
    bodyBase64: b64('{"action":"update"}'),
    nowSecs: NOW_SECS,
  },
  endpoint: {
    ...endpointRow("filter-non-boolean-fail-open"),
    filterExp: "body.action",
  },
  expect: {
    status: 200,
    kept: {
      count: 1,
      envelope: { kind: "event", verified: false, filter: { outcome: "error" } },
    },
  },
});

addFixture({
  name: "filter-query-param-pass",
  readme: `# filter-query-param-pass

Query-string parameters are part of the filter context: the minted URL's
?env=prod survives into query.env. Lets one endpoint fan senders across
environments and filter to the one it cares about.`,
  request: {
    method: "POST",
    path: `/v1/hooks/${tokenFor("filter-query-param-pass")}?env=prod`,
    headers: { "content-type": "application/json" },
    bodyBase64: b64('{"deploy":"finished"}'),
    nowSecs: NOW_SECS,
  },
  endpoint: {
    ...endpointRow("filter-query-param-pass"),
    filterExp: 'query.env == "prod" && body.deploy == "finished"',
  },
  expect: {
    status: 200,
    kept: {
      count: 1,
      envelope: { kind: "event", verified: false, filter: { outcome: "passed" } },
    },
  },
});

addFixture({
  name: "handshake-skips-filter",
  readme: `# handshake-skips-filter

Slack url_verification handshake against an endpoint whose filter would
reject everything ('false'... spelled as a predicate no handshake satisfies).
Pinned ordering: the handshake auto-responder runs BEFORE filtering — the
challenge is echoed, the audit row is kind "handshake" with NO filter
annotation. Registration must never be blocked by a filter.`,
  request: {
    method: "POST",
    path: `/v1/hooks/${tokenFor("handshake-skips-filter")}`,
    headers: { "content-type": "application/json" },
    bodyBase64: b64(
      JSON.stringify({ token: "harness-slack-token", challenge: "filterproof123", type: "url_verification" }),
    ),
    nowSecs: NOW_SECS,
  },
  endpoint: {
    ...endpointRow("handshake-skips-filter"),
    filterExp: 'body.type == "never_matches_anything"',
  },
  expect: {
    status: 200,
    responseBody: "filterproof123",
    kept: {
      count: 1,
      envelope: { kind: "handshake", handshake_type: "slack_url_verification" },
      absentKeys: ["filter"],
    },
  },
});

// ============================================================================
// Write everything
// ============================================================================

rmSync(OUT_DIR, { recursive: true, force: true });
mkdirSync(OUT_DIR, { recursive: true });

const names = new Set<string>();
for (const fixture of fixtures) {
  if (names.has(fixture.name)) throw new Error(`duplicate fixture name: ${fixture.name}`);
  names.add(fixture.name);
  const dir = join(OUT_DIR, fixture.name);
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, "request.json"), JSON.stringify(fixture.request, null, 2) + "\n");
  writeFileSync(join(dir, "endpoint.json"), JSON.stringify(fixture.endpoint, null, 2) + "\n");
  writeFileSync(join(dir, "expect.json"), JSON.stringify(fixture.expect, null, 2) + "\n");
  writeFileSync(join(dir, "README.md"), fixture.readme.trim() + "\n");
}

console.log(`wrote ${fixtures.length} fixtures to ${OUT_DIR}`);
