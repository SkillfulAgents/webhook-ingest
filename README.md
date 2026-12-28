# webhook-ingest

Receives webhooks from third-party services. Give it a request and it checks the signature, answers registration handshakes, applies the endpoint's filter, and tells you what to keep and what to answer the sender.

It has no server, database or queue: you pass those in. It uses only web APIs, so it runs on Node 20+ and on edge runtimes such as Cloudflare Workers.

[Gamut](https://github.com/SkillfulAgents/Gamut) uses it wherever it receives webhooks, so a service gets the same answer from each of them.

## What it does

`ingestWebhook` handles one request to an endpoint, in this order:

1. **Id.** Anything but a well-formed `whep_<uuid>` gets a 404. So does an unknown or a disabled endpoint, with the same answer.
2. **Rate limit** (yours, optional): 429 with `retry-after`.
3. **Body cap:** 413 over 1,000,000 bytes. Reading stops at the cap, whatever `content-length` says.
4. **Registration handshakes:** answers Slack `url_verification`, Microsoft Graph `validationToken`, Meta `hub.challenge` and Dropbox `challenge`. Zoom URL validation and Amazon SNS confirmations are recognized and acknowledged, but not completed: SNS would mean fetching a URL the sender chose.
5. **Verification:** 401 when it fails. A stored profile this version can't honor lets the event through as `verified: false`.
6. **Filter:** a [CEL](https://cel.dev) expression over the request. `false` withholds the delivery. An error lets it through, with the error recorded, so a broken filter never silently drops events.
7. **Keep:** your `keep` stores or queues it, and the sender gets a 200.

## Install

Not on the npm registry. Install the tarball from a [GitHub Release](https://github.com/SkillfulAgents/webhook-ingest/releases); npm and pnpm pin its integrity hash in the lockfile.

```sh
npm install https://github.com/SkillfulAgents/webhook-ingest/releases/download/v0.1.1/webhook-ingest-0.1.1.tgz
```

To upgrade, change the URL to the new release and reinstall.

## Quick start

```ts
import { botFrameworkSigningKeys, ingestWebhook, type IngestDeps } from "webhook-ingest";

const deps: IngestDeps = {
  lookupEndpoint: (id) => db.endpoints.find(id), // { id, status, verification, filterExp } or null
  keep: async ({ endpoint, envelope, filtered }) => {
    await queue.add({ endpointId: endpoint.id, envelope, deliver: !filtered });
    return true;
  },
  publicUrl: (id, search) => `https://hooks.example.com/hooks/${id}${search}`,
  teamsKeys: botFrameworkSigningKeys(), // make one and keep it: it caches Microsoft's keys
};

export async function handle(request: Request): Promise<Response> {
  const id = new URL(request.url).pathname.slice("/hooks/".length);
  const { response, outcome, endpoint } = await ingestWebhook(request, id, deps);
  metrics.count("webhook", { outcome });
  return response;
}
```

`IngestDeps` in [`src/ingest.ts`](src/ingest.ts) documents each option, including the rate limit, the clock and the log.

## Verification profiles

One HMAC profile covers most services: GitHub, Stripe, Slack, Shopify, Linear, Zoom, Square, HubSpot, Intercom, and anything built on [Standard Webhooks](https://www.standardwebhooks.com) or Svix. For example, Slack:

```json
{
  "algorithm": "hmac-sha256",
  "encoding": "hex",
  "header": "x-slack-signature",
  "prefix": "v0=",
  "template": "v0:{timestamp}:{body}",
  "timestamp_header": "x-slack-request-timestamp",
  "secret": "<signing secret>"
}
```

| Field | |
| --- | --- |
| `algorithm`, `encoding` | `hmac-sha256` or `hmac-sha1`; `hex` or `base64` |
| `header`, `prefix` | Where the signature is, and a literal prefix to strip. Several signatures in one header are all tried. |
| `template` | What is signed, from `{body}`, `{timestamp}`, `{webhook_id}`, `{url}` and `{method}` |
| `timestamp_header`, `tolerance_secs` | The replay window, 300 seconds by default. Stripe's `t=` is read from the signature header. |
| `webhook_id_header` | Where `{webhook_id}` comes from; `webhook-id` by default |
| `secret`, `secret_encoding` | `base64` for Standard Webhooks and Svix secrets, `whsec_` prefix or not |

Microsoft Teams bots sign with a token instead: `{ "algorithm": "microsoft-teams", "app_id": "…", "tenant_id": "…" }`. The token must come from the Bot Framework, be issued for this bot, and be signed with a key endorsed for Teams, and the activity must be addressed to this bot and tenant.

Not supported: Twilio, SendGrid, Discord and Mailgun, whose schemes aren't an HMAC over the request in one header. Their profiles are refused when you validate them.

Validate a profile with `validateVerificationProfile` before storing it, and show it with `redactVerification`, which leaves the secret out.

## Filters

A filter sees `body` (parsed JSON or null), `headers`, `query`, `method`, `verified` and `content_type`:

```
headers["x-github-event"] == "issues" && body.action == "opened"
```

Validate an expression with `validateFilterExpression` before storing it, and try one on past deliveries with `testFilter`. `matches()` is refused, because JavaScript regular expressions can be made to run for a very long time by whoever sends the input. Nested comprehensions are refused for the same reason.

## Development

```sh
npm ci
npm run check     # typecheck, lint, tests with coverage, and a smoke test of the packed tarball
npm run fixtures  # regenerate test/fixtures/hooks
```

Each folder in `test/fixtures/hooks` is one request, the endpoint it goes to, and the expected answer. Add cases in `scripts/generate-fixtures.ts`; CI checks that the committed fixtures match it.

To release, bump `version`, merge, then attach the packed tarball to a GitHub release tagged `v<version>`:

```sh
npm pack
gh release create v0.1.2 webhook-ingest-0.1.2.tgz --generate-notes
```

## License

MIT
