import { isRecord, plainOk } from "./util.js";

export type HandshakeType =
  | "slack_url_verification"
  | "dropbox_challenge"
  | "meta_hub_challenge"
  | "msgraph_validation_token"
  | "zoom_url_validation"
  | "sns_subscription_confirmation";

export interface Handshake {
  type: HandshakeType;
  response: Response;
}

// Services use short challenge tokens; capping the echo removes the reflected
// amplification a megabyte challenge would otherwise buy.
const MAX_CHALLENGE_ECHO_CHARS = 8192;

function challengeEcho(text: string): Response {
  // Always text/plain + nosniff: a challenge is a string the sender chose,
  // reflected back, so it must never be sniffable as HTML.
  return new Response(text.slice(0, MAX_CHALLENGE_ECHO_CHARS), {
    status: 200,
    headers: { "content-type": "text/plain; charset=utf-8", "x-content-type-options": "nosniff" },
  });
}

/**
 * Recognizes and answers a service's registration handshake. It runs before
 * verification, since a profile is usually not configured yet while a service
 * registers the URL. The unguessable URL is the gate: whoever may deliver an
 * event may complete a handshake.
 *
 * Zoom's encrypted challenge and SNS SubscriptionConfirmation are recognized
 * but deliberately only acknowledged: one needs a pre-shared secret, the other
 * would mean fetching a URL the sender chose (SSRF).
 */
export function detectHandshake(
  method: string,
  query: URLSearchParams,
  headers: Headers,
  bodyText: string | null,
): Handshake | null {
  const validationToken = query.get("validationToken");
  if (validationToken !== null) return { type: "msgraph_validation_token", response: challengeEcho(validationToken) };

  const isRead = method === "GET" || method === "HEAD";
  const hubChallenge = query.get("hub.challenge");
  // hub.verify_token is the registrant's own check, not the receiver's.
  if (hubChallenge !== null && isRead) return { type: "meta_hub_challenge", response: challengeEcho(hubChallenge) };

  const challenge = query.get("challenge");
  if (challenge !== null && isRead) return { type: "dropbox_challenge", response: challengeEcho(challenge) };

  if ((headers.get("x-amz-sns-message-type") ?? "") === "SubscriptionConfirmation") {
    return { type: "sns_subscription_confirmation", response: plainOk() };
  }

  if (bodyText === null || method !== "POST") return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(bodyText);
  } catch {
    return null;
  }
  if (!isRecord(parsed)) return null;
  if (parsed.type === "url_verification" && typeof parsed.challenge === "string") {
    return { type: "slack_url_verification", response: challengeEcho(parsed.challenge) };
  }
  if (parsed.event === "endpoint.url_validation") return { type: "zoom_url_validation", response: plainOk() };
  return null;
}
