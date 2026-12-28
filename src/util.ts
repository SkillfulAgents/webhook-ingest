export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** Drops a trailing run of one character, scanning it once (a regex would rescan for each start). */
export function trimTrailing(value: string, character: "/" | ","): string {
  let end = value.length;
  while (end > 0 && value[end - 1] === character) end--;
  return value.slice(0, end);
}

export function jsonMessage(message: string, status: number, headers?: Record<string, string>): Response {
  return new Response(JSON.stringify({ message }, null, 2), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", ...headers },
  });
}

export function plainOk(): Response {
  return new Response(JSON.stringify({ ok: true }), {
    status: 200,
    headers: { "content-type": "application/json; charset=utf-8" },
  });
}
