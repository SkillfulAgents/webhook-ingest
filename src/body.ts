/** The largest webhook body accepted. */
export const MAX_BODY_BYTES = 1_000_000;

export type CappedBodyRead =
  { ok: true; bytes: Uint8Array<ArrayBuffer> } | { ok: false; reason: "too_large" | "unreadable"; error?: string };

/**
 * Reads the body without ever buffering past the cap: the read is cancelled
 * the moment the total exceeds it, whatever content-length claims.
 */
export async function readBodyCapped(request: Request, cap: number): Promise<CappedBodyRead> {
  if (!request.body) {
    try {
      const bytes = new Uint8Array(await request.arrayBuffer());
      return bytes.length > cap ? { ok: false, reason: "too_large" } : { ok: true, bytes };
    } catch (e) {
      return { ok: false, reason: "unreadable", error: String(e) };
    }
  }
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > cap) {
        await reader.cancel().catch(() => {});
        return { ok: false, reason: "too_large" };
      }
      chunks.push(value);
    }
  } catch (e) {
    return { ok: false, reason: "unreadable", error: String(e) };
  }
  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return { ok: true, bytes };
}
