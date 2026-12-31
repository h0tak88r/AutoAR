// randomId names a request or a draft. crypto.randomUUID exists only on https and localhost;
// getRandomValues works everywhere, so an engine opened by its address over http has it too.
export function randomId(): string {
  const { crypto } = globalThis;
  if (crypto.randomUUID) return crypto.randomUUID();
  return Array.from(crypto.getRandomValues(new Uint8Array(16)), (b) => b.toString(16).padStart(2, "0")).join("");
}
