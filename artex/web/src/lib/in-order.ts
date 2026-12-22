// Sends what is added in parts, one part after the other: parallel requests overtake
// each other, and the letters a person types would change places.
export function sendInOrder<T>(send: (part: T[]) => Promise<unknown>, onError: (e: unknown) => void) {
  const WAIT_MS = 30; // one request for what comes together
  const MAX = 200; // the server takes no more at once
  let waiting: T[] = [];
  let busy = false;
  const run = async () => {
    while (waiting.length) {
      const part = waiting.slice(0, MAX);
      waiting = waiting.slice(MAX);
      await send(part).catch(onError);
    }
    busy = false;
  };
  return (item: T) => {
    waiting.push(item);
    if (busy) return;
    busy = true;
    setTimeout(run, WAIT_MS);
  };
}
