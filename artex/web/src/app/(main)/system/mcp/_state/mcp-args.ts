const NEEDS_QUOTING = /[\s"'\\]/;

/**
 * Formats an MCP stdio args array into a single text input value while
 * preserving arguments containing spaces, quotes, backslashes, or empty values.
 */
export function formatMcpArgs(args: readonly string[]): string {
  return args
    .map((arg) => {
      if (arg.length === 0) return '""';
      if (!NEEDS_QUOTING.test(arg)) return arg;
      return `"${arg.replace(/\\/g, "\\\\").replace(/"/g, '\\"').replace(/\r/g, "\\r").replace(/\n/g, "\\n")}"`;
    })
    .join(" ");
}

export type ParseMcpArgsResult = { ok: true; args: string[] } | { ok: false; error: string };

/**
 * Splits a single args input string into argv tokens. Supports single quotes,
 * double quotes (with \\ and \" escapes), and unquoted backslash escapes.
 */
export function parseMcpArgs(input: string): ParseMcpArgsResult {
  const args: string[] = [];
  let i = 0;
  const len = input.length;

  while (i < len) {
    while (i < len && /\s/.test(input[i])) i++;
    if (i >= len) break;

    let token = "";
    while (i < len && !/\s/.test(input[i])) {
      const ch = input[i];
      if (ch === "'") {
        i++;
        const start = i;
        while (i < len && input[i] !== "'") i++;
        if (i >= len) return { ok: false, error: "Unclosed single quote in args" };
        token += input.slice(start, i);
        i++;
      } else if (ch === '"') {
        i++;
        let closed = false;
        while (i < len) {
          const c = input[i];
          if (c === "\\") {
            if (i + 1 >= len) return { ok: false, error: "Trailing backslash in quoted arg" };
            const next = input[i + 1];
            if (next === "\\" || next === '"') {
              token += next;
            } else if (next === "n") {
              token += "\n";
            } else if (next === "r") {
              token += "\r";
            } else {
              token += c + next;
            }
            i += 2;
            continue;
          }
          if (c === '"') {
            closed = true;
            i++;
            break;
          }
          token += c;
          i++;
        }
        if (!closed) return { ok: false, error: "Unclosed double quote in args" };
      } else if (ch === "\\") {
        if (i + 1 >= len) return { ok: false, error: "Trailing backslash in args" };
        const next = input[i + 1];
        if (/\s/.test(next) || next === "'" || next === '"' || next === "\\") {
          token += next;
          i += 2;
        } else {
          token += ch;
          i++;
        }
      } else {
        token += ch;
        i++;
      }
    }
    args.push(token);
  }

  return { ok: true, args };
}
