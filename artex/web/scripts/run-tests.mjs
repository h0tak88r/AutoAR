// Run all `test:*` suites declared in web/package.json in a single parallel
// `node --test` invocation instead of spawning one npm + node process per suite.
//
// Usage:
//   node scripts/run-tests.mjs [--concurrency=N] [--keep-going] [--test-*...]

import { spawnSync } from "node:child_process";
import { readFileSync, realpathSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const WEB_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const MAX_CONCURRENCY = 256;

const BOOLEAN_TEST_FLAGS = new Set([
  "--test-only",
  "--test-force-exit",
  "--test-randomize",
  "--test-update-snapshots",
  "--test-coverage-include-all",
]);

/**
 * Detect shell syntax outside quotes (or command substitution inside double
 * quotes) that cannot be safely decomposed into direct `node` / `node --test`
 * invocations without changing shell semantics.
 *
 * Supported syntax is limited to simple commands and `&&` chains with single
 * or double quotes. Pipelines (`|`), logical OR (`||`), separators (`;`,
 * newlines), redirections (`>`, `<`), backgrounding (single `&`), subshells
 * (`(`, `)`), and command substitutions (`` ` ``, `$(`) are routed to the
 * shell fallback path.
 *
 * @param {string} command
 * @returns {boolean}
 */
export function hasUnsupportedShellSyntax(command) {
  let quote = "";

  for (let i = 0; i < command.length; i++) {
    const ch = command[i];
    if (quote === "'") {
      if (ch === "'") quote = "";
      continue;
    }
    if (quote === '"') {
      if (ch === "\\" && i + 1 < command.length) {
        i++;
        continue;
      }
      if (ch === '"') {
        quote = "";
        continue;
      }
      if (ch === "`" || (ch === "$" && command[i + 1] === "(")) {
        return true;
      }
      continue;
    }
    if (ch === "\\" && i + 1 < command.length) {
      i++;
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      continue;
    }
    if (ch === "&") {
      if (command[i + 1] === "&" && command[i + 2] !== "&") {
        i++;
        continue;
      }
      return true;
    }
    if (
      ch === "|" ||
      ch === ";" ||
      ch === ">" ||
      ch === "<" ||
      ch === "`" ||
      ch === "(" ||
      ch === ")" ||
      ch === "\n" ||
      ch === "\r"
    ) {
      return true;
    }
  }

  return false;
}

/**
 * Split a shell command string on unquoted `&&` operators.
 *
 * @param {string} command
 * @returns {string[]}
 */
export function splitChainedCommands(command) {
  const parts = [];
  let current = "";
  let quote = "";

  for (let i = 0; i < command.length; i++) {
    const ch = command[i];
    if (quote === "'") {
      current += ch;
      if (ch === "'") quote = "";
      continue;
    }
    if (quote === '"') {
      current += ch;
      if (ch === "\\" && i + 1 < command.length) {
        current += command[++i];
      } else if (ch === '"') {
        quote = "";
      }
      continue;
    }
    if (ch === "\\" && i + 1 < command.length) {
      current += ch + command[++i];
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      current += ch;
      continue;
    }
    if (ch === "&" && command[i + 1] === "&") {
      const trimmed = current.trim();
      if (trimmed) parts.push(trimmed);
      current = "";
      i++;
      continue;
    }
    current += ch;
  }

  if (quote) {
    throw new Error(`Unterminated quote in test command: ${command}`);
  }

  const trimmed = current.trim();
  if (trimmed) parts.push(trimmed);
  return parts;
}

/**
 * Tokenize a single shell command segment, stripping surrounding quotes and
 * unescaping backslash-escaped characters outside single quotes.
 *
 * @param {string} segment
 * @returns {string[]}
 */
export function tokenizeCommand(segment) {
  const tokens = [];
  let current = "";
  let inToken = false;
  let quote = "";

  for (let i = 0; i < segment.length; i++) {
    const ch = segment[i];
    if (quote === "'") {
      if (ch === "'") {
        quote = "";
      } else {
        current += ch;
      }
      continue;
    }
    if (quote === '"') {
      if (ch === '"') {
        quote = "";
      } else if (ch === "\\" && i + 1 < segment.length && (segment[i + 1] === '"' || segment[i + 1] === "\\")) {
        current += segment[++i];
      } else {
        current += ch;
      }
      continue;
    }
    if (/\s/.test(ch)) {
      if (inToken) {
        tokens.push(current);
        current = "";
        inToken = false;
      }
      continue;
    }
    inToken = true;
    if (ch === "'" || ch === '"') {
      quote = ch;
      continue;
    }
    if (ch === "\\" && i + 1 < segment.length) {
      current += segment[++i];
      continue;
    }
    current += ch;
  }

  if (quote) {
    throw new Error(`Unterminated quote in test command: ${segment}`);
  }

  if (inToken) tokens.push(current);
  return tokens;
}

/**
 * Parse a `node [--import ...] --test <targets...>` command token list.
 * Returns `null` if the command is not a standard `node --test` invocation.
 *
 * @param {string[]} tokens
 * @returns {{ imports: string[]; targets: string[] } | null}
 */
function parseNodeTestSubcommand(tokens) {
  if (tokens[0] !== "node") return null;

  const imports = [];
  const targets = [];
  let hasTestFlag = false;

  for (let i = 1; i < tokens.length; i++) {
    const token = tokens[i];
    if (token === "--test") {
      hasTestFlag = true;
      continue;
    }
    if (token === "--import") {
      const specifier = tokens[++i];
      if (!specifier) return null;
      imports.push(specifier);
      continue;
    }
    if (token.startsWith("--import=")) {
      const specifier = token.slice("--import=".length);
      if (!specifier) return null;
      imports.push(specifier);
      continue;
    }
    if (token.startsWith("-")) {
      return null;
    }
    if (!hasTestFlag) {
      return null;
    }
    targets.push(token);
  }

  if (!hasTestFlag || targets.length === 0) return null;
  return { imports, targets };
}

/**
 * Inspect `package.json` `scripts` and collect every `test:*` script into a
 * unified execution plan (pre-test validators, shared `--import` loaders,
 * deduplicated test targets, and any non-standard fallback commands).
 *
 * @param {Record<string, string>} scripts
 */
export function parseTestScripts(scripts) {
  const discoveredScripts = [];
  const imports = [];
  const importSet = new Set();
  const validators = [];
  const validatorKeys = new Set();
  const testTargets = [];
  const targetSet = new Set();
  const suites = [];
  const extraCommands = [];
  const extraKeys = new Set();

  const addExtraCommand = (script, rawCommand) => {
    const trimmed = rawCommand.trim();
    if (!trimmed || extraKeys.has(trimmed)) return;
    extraKeys.add(trimmed);
    extraCommands.push({ script, command: trimmed });
  };

  for (const [name, command] of Object.entries(scripts ?? {})) {
    if (!name.startsWith("test:") || typeof command !== "string") continue;
    discoveredScripts.push(name);

    if (hasUnsupportedShellSyntax(command)) {
      addExtraCommand(name, command);
      continue;
    }

    const segments = splitChainedCommands(command);
    const parsedSegments = [];
    let seenTestSegment = false;
    let routeWholeScriptToFallback = false;

    for (const segment of segments) {
      const tokens = tokenizeCommand(segment);
      if (tokens.length === 0) continue;

      const parsedTest = parseNodeTestSubcommand(tokens);
      if (parsedTest) {
        seenTestSegment = true;
        parsedSegments.push({ kind: "test", parsedTest });
        continue;
      }

      if (seenTestSegment) {
        routeWholeScriptToFallback = true;
        continue;
      }

      if (tokens[0] === "node" && tokens.length > 1 && !tokens.includes("--test")) {
        parsedSegments.push({ kind: "validator", args: tokens.slice(1) });
        continue;
      }

      routeWholeScriptToFallback = true;
    }

    if (routeWholeScriptToFallback) {
      addExtraCommand(name, command);
      continue;
    }

    for (const entry of parsedSegments) {
      if (entry.kind === "test") {
        for (const specifier of entry.parsedTest.imports) {
          if (!importSet.has(specifier)) {
            importSet.add(specifier);
            imports.push(specifier);
          }
        }
        for (const target of entry.parsedTest.targets) {
          if (!targetSet.has(target)) {
            targetSet.add(target);
            testTargets.push(target);
          }
        }
        suites.push({ script: name, imports: entry.parsedTest.imports, targets: entry.parsedTest.targets });
        continue;
      }

      const key = JSON.stringify(entry.args);
      if (!validatorKeys.has(key)) {
        validatorKeys.add(key);
        validators.push({ script: name, args: entry.args });
      }
    }
  }

  return {
    scripts: discoveredScripts,
    imports,
    validators,
    testTargets,
    suites,
    extraCommands,
  };
}

/**
 * Parse a positive integer concurrency value for `--concurrency=N`.
 *
 * @param {string | undefined} raw
 * @returns {number}
 */
function parseConcurrencyValue(raw) {
  if (typeof raw !== "string" || !/^\d+$/.test(raw.trim())) {
    throw new Error(`Invalid concurrency value: ${raw ?? "(missing)"} (expected integer 1..${MAX_CONCURRENCY})`);
  }
  const value = Number.parseInt(raw.trim(), 10);
  if (!Number.isSafeInteger(value) || value < 1 || value > MAX_CONCURRENCY) {
    throw new Error(`Invalid concurrency value: ${raw} (expected integer 1..${MAX_CONCURRENCY})`);
  }
  return value;
}

/**
 * Parse CLI arguments for `scripts/run-tests.mjs`.
 *
 * @param {string[]} argv
 */
export function parseCliArgs(argv) {
  let help = false;
  let keepGoing = false;
  let concurrency;
  const passthrough = [];

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "-h" || arg === "--help") {
      help = true;
      continue;
    }
    if (arg === "--keep-going") {
      keepGoing = true;
      continue;
    }
    if (arg === "--concurrency" || arg === "--test-concurrency") {
      concurrency = parseConcurrencyValue(argv[++i]);
      continue;
    }
    if (arg.startsWith("--concurrency=")) {
      concurrency = parseConcurrencyValue(arg.slice("--concurrency=".length));
      continue;
    }
    if (arg.startsWith("--test-concurrency=")) {
      concurrency = parseConcurrencyValue(arg.slice("--test-concurrency=".length));
      continue;
    }
    if (BOOLEAN_TEST_FLAGS.has(arg) || /^--test-[a-z-]+=.+$/.test(arg)) {
      passthrough.push(arg);
      continue;
    }
    throw new Error(`Unknown argument: ${arg}`);
  }

  return { help, keepGoing, concurrency, passthrough };
}

/**
 * Assemble the argument list for the unified `node --test` invocation.
 *
 * @param {ReturnType<typeof parseTestScripts>} plan
 * @param {{ concurrency?: number; passthrough?: string[] }} [options]
 * @returns {string[]}
 */
export function buildNodeTestArgs(plan, options = {}) {
  const args = [];
  for (const specifier of plan.imports) {
    args.push("--import", specifier);
  }
  args.push("--test");
  if (options.concurrency !== undefined) {
    args.push(`--test-concurrency=${options.concurrency}`);
  }
  if (options.passthrough?.length) {
    args.push(...options.passthrough);
  }
  args.push(...plan.testTargets);
  return args;
}

function exitCodeOf(result) {
  if (result.error) {
    console.error(result.error.message);
    return 1;
  }
  if (typeof result.status === "number") {
    return result.status;
  }
  return 1;
}

function printUsage() {
  console.log("Usage: node scripts/run-tests.mjs [--concurrency=N] [--keep-going] [--test-<option>=<value>...]");
}

/**
 * Execute all `test:*` validators and unit tests declared in `package.json`.
 *
 * @param {string[]} [argv]
 * @param {{ webDir?: string; env?: NodeJS.ProcessEnv; stdio?: import("node:child_process").StdioOptions }} [options]
 * @returns {number}
 */
export function runTests(argv = process.argv.slice(2), options = {}) {
  let cli;
  try {
    cli = parseCliArgs(argv);
  } catch (error) {
    console.error(error instanceof Error ? error.message : String(error));
    printUsage();
    return 2;
  }

  if (cli.help) {
    printUsage();
    return 0;
  }

  const webDir = options.webDir ?? WEB_DIR;
  const env = options.env ?? process.env;
  const stdio = options.stdio ?? "inherit";
  const pkg = JSON.parse(readFileSync(path.join(webDir, "package.json"), "utf8"));
  const plan = parseTestScripts(pkg.scripts);

  if (plan.scripts.length === 0) {
    console.error("No test:* scripts found in web/package.json");
    return 1;
  }

  let firstFailure = 0;
  const recordFailure = (code) => {
    if (code !== 0 && firstFailure === 0) {
      firstFailure = code;
    }
  };

  for (const validator of plan.validators) {
    const result = spawnSync(process.execPath, validator.args, {
      cwd: webDir,
      env,
      stdio,
    });
    const code = exitCodeOf(result);
    if (code !== 0) {
      recordFailure(code);
      if (!cli.keepGoing) return code;
    }
  }

  for (const extra of plan.extraCommands) {
    const result = spawnSync(extra.command, {
      cwd: webDir,
      env,
      shell: true,
      stdio,
    });
    const code = exitCodeOf(result);
    if (code !== 0) {
      recordFailure(code);
      if (!cli.keepGoing) return code;
    }
  }

  if (plan.testTargets.length > 0) {
    const args = buildNodeTestArgs(plan, cli);
    const result = spawnSync(process.execPath, args, {
      cwd: webDir,
      env,
      stdio,
    });
    const code = exitCodeOf(result);
    recordFailure(code);
  }

  return firstFailure;
}

function isMainModule(metaUrl, argv1 = process.argv[1]) {
  if (!argv1) return false;
  try {
    return realpathSync(argv1) === realpathSync(fileURLToPath(metaUrl));
  } catch {
    return path.resolve(argv1) === fileURLToPath(metaUrl);
  }
}

if (isMainModule(import.meta.url)) {
  process.exit(runTests());
}
