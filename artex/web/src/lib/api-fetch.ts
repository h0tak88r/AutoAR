import { t } from "@/i18n";
import { getToken, goToLogin } from "@/lib/auth";
import { withBasePath } from "@/lib/base-path";

// ApiError is what http() throws for a non-2xx response: the message is the
// server's {error} (or "METHOD path: status"), and status lets callers tell
// failures apart.
export class ApiError extends Error {
  status: number;
  constructor(message: string, status: number) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

// ForbiddenError is thrown for a 403: the session is valid but may not do this.
// It is an ApiError with status 403, so existing status checks keep working,
// and its message is ready to show in a toast.
export class ForbiddenError extends ApiError {
  constructor(message: string) {
    super(message, 403);
    this.name = "ForbiddenError";
  }
}

// errorMessage returns the server's {error} text, or fallback for an empty or
// non-JSON error response.
export async function errorMessage(r: Response, fallback: string): Promise<string> {
  try {
    const payload = (await r.json()) as { error?: unknown };
    if (typeof payload.error === "string" && payload.error.trim()) return payload.error.trim();
  } catch {
    // Keep the fallback.
  }
  return fallback;
}

// allowedOr gives fallback for data the reader may not have, so one refused
// request does not empty a page that shows more. Other failures still throw.
export function allowedOr<T, F>(request: Promise<T>, fallback: F): Promise<T | F> {
  return request.catch((error: unknown) => {
    if (error instanceof ForbiddenError) return fallback;
    throw error;
  });
}

// apiFetch sends a request to the engine, /hunt/api<path>.
export function apiFetch(path: string, init?: RequestInit): Promise<Response> {
  return send(withBasePath(`/api${path}`), path, init);
}

// autoarFetch sends a request to AutoAR's own API, /api<path>, with the same token.
export function autoarFetch(path: string, init?: RequestInit): Promise<Response> {
  return send(`/api${path}`, path, init);
}

// Every API call goes through send, so a 401 and a 403 are handled in one place:
//   - 401: the session is gone. The tab goes to AutoAR's login and the call throws.
//   - 403: throws ForbiddenError with the server's message.
// Any other response is returned for the caller to read.
async function send(url: string, path: string, init?: RequestInit): Promise<Response> {
  const token = getToken();
  const r = await fetch(url, {
    ...init,
    credentials: "same-origin",
    redirect: "error",
    headers: {
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      ...(init?.headers as Record<string, string> | undefined),
    },
  });
  if (r.status === 401) {
    goToLogin();
    throw new ApiError(t("Unauthorized"), r.status);
  }
  if (r.status === 403) {
    throw new ForbiddenError(forbiddenMessage(await errorMessage(r, ""), init?.method, path));
  }
  return r;
}

// A bare "Forbidden" tells the reader nothing, so it is replaced; a server
// message that says more is kept.
function forbiddenMessage(message: string, method = "GET", path: string): string {
  if (message && message.toLowerCase() !== "forbidden") return message;
  return t("Only an admin can do this ({request}).", { request: `${method} ${path.split("?")[0]}` });
}
