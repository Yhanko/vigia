// Cookie-only API client for Vigia (TASKS 2.8 security gate).
// Session cookies are HttpOnly (never stored in Web Storage); state-changing
// requests attach X-CSRF-Token read from the vigia_csrf cookie.

export interface APIErrorPayload {
  error?: {
    code?: string;
    message?: string;
    request_id?: string;
  };
}

export class APIError extends Error {
  readonly status: number;
  readonly code: string;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

export function getErrorMessage(err: unknown, fallback: string): string {
  return err instanceof APIError ? err.message : fallback;
}

export function readCSRFCookie(cookieString: string = document.cookie): string {
  const parts = cookieString.split(";");
  for (const part of parts) {
    const [k, ...rest] = part.trim().split("=");
    if (k === "vigia_csrf") {
      return decodeURIComponent(rest.join("="));
    }
  }
  return "";
}

export async function apiFetch<T>(
  path: string,
  init: RequestInit = {},
): Promise<T> {
  const method = (init.method ?? "GET").toUpperCase();
  const headers = new Headers(init.headers);
  if (!headers.has("Accept")) {
    headers.set("Accept", "application/json");
  }
  if (init.body !== undefined && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  if (method !== "GET" && method !== "HEAD" && method !== "OPTIONS") {
    const csrf = readCSRFCookie();
    if (csrf) {
      headers.set("X-CSRF-Token", csrf);
    }
  }

  const res = await fetch(path, {
    ...init,
    method,
    headers,
    credentials: "include",
  });

  if (res.status === 204) {
    return undefined as T;
  }

  const text = await res.text();
  let parsed: unknown = undefined;
  if (text) {
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = undefined;
    }
  }

  if (!res.ok) {
    const payload = parsed as APIErrorPayload | undefined;
    throw new APIError(
      res.status,
      payload?.error?.code ?? "HTTP_ERROR",
      payload?.error?.message ?? `Erro HTTP ${res.status}`,
    );
  }

  return parsed as T;
}
