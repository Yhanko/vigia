import type { components } from "./schema";

// Cookie-only API client for Vigia (TASKS 2.8 security gate).
// Session cookies are HttpOnly (never stored in Web Storage); state-changing
// requests attach X-CSRF-Token. The API returns that token in the body of the
// sign-in, MFA, refresh and reauth responses; it is kept in memory only, so a
// reloaded page asks for another one (renewCSRFToken).

type Schemas = components["schemas"];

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

// Standardized, non-leaking Portuguese messages mapped from docs/api/error-catalog.md.
// Internal/5xx details or unmapped server strings are never surfaced to end users.
const SAFE_ERROR_MESSAGES: Readonly<Record<string, string>> = {
  UNAUTHENTICATED: "Sessão necessária. Inicia sessão para continuar.",
  INVALID_CREDENTIALS: "Credenciais inválidas.",
  SESSION_EXPIRED: "A tua sessão expirou. Inicia sessão novamente.",
  SSO_NOT_AVAILABLE:
    "Este email não tem entrada por SSO activa. Usa a palavra-passe.",
  SSO_LOGIN_EXPIRED: "O pedido de entrada expirou. Começa outra vez.",
  SSO_ACCESS_DENIED:
    "Esta conta não pode entrar por este fornecedor. Fala com o proprietário da organização.",
  SSO_DNS_RECORD_NOT_FOUND:
    "Ainda não encontrámos o registo DNS. Pode demorar algumas horas a aparecer.",
  MFA_REQUIRED: "É necessária verificação MFA para continuar.",
  INVALID_MFA_CODE: "Código MFA inválido.",
  REAUTH_REQUIRED:
    "Esta acção exige re-autenticação recente. Confirma a tua sessão.",
  INVALID_API_KEY: "Credencial inválida ou revogada.",
  FORBIDDEN: "Não tens permissão para executar esta acção.",
  INSUFFICIENT_SCOPE: "A credencial não tem permissões para esta operação.",
  CSRF_INVALID:
    "Pedido rejeitado por validação de segurança. Actualiza a página e tenta novamente.",
  MFA_SETUP_REQUIRED:
    'A tua função exige autenticação em dois passos. Activa-a em "A minha conta".',
  EMAIL_NOT_VERIFIED:
    "Verifica o teu endereço de email antes de realizar esta acção.",
  PROTECTED_RESOURCE: "Este recurso está protegido e não pode ser alterado.",
  INVALID_JSON: "Os dados enviados são inválidos.",
  VALIDATION_FAILED: "Verifica os campos preenchidos e tenta novamente.",
  INVALID_CURSOR: "Paginação inválida. Actualiza a lista e tenta novamente.",
  INVALID_TIME_RANGE: "O intervalo temporal escolhido é inválido.",
  RESOURCE_NOT_FOUND: "O recurso pedido não foi encontrado.",
  METHOD_NOT_ALLOWED: "Operação não permitida.",
  CONFLICT: "Já existe um registo com esses dados.",
  IDEMPOTENCY_CONFLICT: "Este pedido já foi enviado com dados diferentes.",
  IDEMPOTENCY_IN_PROGRESS: "Este pedido ainda está a ser processado.",
  PAYLOAD_TOO_LARGE: "Os dados enviados excedem o limite permitido.",
  UNSUPPORTED_MEDIA_TYPE: "Formato de pedido não suportado.",
  RATE_LIMIT_EXCEEDED:
    "Demasiados pedidos num curto espaço de tempo. Aguarda alguns segundos.",
  QUERY_TOO_EXPENSIVE:
    "A pesquisa demorou demasiado. Escolhe um período mais curto ou mais filtros.",
  QUOTA_EXCEEDED: "A quota do plano da organização foi atingida.",
  SSRF_BLOCKED: "O destino indicado não é permitido por política de segurança.",
  WEBHOOK_VERIFICATION_FAILED:
    "Não foi possível verificar o endpoint de destino.",
  INVALID_STATE: "O estado actual não permite esta acção.",
  REENTER_CREDENTIALS_REQUIRED:
    "Mudaste o servidor de origem. Indica as credenciais outra vez.",
  DB_PRIVILEGE_VIOLATION:
    "O utilizador da base de dados tem mais permissões do que só leitura.",
  COLLECTOR_EXECUTION_FAILED:
    "A origem dos dados não respondeu ou respondeu mal. Confirma o endereço e as credenciais.",
  INVITATION_REFUSED:
    "Esta pessoa recusou o convite. Não pode ser convidada de novo.",
  DESTINATION_UNREACHABLE:
    "O bot não consegue escrever aí. Confirma que está no servidor e que pode enviar mensagens.",
  WEBPUSH_NOT_CONFIGURED:
    "Esta instalação do Vigia não envia notificações para o browser.",
  TOO_MANY_STREAMS: "Demasiadas ligações em tempo real abertas.",
  INTERNAL_ERROR:
    "Ocorreu um erro temporário. Tenta novamente dentro de instantes.",
  UPSTREAM_UNAVAILABLE:
    "O serviço externo está temporariamente indisponível. Tenta novamente.",
  SERVICE_UNAVAILABLE:
    "Serviço temporariamente indisponível. Tenta novamente dentro de instantes.",
};

export function getErrorMessage(err: unknown, fallback: string): string {
  if (!(err instanceof APIError)) {
    return fallback;
  }
  const mapped = SAFE_ERROR_MESSAGES[err.code];
  if (mapped) {
    return mapped;
  }
  if (err.status >= 500) {
    return SAFE_ERROR_MESSAGES.INTERNAL_ERROR;
  }
  return fallback;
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

let csrfToken = "";

export function hasCSRFToken(): boolean {
  return Boolean(csrfToken || readCSRFCookie());
}

const CSRF_PATH = "/api/v1/auth/csrf";

let renewal: Promise<Schemas["CSRFTokenResponse"]> | null = null;

// Each new token replaces the last one, so simultaneous callers share a request.
export function renewCSRFToken(): Promise<Schemas["CSRFTokenResponse"]> {
  renewal ??= send<Schemas["CSRFTokenResponse"]>(CSRF_PATH, {
    method: "POST",
  }).finally(() => {
    renewal = null;
  });
  return renewal;
}

export async function apiFetch<T>(
  path: string,
  init: RequestInit = {},
): Promise<T> {
  try {
    return await send<T>(path, init);
  } catch (err) {
    // Another tab of this session took a new token. The API refuses before it
    // does anything, so the request can be sent again, once.
    if (
      !(err instanceof APIError && err.code === "CSRF_INVALID") ||
      !hasCSRFToken()
    ) {
      throw err;
    }
    await renewCSRFToken();
    return send<T>(path, init);
  }
}

async function send<T>(path: string, init: RequestInit): Promise<T> {
  const method = (init.method ?? "GET").toUpperCase();
  const headers = new Headers(init.headers);
  if (!headers.has("Accept")) {
    headers.set("Accept", "application/json");
  }
  if (init.body !== undefined && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  if (method !== "GET" && method !== "HEAD" && method !== "OPTIONS") {
    const csrf = csrfToken || readCSRFCookie();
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

  if (res.ok && path === "/api/v1/auth/logout") {
    csrfToken = "";
  }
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

  if (path.startsWith("/api/v1/auth/")) {
    const next = (parsed as { csrfToken?: unknown } | undefined)?.csrfToken;
    if (typeof next === "string" && next) {
      csrfToken = next;
    }
  }

  return parsed as T;
}
