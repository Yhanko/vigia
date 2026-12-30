// Formatting and Portuguese UI localization helpers (README §18.4, TASKS 2.8).
// Storage and API timestamps are UTC ISO-8601; presentation uses the user's local timezone.

export function getUserTimeZone(): string {
  try {
    return Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC";
  } catch {
    return "UTC";
  }
}

export function formatDateTime(iso: string, timeZone?: string): string {
  if (!iso) return "—";
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return new Intl.DateTimeFormat("pt-PT", {
    dateStyle: "short",
    timeStyle: "short",
    ...(timeZone ? { timeZone } : {}),
  }).format(date);
}

export function formatChartLabel(
  iso: string,
  range: "24h" | "14d",
  timeZone?: string,
): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return range === "24h"
    ? new Intl.DateTimeFormat("pt-PT", {
        hour: "2-digit",
        minute: "2-digit",
        ...(timeZone ? { timeZone } : {}),
      }).format(date)
    : new Intl.DateTimeFormat("pt-PT", {
        day: "2-digit",
        month: "2-digit",
        ...(timeZone ? { timeZone } : {}),
      }).format(date);
}

export function formatIssueStatus(status: string): string {
  switch (status) {
    case "unresolved":
      return "Por resolver";
    case "regressed":
      return "Regredido";
    case "resolved":
      return "Resolvido";
    case "ignored":
      return "Ignorado";
    default:
      return status;
  }
}

export function formatLevel(level: string): string {
  switch (level.toLowerCase()) {
    case "fatal":
      return "Fatal";
    case "error":
      return "Erro";
    case "warning":
      return "Aviso";
    case "info":
      return "Info";
    case "debug":
      return "Depuração";
    default:
      return level;
  }
}

export function formatRuleType(ruleType: string): string {
  switch (ruleType) {
    case "new_issue":
      return "Novo issue";
    case "regression":
      return "Regressão";
    case "spike":
      return "Pico";
    default:
      return ruleType;
  }
}

export function formatTriggerType(triggerType: string): string {
  switch (triggerType) {
    case "new_issue":
      return "Novo issue";
    case "regression":
      return "Regressão";
    case "spike":
      return "Pico";
    case "test":
      return "Teste";
    default:
      return triggerType;
  }
}

export function formatChannel(channel: string): string {
  switch (channel.toLowerCase()) {
    case "email":
      return "Email";
    case "telegram":
      return "Telegram";
    case "whatsapp":
      return "WhatsApp";
    default:
      return channel;
  }
}

export function formatDestinationStatus(status: string): string {
  switch (status) {
    case "verified":
      return "Verificado";
    case "active":
      return "Activo";
    case "pending":
      return "Pendente";
    case "disabled":
      return "Desactivado";
    case "none":
      return "Não configurado";
    default:
      return status;
  }
}

export function formatCredentialKind(kind: string): string {
  switch (kind) {
    case "dsn":
      return "DSN";
    case "ingest":
      return "Ingestão";
    case "client":
      return "CLI / Cliente";
    default:
      return kind;
  }
}

export function formatMemberRole(role: string): string {
  switch (role) {
    case "owner":
      return "Proprietário";
    case "admin":
      return "Administrador";
    case "member":
      return "Membro";
    case "viewer":
      return "Leitura";
    default:
      return role;
  }
}

export function formatAuditResult(result: string): string {
  switch (result) {
    case "success":
      return "Sucesso";
    case "denied":
      return "Negado";
    case "failure":
      return "Falha";
    default:
      return result;
  }
}

export function formatDay(iso: string, timeZone?: string): string {
  return new Intl.DateTimeFormat("pt-PT", {
    day: "2-digit",
    month: "2-digit",
    ...(timeZone ? { timeZone } : {}),
  }).format(new Date(iso));
}

// Rounded down: 99.996% must not read as 100%.
export function formatPercent(value?: number | null): string {
  if (value === undefined || value === null) return "Sem dados";
  return `${(Math.floor(value * 100) / 100).toLocaleString("pt-PT")}%`;
}

export function formatDuration(us: number): string {
  if (us < 1000) return `${Math.round(us)} µs`;
  const [value, unit] = us < 1_000_000 ? [us / 1000, "ms"] : [us / 1e6, "s"];
  return `${value.toLocaleString("pt-PT", { maximumFractionDigits: 1 })} ${unit}`;
}

export function formatMonitorState(state: string): string {
  switch (state) {
    case "up":
      return "Disponível";
    case "down":
      return "Em falha";
    case "pending":
      return "Por verificar";
    default:
      return state;
  }
}

export function formatMonitorError(code?: string): string {
  switch (code) {
    case "UNEXPECTED_STATUS":
      return "resposta HTTP inesperada";
    case "CONTENT_MISMATCH":
      return "conteúdo esperado em falta";
    case "TIMEOUT":
      return "tempo esgotado";
    case "DNS_FAILED":
      return "nome não encontrado (DNS)";
    case "TLS_FAILED":
      return "certificado ou ligação TLS";
    case "CONNECT_FAILED":
      return "sem ligação ao servidor";
    default:
      return code?.startsWith("BLOCKED_")
        ? "destino não permitido"
        : "erro de ligação";
  }
}
