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
    case "metric":
      return "Regra de métrica";
    case "monitor":
      return "Monitor em falha";
    case "platform":
      return "Aviso do Vigia";
    case "recovered":
      return "Recuperação";
    case "escalation":
      return "Escalonamento";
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
    case "webhook":
      return "Webhook";
    case "slack":
      return "Slack";
    case "teams":
      return "Microsoft Teams";
    case "webpush":
      return "Browser";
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
    case "pending_verification":
      return "Por verificar";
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

export function formatSeverity(severity: string): string {
  switch (severity) {
    case "critical":
      return "Crítico";
    case "warning":
      return "Aviso";
    case "info":
      return "Informação";
    default:
      return severity;
  }
}

export function formatIncidentStatus(status: string): string {
  switch (status) {
    case "open":
      return "Aberto";
    case "acknowledged":
      return "Reconhecido";
    case "resolved":
      return "Resolvido";
    default:
      return status;
  }
}

export function formatIncidentEvent(type: string): string {
  switch (type) {
    case "opened":
      return "Incidente aberto";
    case "reopened":
      return "Incidente reaberto";
    case "acknowledged":
      return "Reconhecido";
    case "resolved":
      return "Resolvido";
    case "assigned":
      return "Atribuído";
    case "note":
      return "Nota";
    case "issue_linked":
      return "Issue ligado";
    case "notification_sent":
      return "Notificações enviadas";
    case "notification_failed":
      return "Falha ao notificar";
    case "notification_suppressed":
      return "Notificações não enviadas";
    case "escalated":
      return "Escalonamento: nível avisado";
    case "escalation_skipped":
      return "Escalonamento: nível sem ninguém para avisar";
    case "escalation_ended":
      return "Escalonamento terminado";
    default:
      return type;
  }
}

const ESCALATION_REASONS: Record<string, string> = {
  exhausted: "Todos os níveis foram avisados e ninguém reconheceu.",
  policy_disabled: "O escalonamento foi desligado.",
  silenced: "À espera do fim de um silêncio.",
  maintenance: "À espera do fim de uma manutenção.",
  person_left: "pessoa que já não está na organização",
  empty_shift: "turno sem ninguém",
  schedule_removed: "turno apagado",
  destination_removed: "integração desligada",
  hourly_limit: "limite de avisos por hora",
  unknown_target: "alvo desconhecido",
};

// formatEscalation describes a step of the escalation from its metadata, or
// returns "" for any other entry of the timeline.
export function formatEscalation(
  type: string,
  meta: Record<string, unknown>,
  nameOf: (userId: string) => string,
): string {
  if (type === "escalation_ended" || meta.channel === "escalation") {
    return ESCALATION_REASONS[String(meta.reason)] ?? "";
  }
  if (type !== "escalated" && type !== "escalation_skipped") return "";
  const list = (v: unknown) => (Array.isArray(v) ? v.map(String) : []);
  const people = list(meta.user_ids).map(nameOf);
  const missing = list(meta.missing).map((m) => ESCALATION_REASONS[m] ?? m);
  return [
    `Nível ${String(meta.level)}, volta ${String(meta.round)}`,
    ...(people.length ? [`Pessoas: ${people.join(", ")}`] : []),
    ...(missing.length ? [`Sem aviso: ${missing.join(", ")}`] : []),
  ].join(". ");
}

export function formatIncidentSource(type: string): string {
  switch (type) {
    case "alert_rule":
      return "Regra de alerta";
    case "monitor":
      return "Monitor";
    case "issue":
      return "Issue";
    case "platform":
      return "Vigia";
    default:
      return type;
  }
}

export function formatNumber(value: number): string {
  return value.toLocaleString("pt-PT", { maximumSignificantDigits: 4 });
}

// localInputToISO reads a datetime-local field, which has no time zone.
export function localInputToISO(value: string): string {
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? "" : date.toISOString();
}

export function toLocalInput(date: Date): string {
  const local = new Date(date.getTime() - date.getTimezoneOffset() * 60_000);
  return local.toISOString().slice(0, 16);
}
