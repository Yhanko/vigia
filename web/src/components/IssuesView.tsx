import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { apiFetch, getErrorMessage } from "../api/client";
import {
  EmptyState,
  ErrorState,
  LoadingState,
  LocalDateTime,
} from "./ViewState";
import {
  formatChartLabel,
  formatIssueStatus,
  formatLevel,
} from "../utils/format";
import type { components } from "../api/schema";

type Schemas = components["schemas"];

export interface IssueItem {
  id: string;
  projectId: string;
  title: string;
  culprit: string;
  level: string;
  status: string;
  assignedTo?: string;
  firstSeen: string;
  lastSeen: string;
  eventCount: number;
  affectedUsersEstimate: number;
  lastEnvironment: string;
  lastRelease: string;
  resolvedInRelease?: string;
}

export interface OccurrenceBucket {
  start: string;
  count: number;
}

export interface MemberOption {
  userId: string;
  name: string;
  email: string;
}

// OccurrencesChart draws one bar per bucket. Plain SVG, no chart library; the
// total is also given as text for screen readers (TASKS 2.8, §18.4).
export function OccurrencesChart({
  buckets,
  range,
}: {
  buckets: OccurrenceBucket[];
  range: "24h" | "14d";
}) {
  const max = Math.max(1, ...buckets.map((b) => b.count));
  const total = buckets.reduce((sum, b) => sum + b.count, 0);
  const width = 280;
  const height = 64;
  const barW = buckets.length > 0 ? width / buckets.length : width;
  const period =
    range === "24h" ? "nas últimas 24 horas" : "nos últimos 14 dias";
  return (
    <figure>
      <svg
        role="img"
        aria-label={`${total} ocorrências ${period}`}
        viewBox={`0 0 ${width} ${height}`}
        className="h-16 w-full"
        preserveAspectRatio="none"
      >
        {buckets.map((b, i) => {
          const h = (b.count / max) * (height - 4);
          return (
            <rect
              key={b.start}
              x={i * barW + 1}
              y={height - h}
              width={Math.max(barW - 2, 1)}
              height={h}
              className={b.count > 0 ? "fill-indigo-500" : "fill-slate-800"}
            >
              <title>{`${formatChartLabel(b.start, range)}: ${b.count}`}</title>
            </rect>
          );
        })}
      </svg>
      <figcaption className="mt-1 flex justify-between text-xs text-slate-400">
        <span>
          {buckets[0] ? formatChartLabel(buckets[0].start, range) : ""}
        </span>
        <span>{total} no período</span>
        <span>
          {buckets.length > 0
            ? formatChartLabel(buckets[buckets.length - 1].start, range)
            : ""}
        </span>
      </figcaption>
    </figure>
  );
}

export interface IssueEventItem {
  id: string;
  eventId: string;
  environment: string;
  release: string;
  level: string;
  platform: string;
  payloadSize: number;
  receivedAt: string;
  traceId?: string;
  tags: Record<string, string>;
  payload: {
    user?: Record<string, unknown>;
    contexts?: Record<string, Record<string, unknown>>;
    breadcrumbs?: {
      values?: Array<{
        timestamp?: string;
        category?: string;
        message?: string;
        level?: string;
      }>;
    };
    exception?: {
      values?: Array<{
        type?: string;
        value?: string;
        stacktrace?: {
          frames?: Array<{
            filename?: string;
            module?: string;
            function?: string;
            lineno?: number;
            in_app?: boolean;
            context_line?: string;
          }>;
        };
      }>;
    };
  };
}

// All event strings are rendered strictly as React text nodes (never HTML) — TASKS 2.8 security gate.
export function IssueDetailCard({
  issue,
  events,
  onAction,
  occurrences,
  range = "24h",
  onRangeChange,
  members = [],
  onAssign,
  onResolveInRelease,
  eventsLoading = false,
  eventsError,
  actionPending = false,
  onOpenTrace,
}: {
  issue: IssueItem;
  events: IssueEventItem[];
  onAction: (action: "resolve" | "ignore" | "unresolve" | "delete") => void;
  occurrences?: OccurrenceBucket[];
  range?: "24h" | "14d";
  onRangeChange?: (range: "24h" | "14d") => void;
  members?: MemberOption[];
  onAssign?: (userId: string) => void;
  onResolveInRelease?: (release: string) => void;
  eventsLoading?: boolean;
  eventsError?: string | null;
  actionPending?: boolean;
  onOpenTrace?: (traceId: string) => void;
}) {
  const latest = events[0];
  const frames =
    latest?.payload?.exception?.values?.[0]?.stacktrace?.frames ?? [];
  const breadcrumbs = latest?.payload?.breadcrumbs?.values ?? [];

  return (
    <div className="space-y-6 rounded-xl border border-slate-800 bg-slate-900 p-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <span className="inline-block rounded bg-slate-800 px-2 py-0.5 text-xs uppercase text-amber-300">
            {formatLevel(issue.level)} · {formatIssueStatus(issue.status)}
          </span>
          <h2 className="mt-2 text-lg font-semibold text-white break-all">
            {issue.title}
          </h2>
          <p className="text-xs text-slate-300">{issue.culprit}</p>
          <p className="mt-1 text-xs text-slate-400">
            Primeira ocorrência: <LocalDateTime iso={issue.firstSeen} /> ·
            Última: <LocalDateTime iso={issue.lastSeen} />
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            disabled={actionPending}
            onClick={() => onAction("resolve")}
            className="rounded-lg bg-emerald-700 px-3 py-1.5 text-xs font-medium text-white hover:bg-emerald-600 disabled:opacity-50"
          >
            Resolver
          </button>
          {onResolveInRelease && issue.lastRelease && (
            <button
              type="button"
              disabled={actionPending}
              onClick={() => onResolveInRelease(issue.lastRelease)}
              title="Só reabre se o erro voltar numa release mais recente"
              className="rounded-lg bg-emerald-900 px-3 py-1.5 text-xs font-medium text-white hover:bg-emerald-800 disabled:opacity-50"
            >
              Resolver na release {issue.lastRelease}
            </button>
          )}
          <button
            type="button"
            disabled={actionPending}
            onClick={() => onAction("ignore")}
            className="rounded-lg bg-slate-700 px-3 py-1.5 text-xs font-medium text-white hover:bg-slate-600 disabled:opacity-50"
          >
            Ignorar
          </button>
          <button
            type="button"
            disabled={actionPending}
            onClick={() => onAction("unresolve")}
            className="rounded-lg bg-amber-700 px-3 py-1.5 text-xs font-medium text-white hover:bg-amber-600 disabled:opacity-50"
          >
            Reabrir
          </button>
          <button
            type="button"
            disabled={actionPending}
            onClick={() => onAction("delete")}
            className="rounded-lg bg-rose-800 px-3 py-1.5 text-xs font-medium text-white hover:bg-rose-700 disabled:opacity-50"
          >
            Eliminar
          </button>
        </div>
      </div>

      {issue.resolvedInRelease && issue.status === "resolved" && (
        <p className="text-xs text-emerald-300">
          Resolvido na release {issue.resolvedInRelease}: só reabre se o erro
          aparecer numa release mais recente.
        </p>
      )}

      {onAssign && (
        <div className="flex items-center gap-2 text-xs">
          <label htmlFor="issue-assignee" className="text-slate-300">
            Atribuído a
          </label>
          <select
            id="issue-assignee"
            value={issue.assignedTo ?? ""}
            onChange={(e) => onAssign(e.target.value)}
            className="rounded-lg border border-slate-700 bg-slate-950 px-2 py-1 text-xs text-white"
          >
            <option value="">Ninguém</option>
            {members.map((m) => (
              <option key={m.userId} value={m.userId}>
                {m.name || m.email}
              </option>
            ))}
          </select>
        </div>
      )}

      {occurrences && (
        <div className="rounded-lg bg-slate-950 p-3">
          <div className="mb-2 flex items-center justify-between text-xs">
            <span className="text-slate-300">Ocorrências</span>
            {onRangeChange && (
              <div
                className="flex gap-1"
                role="group"
                aria-label="Período do gráfico"
              >
                {(["24h", "14d"] as const).map((r) => (
                  <button
                    key={r}
                    type="button"
                    aria-pressed={range === r}
                    onClick={() => onRangeChange(r)}
                    className={
                      range === r
                        ? "rounded bg-indigo-600 px-2 py-0.5 text-white"
                        : "rounded bg-slate-800 px-2 py-0.5 text-slate-200 hover:bg-slate-700"
                    }
                  >
                    {r === "24h" ? "24 horas" : "14 dias"}
                  </button>
                ))}
              </div>
            )}
          </div>
          <OccurrencesChart buckets={occurrences} range={range} />
        </div>
      )}

      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4 text-xs">
        <div className="rounded-lg bg-slate-950 p-3">
          <div className="text-slate-400">Ocorrências</div>
          <div className="mt-1 text-lg font-semibold text-white">
            {issue.eventCount}
          </div>
        </div>
        <div className="rounded-lg bg-slate-950 p-3">
          <div className="text-slate-400">Utilizadores (est.)</div>
          <div className="mt-1 text-lg font-semibold text-white">
            {issue.affectedUsersEstimate}
          </div>
        </div>
        <div className="rounded-lg bg-slate-950 p-3">
          <div className="text-slate-400">Ambiente</div>
          <div className="mt-1 font-mono text-white">
            {issue.lastEnvironment}
          </div>
        </div>
        <div className="rounded-lg bg-slate-950 p-3">
          <div className="text-slate-400">Release</div>
          <div className="mt-1 font-mono text-white">
            {issue.lastRelease || "—"}
          </div>
        </div>
      </div>

      {eventsLoading && (
        <p role="status" className="text-xs text-slate-300">
          A carregar eventos do issue…
        </p>
      )}
      {eventsError && <ErrorState message={eventsError} />}

      {latest && (
        <>
          <p className="text-xs text-slate-400">
            Último evento recebido em <LocalDateTime iso={latest.receivedAt} />
          </p>
          {latest.traceId && onOpenTrace && (
            <button
              type="button"
              onClick={() => onOpenTrace(latest.traceId ?? "")}
              className="rounded-lg bg-slate-800 px-3 py-1.5 text-xs font-medium text-white hover:bg-slate-700"
            >
              Ver trace deste evento
            </button>
          )}

          <div>
            <h3 className="mb-2 text-sm font-semibold text-slate-200">
              Etiquetas (Tags)
            </h3>
            <div className="flex flex-wrap gap-2">
              {Object.entries(latest.tags ?? {}).length === 0 ? (
                <p className="text-xs text-slate-400">
                  Sem etiquetas neste evento.
                </p>
              ) : (
                Object.entries(latest.tags ?? {}).map(([k, v]) => (
                  <span
                    key={k}
                    className="rounded-md bg-slate-950 border border-slate-800 px-2 py-1 text-xs font-mono"
                  >
                    <span className="text-slate-400">{k}:</span>{" "}
                    <span className="text-indigo-300">{v}</span>
                  </span>
                ))
              )}
            </div>
          </div>

          <div>
            <h3 className="mb-2 text-sm font-semibold text-slate-200">
              Stack Trace
            </h3>
            <div className="space-y-1.5 font-mono text-xs">
              {frames.length === 0 && (
                <p className="text-slate-400">Sem stack trace neste evento.</p>
              )}
              {frames.map((f, idx) => (
                <div
                  key={idx}
                  className={
                    f.in_app
                      ? "rounded border border-indigo-700/70 bg-indigo-950/40 p-2 text-slate-100"
                      : "rounded border border-slate-800 bg-slate-950 p-2 text-slate-300"
                  }
                >
                  <div>
                    <span className="font-semibold">
                      {f.function || "(anónima)"}
                    </span>{" "}
                    em <span>{f.filename || f.module || "?"}</span>
                    {f.lineno ? `:${f.lineno}` : ""}
                    {f.in_app && (
                      <span className="ml-2 rounded bg-indigo-600 px-1.5 py-0.5 text-[10px] text-white">
                        in_app
                      </span>
                    )}
                  </div>
                  {f.context_line && (
                    <pre className="mt-1 overflow-x-auto text-slate-200">
                      {f.context_line}
                    </pre>
                  )}
                </div>
              ))}
            </div>
          </div>

          {breadcrumbs.length > 0 && (
            <div>
              <h3 className="mb-2 text-sm font-semibold text-slate-200">
                Breadcrumbs
              </h3>
              <ul className="space-y-1 text-xs">
                {breadcrumbs.slice(-10).map((b, i) => (
                  <li
                    key={i}
                    className="rounded bg-slate-950 px-3 py-1.5 text-slate-200"
                  >
                    <span className="font-mono text-slate-400">
                      [{b.category || "info"}]
                    </span>{" "}
                    {b.message || ""}
                  </li>
                ))}
              </ul>
            </div>
          )}
        </>
      )}
    </div>
  );
}

export function IssuesView({
  orgId,
  projectId,
  issueId,
  onOpenTrace,
}: {
  orgId: string;
  projectId: string;
  issueId?: string;
  onOpenTrace?: (traceId: string) => void;
}) {
  const qc = useQueryClient();
  const [status, setStatus] = useState("unresolved");
  const [search, setSearch] = useState("");
  const [selectedId, setSelectedId] = useState<string | null>(issueId ?? null);
  const [range, setRange] = useState<"24h" | "14d">("24h");
  const [actionError, setActionError] = useState<string | null>(null);

  const issuesQ = useQuery({
    queryKey: ["issues", orgId, projectId, status, search],
    queryFn: () => {
      const qs = new URLSearchParams();
      if (status) qs.set("status", status);
      if (search.trim()) qs.set("search", search.trim());
      return apiFetch<Schemas["IssueListResponse"]>(
        `/api/v1/organizations/${orgId}/projects/${projectId}/issues?${qs.toString()}`,
      );
    },
    enabled: Boolean(orgId && projectId),
  });

  // An issue opened from a link may be outside the filters of the list.
  const linkedQ = useQuery({
    queryKey: ["issues", orgId, projectId, "one", issueId],
    queryFn: () =>
      apiFetch<Schemas["IssueResponse"]>(
        `/api/v1/organizations/${orgId}/issues/${issueId}`,
      ),
    enabled: Boolean(orgId && projectId && issueId && selectedId === issueId),
    retry: false,
  });

  const items = issuesQ.data?.items ?? [];
  // The first issue is shown when none is picked; queries and actions must
  // follow what is shown, not only an explicit pick.
  const selected =
    items.find((i) => i.id === selectedId) ??
    (selectedId && linkedQ.data?.id === selectedId ? linkedQ.data : items[0]);
  const activeId = selected?.id ?? null;

  const eventsQ = useQuery({
    queryKey: ["issue-events", orgId, activeId],
    queryFn: () =>
      apiFetch<Schemas["IssueEventListResponse"]>(
        `/api/v1/organizations/${orgId}/issues/${activeId}/events`,
      ),
    enabled: Boolean(orgId && activeId),
  });

  const occurrencesQ = useQuery({
    queryKey: ["issue-occurrences", orgId, activeId, range],
    queryFn: () =>
      apiFetch<Schemas["IssueOccurrencesResponse"]>(
        `/api/v1/organizations/${orgId}/issues/${activeId}/occurrences?range=${range}`,
      ),
    enabled: Boolean(orgId && activeId),
  });

  const membersQ = useQuery({
    queryKey: ["members", orgId],
    queryFn: () =>
      apiFetch<Schemas["MemberListResponse"]>(
        `/api/v1/organizations/${orgId}/members`,
      ),
    enabled: Boolean(orgId),
  });
  const activeMembers = (membersQ.data?.items ?? []).filter(
    (m) => m.status === "active",
  );

  const refreshIssues = () => {
    setActionError(null);
    void qc.invalidateQueries({ queryKey: ["issues", orgId, projectId] });
  };

  const onMutError = (err: unknown, fallback: string) => {
    setActionError(getErrorMessage(err, fallback));
  };

  const assignMut = useMutation({
    mutationFn: (userId: string) =>
      apiFetch(`/api/v1/organizations/${orgId}/issues/${activeId}/assign`, {
        method: "POST",
        body: JSON.stringify({ userId }),
      }),
    onSuccess: refreshIssues,
    onError: (err) => onMutError(err, "Não foi possível atribuir o issue."),
  });

  const resolveInReleaseMut = useMutation({
    mutationFn: (release: string) =>
      apiFetch(`/api/v1/organizations/${orgId}/issues/${activeId}/resolve`, {
        method: "POST",
        body: JSON.stringify({ inRelease: release }),
      }),
    onSuccess: refreshIssues,
    onError: (err) =>
      onMutError(err, "Não foi possível resolver o issue na release."),
  });

  const actionMut = useMutation({
    mutationFn: async (
      action: "resolve" | "ignore" | "unresolve" | "delete",
    ) => {
      if (!activeId) return;
      if (action === "delete") {
        await apiFetch(`/api/v1/organizations/${orgId}/issues/${activeId}`, {
          method: "DELETE",
        });
        setSelectedId(null);
        return;
      }
      await apiFetch(
        `/api/v1/organizations/${orgId}/issues/${activeId}/${action}`,
        { method: "POST" },
      );
    },
    onSuccess: refreshIssues,
    onError: (err) =>
      onMutError(err, "Não foi possível executar a acção sobre o issue."),
  });

  if (!projectId) {
    return (
      <EmptyState message='Selecciona um projecto em "Projectos e SDK" para ver e investigar os issues.' />
    );
  }

  return (
    <div className="space-y-4">
      {actionError && <ErrorState message={actionError} />}

      <div className="flex flex-wrap items-center gap-3">
        <select
          aria-label="Filtrar por estado"
          value={status}
          onChange={(e) => setStatus(e.target.value)}
          className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-sm text-white"
        >
          <option value="">Todos os estados</option>
          <option value="unresolved">Por resolver</option>
          <option value="regressed">Regredidos</option>
          <option value="resolved">Resolvidos</option>
          <option value="ignored">Ignorados</option>
        </select>
        <input
          type="search"
          aria-label="Pesquisar erro ou ficheiro"
          placeholder="Pesquisar erro ou ficheiro…"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          className="flex-1 min-w-48 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-sm text-white"
        />
      </div>

      {issuesQ.isLoading ? (
        <LoadingState message="A carregar issues…" />
      ) : issuesQ.isError ? (
        <ErrorState
          message={getErrorMessage(
            issuesQ.error,
            "Não foi possível carregar os issues.",
          )}
          onRetry={() => void issuesQ.refetch()}
        />
      ) : (
        <div className="grid gap-4 lg:grid-cols-12">
          <div className="lg:col-span-5 space-y-2">
            {items.length === 0 && (
              <EmptyState message="Sem issues para os filtros seleccionados." />
            )}
            {items.map((iss) => (
              <button
                key={iss.id}
                type="button"
                aria-current={selected?.id === iss.id ? "true" : undefined}
                onClick={() => setSelectedId(iss.id)}
                className={`w-full text-left rounded-xl border p-4 transition ${
                  selected?.id === iss.id
                    ? "border-indigo-500 bg-slate-900"
                    : "border-slate-800 bg-slate-900/60 hover:border-slate-700"
                }`}
              >
                <div className="flex items-center justify-between gap-2 text-xs text-slate-300">
                  <span className="uppercase text-amber-300">
                    {formatLevel(iss.level)} · {formatIssueStatus(iss.status)}
                  </span>
                  <span>{iss.eventCount} eventos</span>
                </div>
                <div className="mt-1 font-medium text-sm text-white line-clamp-2">
                  {iss.title}
                </div>
                <div className="mt-1 flex items-center justify-between gap-2 text-xs text-slate-400">
                  <span className="truncate">{iss.culprit}</span>
                  <LocalDateTime iso={iss.lastSeen} className="shrink-0" />
                </div>
              </button>
            ))}
          </div>

          <div className="lg:col-span-7">
            {selected ? (
              <IssueDetailCard
                onOpenTrace={onOpenTrace}
                issue={selected}
                events={eventsQ.data?.items ?? []}
                eventsLoading={eventsQ.isLoading}
                eventsError={
                  eventsQ.isError
                    ? getErrorMessage(
                        eventsQ.error,
                        "Não foi possível carregar os eventos deste issue.",
                      )
                    : null
                }
                actionPending={
                  actionMut.isPending ||
                  assignMut.isPending ||
                  resolveInReleaseMut.isPending
                }
                onAction={(a) => actionMut.mutate(a)}
                occurrences={occurrencesQ.data?.buckets}
                range={range}
                onRangeChange={setRange}
                members={activeMembers}
                onAssign={(userId) => assignMut.mutate(userId)}
                onResolveInRelease={(release) =>
                  resolveInReleaseMut.mutate(release)
                }
              />
            ) : (
              <EmptyState message="Selecciona um issue para ver o stack trace e os eventos." />
            )}
          </div>
        </div>
      )}
    </div>
  );
}
