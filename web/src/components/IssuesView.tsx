import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { apiFetch } from "../api/client";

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
}: {
  issue: IssueItem;
  events: IssueEventItem[];
  onAction: (action: "resolve" | "ignore" | "unresolve" | "delete") => void;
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
            {issue.level} · {issue.status}
          </span>
          <h2 className="mt-2 text-lg font-semibold text-white break-all">
            {issue.title}
          </h2>
          <p className="text-xs text-slate-400">{issue.culprit}</p>
        </div>
        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            onClick={() => onAction("resolve")}
            className="rounded-lg bg-emerald-700 px-3 py-1.5 text-xs font-medium text-white hover:bg-emerald-600"
          >
            Resolver
          </button>
          <button
            type="button"
            onClick={() => onAction("ignore")}
            className="rounded-lg bg-slate-700 px-3 py-1.5 text-xs font-medium text-white hover:bg-slate-600"
          >
            Ignorar
          </button>
          <button
            type="button"
            onClick={() => onAction("unresolve")}
            className="rounded-lg bg-amber-700 px-3 py-1.5 text-xs font-medium text-white hover:bg-amber-600"
          >
            Reabrir
          </button>
          <button
            type="button"
            onClick={() => onAction("delete")}
            className="rounded-lg bg-rose-800 px-3 py-1.5 text-xs font-medium text-white hover:bg-rose-700"
          >
            Eliminar
          </button>
        </div>
      </div>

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

      {latest && (
        <>
          <div>
            <h3 className="mb-2 text-sm font-semibold text-slate-200">Tags</h3>
            <div className="flex flex-wrap gap-2">
              {Object.entries(latest.tags ?? {}).map(([k, v]) => (
                <span
                  key={k}
                  className="rounded-md bg-slate-950 border border-slate-800 px-2 py-1 text-xs font-mono"
                >
                  <span className="text-slate-400">{k}:</span>{" "}
                  <span className="text-indigo-300">{v}</span>
                </span>
              ))}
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
                      : "rounded border border-slate-800 bg-slate-950 p-2 text-slate-400"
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
                    <pre className="mt-1 overflow-x-auto text-slate-300">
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
                    className="rounded bg-slate-950 px-3 py-1.5 text-slate-300"
                  >
                    <span className="font-mono text-slate-500">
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
}: {
  orgId: string;
  projectId: string;
}) {
  const qc = useQueryClient();
  const [status, setStatus] = useState("unresolved");
  const [search, setSearch] = useState("");
  const [selectedId, setSelectedId] = useState<string | null>(null);

  const issuesQ = useQuery({
    queryKey: ["issues", orgId, projectId, status, search],
    queryFn: () => {
      const qs = new URLSearchParams();
      if (status) qs.set("status", status);
      if (search.trim()) qs.set("search", search.trim());
      return apiFetch<{ items: IssueItem[] }>(
        `/api/v1/organizations/${orgId}/projects/${projectId}/issues?${qs.toString()}`,
      );
    },
    enabled: Boolean(orgId && projectId),
  });

  const eventsQ = useQuery({
    queryKey: ["issue-events", orgId, selectedId],
    queryFn: () =>
      apiFetch<{ items: IssueEventItem[] }>(
        `/api/v1/organizations/${orgId}/issues/${selectedId}/events`,
      ),
    enabled: Boolean(orgId && selectedId),
  });

  const actionMut = useMutation({
    mutationFn: async (
      action: "resolve" | "ignore" | "unresolve" | "delete",
    ) => {
      if (!selectedId) return;
      if (action === "delete") {
        await apiFetch(`/api/v1/organizations/${orgId}/issues/${selectedId}`, {
          method: "DELETE",
        });
        setSelectedId(null);
        return;
      }
      await apiFetch(
        `/api/v1/organizations/${orgId}/issues/${selectedId}/${action}`,
        { method: "POST" },
      );
    },
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["issues", orgId, projectId] });
    },
  });

  const items = issuesQ.data?.items ?? [];
  const selected = items.find((i) => i.id === selectedId) ?? items[0];

  return (
    <div className="space-y-4">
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
          placeholder="Pesquisar erro ou ficheiro..."
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          className="flex-1 min-w-48 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-sm text-white"
        />
      </div>

      <div className="grid gap-4 lg:grid-cols-12">
        <div className="lg:col-span-5 space-y-2">
          {items.length === 0 && (
            <div className="rounded-xl border border-slate-800 bg-slate-900 p-6 text-sm text-slate-400">
              Sem issues para os filtros seleccionados.
            </div>
          )}
          {items.map((iss) => (
            <button
              key={iss.id}
              type="button"
              onClick={() => setSelectedId(iss.id)}
              className={`w-full text-left rounded-xl border p-4 transition ${
                selected?.id === iss.id
                  ? "border-indigo-500 bg-slate-900"
                  : "border-slate-800 bg-slate-900/60 hover:border-slate-700"
              }`}
            >
              <div className="flex items-center justify-between gap-2 text-xs text-slate-400">
                <span className="uppercase text-amber-300">{iss.level}</span>
                <span>{iss.eventCount} eventos</span>
              </div>
              <div className="mt-1 font-medium text-sm text-white line-clamp-2">
                {iss.title}
              </div>
              <div className="mt-1 text-xs text-slate-400 truncate">
                {iss.culprit}
              </div>
            </button>
          ))}
        </div>

        <div className="lg:col-span-7">
          {selected ? (
            <IssueDetailCard
              issue={selected}
              events={eventsQ.data?.items ?? []}
              onAction={(a) => actionMut.mutate(a)}
            />
          ) : (
            <div className="rounded-xl border border-slate-800 bg-slate-900 p-8 text-center text-sm text-slate-400">
              Selecciona um issue para ver o stack trace e os eventos.
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
