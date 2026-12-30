import { useQuery } from "@tanstack/react-query";
import { apiFetch, getErrorMessage } from "../api/client";
import type { components } from "../api/schema";
import {
  EmptyState,
  ErrorState,
  LoadingState,
  LocalDateTime,
} from "./ViewState";
import { MonitorStateBadge, useMonitors } from "./MonitorsView";
import { formatLevel } from "../utils/format";

type Schemas = components["schemas"];

export function RecentIssues({
  orgId,
  projectId,
}: {
  orgId: string;
  projectId: string;
}) {
  const issuesQ = useQuery({
    queryKey: ["recent-issues", orgId, projectId],
    queryFn: () =>
      apiFetch<Schemas["IssueListResponse"]>(
        `/api/v1/organizations/${orgId}/projects/${projectId}/issues?status=unresolved&limit=5`,
      ),
    enabled: Boolean(orgId && projectId),
    refetchInterval: 60_000,
  });
  if (issuesQ.isError) {
    return (
      <ErrorState
        message={getErrorMessage(
          issuesQ.error,
          "Não foi possível carregar os erros.",
        )}
        onRetry={() => void issuesQ.refetch()}
      />
    );
  }
  if (!issuesQ.data) return <LoadingState message="A carregar erros…" />;
  if (issuesQ.data.items.length === 0) {
    return <p className="text-sm text-slate-300">Sem erros por resolver.</p>;
  }
  return (
    <ul className="space-y-1 text-xs text-slate-200">
      {issuesQ.data.items.map((i) => (
        <li key={i.id} className="rounded bg-slate-950 px-3 py-2">
          <div className="break-all font-medium">{i.title}</div>
          <div className="text-slate-300">
            {formatLevel(i.level)} · {i.eventCount} ocorrências ·{" "}
            <LocalDateTime iso={i.lastSeen} />
          </div>
        </li>
      ))}
    </ul>
  );
}

// OverviewView is the health summary of a project (README §18.2).
export function OverviewView({
  orgId,
  projectId,
}: {
  orgId: string;
  projectId: string;
}) {
  const monitorsQ = useMonitors(orgId, projectId);
  if (!projectId) {
    return (
      <EmptyState message='Selecciona um projecto em "Projectos e SDK" para ver o resumo.' />
    );
  }
  const active = (monitorsQ.data?.items ?? []).filter((m) => m.enabled);
  const down = active.filter((m) => m.state === "down");
  const pending = active.filter((m) => m.state === "pending");

  return (
    <div className="grid gap-4 md:grid-cols-2">
      <section className="min-w-0 rounded-xl border border-slate-800 bg-slate-900 p-5">
        <h2 className="mb-3 font-semibold text-white">Disponibilidade</h2>
        {monitorsQ.isError ? (
          <ErrorState
            message={getErrorMessage(
              monitorsQ.error,
              "Não foi possível carregar os monitores.",
            )}
            onRetry={() => void monitorsQ.refetch()}
          />
        ) : !monitorsQ.data ? (
          <LoadingState message="A carregar monitores…" />
        ) : active.length === 0 ? (
          <p className="text-sm text-slate-300">Sem monitores ligados.</p>
        ) : (
          <>
            <p className="text-sm text-slate-200">
              {down.length > 0
                ? `${down.length} de ${active.length} monitores em falha`
                : pending.length > 0
                  ? `Sem falhas; ${pending.length} de ${active.length} monitores por verificar`
                  : `Todos os ${active.length} monitores disponíveis`}
            </p>
            <ul className="mt-3 space-y-2 text-sm text-white">
              {down.map((m) => (
                <li key={m.id} className="flex flex-wrap items-center gap-2">
                  {m.name} <MonitorStateBadge monitor={m} />
                  {m.stateChangedAt && (
                    <span className="text-xs text-slate-300">
                      desde <LocalDateTime iso={m.stateChangedAt} />
                    </span>
                  )}
                </li>
              ))}
            </ul>
          </>
        )}
      </section>
      <section className="min-w-0 rounded-xl border border-slate-800 bg-slate-900 p-5">
        <h2 className="mb-3 font-semibold text-white">Erros por resolver</h2>
        <RecentIssues orgId={orgId} projectId={projectId} />
      </section>
    </div>
  );
}
