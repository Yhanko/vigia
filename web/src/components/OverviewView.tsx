import { useState } from "react";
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
import { ActiveIncidents } from "./ActiveIncidents";
import { EnvironmentSelect } from "./MetricsView";
import { Loaded } from "./ui";
import {
  formatDuration,
  formatLevel,
  formatPercent,
  formatSeverity,
} from "../utils/format";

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

const panelClass =
  "min-w-0 rounded-xl border border-slate-800 bg-slate-900 p-5";

// ServiceHealth shows the error rate and latency of each service, from the
// traces of the last hour.
function ServiceHealth({
  orgId,
  projectId,
}: {
  orgId: string;
  projectId: string;
}) {
  const healthQ = useQuery({
    queryKey: ["service-health", orgId, projectId],
    queryFn: () => {
      const to = new Date();
      const q = new URLSearchParams({
        from: new Date(to.getTime() - 3_600_000).toISOString(),
        to: to.toISOString(),
      });
      return apiFetch<Schemas["ServiceMapResponse"]>(
        `/api/v1/organizations/${orgId}/projects/${projectId}/service-map?${q}`,
      );
    },
    retry: false,
    refetchInterval: 60_000,
  });
  return (
    <section className={panelClass}>
      <h2 className="mb-3 font-semibold text-white">Serviços na última hora</h2>
      <Loaded query={healthQ} error="Não foi possível carregar os serviços.">
        {({ nodes }) =>
          nodes.length === 0 ? (
            <p className="text-sm text-slate-300">Sem traces na última hora.</p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm text-slate-200">
                <thead className="text-xs text-slate-300">
                  <tr>
                    <th scope="col">Serviço</th>
                    <th scope="col">Taxa de erro</th>
                    <th scope="col">Latência p95</th>
                  </tr>
                </thead>
                <tbody>
                  {nodes.map((n) => (
                    <tr key={n.service}>
                      <th scope="row" className="break-all font-normal">
                        {n.service}
                      </th>
                      <td>
                        {formatPercent(
                          n.spans > 0 ? (100 * n.errors) / n.spans : 0,
                        )}
                      </td>
                      <td>{formatDuration(n.p95Us)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )
        }
      </Loaded>
    </section>
  );
}

function RecentEvents({
  orgId,
  projectId,
  environmentId,
}: {
  orgId: string;
  projectId: string;
  environmentId: string;
}) {
  const eventsQ = useQuery({
    queryKey: ["telemetry-events", orgId, projectId, environmentId],
    queryFn: () => {
      const q = new URLSearchParams({
        organization_id: orgId,
        project_id: projectId,
        limit: "5",
      });
      if (environmentId) q.set("environment_id", environmentId);
      return apiFetch<Schemas["TelemetryEventListResponse"]>(
        `/api/v1/events?${q}`,
      );
    },
    refetchInterval: 60_000,
  });
  return (
    <section className={panelClass}>
      <h2 className="mb-3 font-semibold text-white">Eventos recentes</h2>
      <Loaded query={eventsQ} error="Não foi possível carregar os eventos.">
        {({ items }) =>
          items.length === 0 ? (
            <p className="text-sm text-slate-300">Sem eventos recentes.</p>
          ) : (
            <ul className="space-y-1 text-xs text-slate-200">
              {items.map((e) => (
                <li key={e.id} className="rounded bg-slate-950 px-3 py-2">
                  <div className="break-words font-medium">{e.title}</div>
                  <div className="break-all text-slate-300">
                    {formatSeverity(e.severity)} · {e.event_type} ·{" "}
                    <LocalDateTime iso={e.occurred_at} />
                  </div>
                </li>
              ))}
            </ul>
          )
        }
      </Loaded>
    </section>
  );
}

function Releases({ orgId, projectId }: { orgId: string; projectId: string }) {
  const releasesQ = useQuery({
    queryKey: ["releases", orgId, projectId],
    queryFn: () =>
      apiFetch<Schemas["ReleaseListResponse"]>(
        `/api/v1/organizations/${orgId}/projects/${projectId}/releases?limit=5`,
      ),
  });
  return (
    <section className={panelClass}>
      <h2 className="mb-3 font-semibold text-white">Últimas releases</h2>
      <Loaded query={releasesQ} error="Não foi possível carregar as releases.">
        {({ items }) =>
          items.length === 0 ? (
            <p className="text-sm text-slate-300">
              Nenhum evento indicou uma release.
            </p>
          ) : (
            <ul className="space-y-1 text-xs text-slate-200">
              {items.map((r) => (
                <li key={r.version} className="rounded bg-slate-950 px-3 py-2">
                  <div className="break-all font-medium">{r.version}</div>
                  <div className="text-slate-300">
                    vista desde <LocalDateTime iso={r.firstSeen} /> ·{" "}
                    {r.eventCount} erros
                  </div>
                </li>
              ))}
            </ul>
          )
        }
      </Loaded>
    </section>
  );
}

// OverviewView is the health summary of a project (README §18.2).
export function OverviewView({
  orgId,
  projectId,
  onOpenIncident,
}: {
  orgId: string;
  projectId: string;
  onOpenIncident?: (id: string) => void;
}) {
  const [environmentId, setEnvironmentId] = useState("");
  const monitorsQ = useMonitors(orgId, projectId);
  if (!projectId) {
    return (
      <EmptyState message='Selecciona um projecto em "Projectos e SDK" para ver o resumo.' />
    );
  }
  const active = (monitorsQ.data?.items ?? []).filter(
    (m) =>
      m.enabled &&
      (!environmentId || !m.environmentId || m.environmentId === environmentId),
  );
  const down = active.filter((m) => m.state === "down");
  const pending = active.filter((m) => m.state === "pending");

  return (
    <div className="space-y-4">
      <EnvironmentSelect
        orgId={orgId}
        projectId={projectId}
        value={environmentId}
        onChange={setEnvironmentId}
      />
      <div className="grid gap-4 md:grid-cols-2">
        <section className="min-w-0 rounded-xl border border-slate-800 bg-slate-900 p-5">
          <h2 className="mb-3 font-semibold text-white">Incidentes activos</h2>
          <ActiveIncidents
            orgId={orgId}
            projectId={projectId}
            environmentId={environmentId}
            onOpen={onOpenIncident}
          />
        </section>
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
        <ServiceHealth orgId={orgId} projectId={projectId} />
        <RecentEvents
          orgId={orgId}
          projectId={projectId}
          environmentId={environmentId}
        />
        <Releases orgId={orgId} projectId={projectId} />
      </div>
    </div>
  );
}
