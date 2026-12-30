import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { APIError, apiFetch, getErrorMessage } from "../api/client";
import type { components } from "../api/schema";
import {
  EmptyState,
  ErrorState,
  LoadingState,
  StatusBanner,
} from "./ViewState";
import { UptimeChart, useMonitors, useUptime } from "./MonitorsView";
import { RecentIssues } from "./OverviewView";
import { ActiveIncidents } from "./ActiveIncidents";
import { EnvironmentSelect, MetricPanel } from "./MetricsView";
import { useMetric, useMetricNames } from "../lib/queries";
import { buildTemplate, TEMPLATES } from "../lib/dashboardTemplates";
import { formatNumber } from "../utils/format";
import { Loaded } from "./ui";

type Schemas = components["schemas"];
type Dashboard = Schemas["DashboardResponse"];
type Config = Schemas["DashboardConfig"];
type Widget = Schemas["DashboardWidget"];

const inputClass =
  "rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white";
const primaryButton =
  "rounded-lg bg-indigo-600 px-4 py-2 text-sm font-semibold text-white hover:bg-indigo-500 disabled:opacity-50";
const RANGES: ReadonlyArray<readonly [Config["timeRange"], string, number]> = [
  ["1h", "1 hora", 1],
  ["6h", "6 horas", 1],
  ["24h", "24 horas", 1],
  ["7d", "7 dias", 7],
  ["30d", "30 dias", 30],
];

function UptimeWidget({
  orgId,
  monitorId,
  days,
}: {
  orgId: string;
  monitorId: string;
  days: number;
}) {
  const uptimeQ = useUptime(orgId, monitorId, days);
  if (uptimeQ.isError) {
    const gone =
      uptimeQ.error instanceof APIError && uptimeQ.error.status === 404;
    return (
      <ErrorState
        message={
          gone
            ? "Este monitor já não existe."
            : getErrorMessage(
                uptimeQ.error,
                "Não foi possível carregar a disponibilidade.",
              )
        }
        onRetry={gone ? undefined : () => void uptimeQ.refetch()}
      />
    );
  }
  return uptimeQ.data ? (
    <UptimeChart uptime={uptimeQ.data} />
  ) : (
    <LoadingState />
  );
}

// StatWidget shows the latest value of each series.
function StatWidget({
  orgId,
  query,
}: {
  orgId: string;
  query: Parameters<typeof useMetric>[1];
}) {
  const metricQ = useMetric(orgId, query);
  return (
    <Loaded query={metricQ} error="Não foi possível carregar a métrica.">
      {(data) => {
        const last = data.series.flatMap((s) => s.points.slice(-1));
        return last.length === 1 ? (
          <p className="text-4xl font-semibold text-white">
            {formatNumber(last[0].value)}
          </p>
        ) : (
          <p className="text-sm text-slate-300">
            {last.length === 0
              ? "Sem dados neste período."
              : "Esta métrica tem várias séries. Usa um painel de linhas."}
          </p>
        );
      }}
    </Loaded>
  );
}

function WidgetBody({
  orgId,
  widget,
  days,
  range,
  environmentId,
}: {
  orgId: string;
  widget: Widget;
  days: number;
  range: Config["timeRange"];
  environmentId: string;
}) {
  if (widget.source === "incidents") {
    return (
      <ActiveIncidents
        orgId={orgId}
        projectId={widget.projectId}
        environmentId={environmentId}
      />
    );
  }
  if (widget.source === "metric" && widget.metric && widget.projectId) {
    const query = {
      projectId: widget.projectId,
      environmentId,
      name: widget.metric,
      aggregation: widget.aggregation ?? "avg",
      range,
      filters: widget.filters,
    };
    return widget.type === "stat" ? (
      <StatWidget orgId={orgId} query={query} />
    ) : (
      <MetricPanel orgId={orgId} query={query} title={widget.title} />
    );
  }
  if (widget.source === "uptime" && widget.monitorId) {
    return (
      <UptimeWidget orgId={orgId} monitorId={widget.monitorId} days={days} />
    );
  }
  if (widget.source === "errors" && widget.projectId) {
    return <RecentIssues orgId={orgId} projectId={widget.projectId} />;
  }
  return (
    <p className="text-sm text-slate-300">
      Este tipo de painel ainda não está disponível.
    </p>
  );
}

function DashboardEditor({
  orgId,
  projectId,
  dashboard,
  onSaved,
  onError,
}: {
  orgId: string;
  projectId: string;
  dashboard: Dashboard;
  onSaved: () => void;
  onError: (err: unknown) => void;
}) {
  const monitorsQ = useMonitors(orgId, projectId);
  const namesQ = useMetricNames(orgId, projectId);
  const [choice, setChoice] = useState("");
  const [environmentId, setEnvironmentId] = useState("");
  const { config } = dashboard;
  const days = RANGES.find(([r]) => r === config.timeRange)?.[2] ?? 1;

  const saveMut = useMutation({
    mutationFn: (next: Config) =>
      apiFetch<Dashboard>(
        `/api/v1/organizations/${orgId}/dashboards/${dashboard.id}`,
        {
          method: "PUT",
          body: JSON.stringify({
            name: dashboard.name,
            revision: dashboard.revision,
            config: next,
          } satisfies Schemas["UpdateDashboardRequest"]),
        },
      ),
    onSuccess: () => {
      setChoice("");
      onSaved();
    },
    onError,
  });

  const addWidget = () => {
    const monitor = monitorsQ.data?.items.find((m) => m.id === choice);
    const metric = namesQ.data?.items.find(
      (m) => `metric:${m.name}` === choice,
    );
    const bottom = Math.max(
      0,
      ...config.widgets.map((w) => w.layout.y + w.layout.h),
    );
    const base = {
      id: crypto.randomUUID(),
      projectId,
      layout: { x: 0, y: bottom, w: 6, h: 4 },
    };
    saveMut.mutate({
      ...config,
      widgets: [
        ...config.widgets,
        monitor
          ? {
              ...base,
              title: monitor.name,
              type: "bar",
              source: "uptime",
              monitorId: monitor.id,
            }
          : metric
            ? {
                ...base,
                title: metric.name,
                type: "line",
                source: "metric",
                metric: metric.name,
                aggregation: metric.type === "counter" ? "rate" : "avg",
              }
            : choice === "incidents"
              ? {
                  ...base,
                  title: "Incidentes activos",
                  type: "table",
                  source: "incidents",
                }
              : {
                  ...base,
                  title: "Erros recentes",
                  type: "table",
                  source: "errors",
                },
      ],
    });
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-3">
        <select
          aria-label="Intervalo de tempo"
          value={config.timeRange}
          disabled={saveMut.isPending}
          onChange={(e) =>
            saveMut.mutate({
              ...config,
              timeRange: e.target.value as Config["timeRange"],
            })
          }
          className={inputClass}
        >
          {RANGES.map(([value, label]) => (
            <option key={value} value={value}>
              {label}
            </option>
          ))}
        </select>
        {projectId ? (
          <>
            <select
              aria-label="Painel a adicionar"
              value={choice}
              onChange={(e) => setChoice(e.target.value)}
              className={inputClass}
            >
              <option value="">Escolhe um painel…</option>
              <option value="errors">Erros recentes do projecto</option>
              {(monitorsQ.data?.items ?? []).map((m) => (
                <option key={m.id} value={m.id}>
                  Disponibilidade: {m.name}
                </option>
              ))}
              <option value="incidents">Incidentes activos do projecto</option>
              {(namesQ.data?.items ?? []).map((m) => (
                <option key={m.name} value={`metric:${m.name}`}>
                  Métrica: {m.name}
                </option>
              ))}
            </select>
            <button
              type="button"
              disabled={!choice || saveMut.isPending}
              onClick={addWidget}
              className={primaryButton}
            >
              Adicionar painel
            </button>
            <EnvironmentSelect
              orgId={orgId}
              projectId={projectId}
              value={environmentId}
              onChange={setEnvironmentId}
            />
          </>
        ) : (
          <span className="text-xs text-slate-300">
            Selecciona um projecto para adicionar painéis.
          </span>
        )}
      </div>
      {config.widgets.length === 0 ? (
        <EmptyState message="Este dashboard ainda não tem painéis." />
      ) : (
        <div className="grid gap-4 md:grid-cols-2">
          {config.widgets.map((w) => (
            <section
              key={w.id}
              aria-label={w.title}
              className="min-w-0 rounded-xl border border-slate-800 bg-slate-900 p-4"
            >
              <div className="mb-3 flex items-center justify-between gap-2">
                <h3 className="font-medium text-white">{w.title}</h3>
                <button
                  type="button"
                  aria-label={`Remover painel ${w.title}`}
                  disabled={saveMut.isPending}
                  onClick={() =>
                    saveMut.mutate({
                      ...config,
                      widgets: config.widgets.filter((x) => x.id !== w.id),
                    })
                  }
                  className="rounded-lg bg-slate-800 px-2 py-1 text-xs text-white hover:bg-slate-700 disabled:opacity-50"
                >
                  Remover
                </button>
              </div>
              <WidgetBody
                orgId={orgId}
                widget={w}
                days={days}
                range={config.timeRange}
                // The environments shown belong to the selected project.
                environmentId={w.projectId === projectId ? environmentId : ""}
              />
            </section>
          ))}
        </div>
      )}
    </div>
  );
}

export function DashboardsView({
  orgId,
  projectId,
}: {
  orgId: string;
  projectId: string;
}) {
  const qc = useQueryClient();
  const [name, setName] = useState("");
  const [template, setTemplate] = useState("");
  const monitorsQ = useMonitors(orgId, projectId);
  const namesQ = useMetricNames(orgId, projectId);
  const [selected, setSelected] = useState("");
  const [confirming, setConfirming] = useState("");
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const listQ = useQuery({
    queryKey: ["dashboards", orgId],
    queryFn: () =>
      apiFetch<Schemas["DashboardListResponse"]>(
        `/api/v1/organizations/${orgId}/dashboards`,
      ),
    enabled: Boolean(orgId),
  });
  const refresh = () =>
    void qc.invalidateQueries({ queryKey: ["dashboards", orgId] });
  const saved = (text: string | null) => {
    setError(null);
    setMessage(text);
    refresh();
  };
  const failed = (err: unknown) => {
    setMessage(null);
    if (err instanceof APIError && err.status === 409) {
      setError("Outra pessoa alterou este dashboard. Já tens a versão actual.");
      refresh();
      return;
    }
    setError(getErrorMessage(err, "Não foi possível guardar o dashboard."));
  };

  const createMut = useMutation({
    mutationFn: () =>
      apiFetch<Dashboard>(`/api/v1/organizations/${orgId}/dashboards`, {
        method: "POST",
        body: JSON.stringify({
          name: name.trim(),
          config: buildTemplate(projectId ? template : "", {
            projectId,
            monitors: monitorsQ.data?.items ?? [],
            metrics: (namesQ.data?.items ?? []).map((m) => m.name),
          }),
        } satisfies Schemas["CreateDashboardRequest"]),
      }),
    onSuccess: (d) => {
      setName("");
      setTemplate("");
      setSelected(d.id);
      saved("Dashboard criado.");
    },
    onError: failed,
  });
  const deleteMut = useMutation({
    mutationFn: (id: string) =>
      apiFetch<void>(`/api/v1/organizations/${orgId}/dashboards/${id}`, {
        method: "DELETE",
      }),
    onSuccess: () => {
      setConfirming("");
      saved("Dashboard apagado.");
    },
    onError: failed,
  });

  const list = listQ.data?.items ?? [];
  const current = list.find((d) => d.id === selected) ?? list[0];

  return (
    <div className="space-y-4">
      {error && <ErrorState message={error} />}
      {message && <StatusBanner message={message} />}
      <div className="flex flex-wrap items-center gap-3 rounded-xl border border-slate-800 bg-slate-900 p-5">
        {current && (
          <>
            <select
              aria-label="Dashboard"
              value={current.id}
              onChange={(e) => {
                setSelected(e.target.value);
                setConfirming("");
              }}
              className={inputClass}
            >
              {list.map((d) => (
                <option key={d.id} value={d.id}>
                  {d.name}
                </option>
              ))}
            </select>
            <button
              type="button"
              disabled={deleteMut.isPending}
              onClick={() =>
                confirming === current.id
                  ? deleteMut.mutate(current.id)
                  : setConfirming(current.id)
              }
              className="rounded-lg bg-slate-800 px-3 py-2 text-xs font-medium text-white hover:bg-slate-700 disabled:opacity-50"
            >
              {confirming === current.id ? "Confirmar: apagar" : "Apagar"}
            </button>
          </>
        )}
        <form
          onSubmit={(e) => {
            e.preventDefault();
            if (name.trim() && !createMut.isPending) createMut.mutate();
          }}
          className="flex flex-wrap gap-3"
        >
          <input
            type="text"
            aria-label="Nome do novo dashboard"
            placeholder="Novo dashboard"
            maxLength={120}
            value={name}
            onChange={(e) => setName(e.target.value)}
            className={inputClass}
          />
          {projectId && (
            <select
              aria-label="Modelo do dashboard"
              value={template}
              onChange={(e) => {
                const next = TEMPLATES.find((t) => t.id === e.target.value);
                setTemplate(e.target.value);
                if (next && !name.trim()) setName(next.name);
              }}
              className={inputClass}
            >
              <option value="">Sem modelo</option>
              {TEMPLATES.map((t) => (
                <option key={t.id} value={t.id}>
                  Modelo: {t.name}
                </option>
              ))}
            </select>
          )}
          <button
            type="submit"
            disabled={!name.trim() || createMut.isPending}
            className={primaryButton}
          >
            {createMut.isPending ? "A criar…" : "Criar dashboard"}
          </button>
        </form>
      </div>
      {listQ.isLoading ? (
        <LoadingState message="A carregar dashboards…" />
      ) : listQ.isError ? (
        <ErrorState
          message={getErrorMessage(
            listQ.error,
            "Não foi possível carregar os dashboards.",
          )}
          onRetry={() => void listQ.refetch()}
        />
      ) : current ? (
        <DashboardEditor
          key={current.id}
          orgId={orgId}
          projectId={projectId}
          dashboard={current}
          onSaved={() => saved(null)}
          onError={failed}
        />
      ) : (
        <EmptyState message="Ainda não existem dashboards nesta organização." />
      )}
    </div>
  );
}
