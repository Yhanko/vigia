import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { apiFetch, getErrorMessage } from "../api/client";
import type { components } from "../api/schema";
import {
  EmptyState,
  ErrorState,
  LoadingState,
  LocalDateTime,
  StatusBanner,
} from "./ViewState";
import {
  formatDay,
  formatMonitorError,
  formatMonitorState,
  formatPercent,
  getUserTimeZone,
} from "../utils/format";

type Schemas = components["schemas"];
export type Monitor = Schemas["MonitorResponse"];
export type Uptime = Schemas["MonitorUptimeResponse"];
type Results = Schemas["MonitorResultListResponse"];

const DAY_MS = 24 * 60 * 60 * 1000;

const inputClass =
  "rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white";
const smallButton =
  "rounded-lg bg-slate-800 px-3 py-1.5 text-xs font-medium text-white hover:bg-slate-700 disabled:opacity-50";

export function useMonitors(orgId: string, projectId: string) {
  return useQuery({
    queryKey: ["monitors", orgId, projectId],
    queryFn: () =>
      apiFetch<Schemas["MonitorListResponse"]>(
        `/api/v1/organizations/${orgId}/projects/${projectId}/monitors`,
      ),
    enabled: Boolean(orgId && projectId),
    refetchInterval: 30_000,
  });
}

function periodQuery(days: number) {
  const to = new Date();
  return new URLSearchParams({
    from: new Date(to.getTime() - days * DAY_MS).toISOString(),
    to: to.toISOString(),
  });
}

export function useUptime(orgId: string, monitorId: string, days: number) {
  return useQuery({
    queryKey: ["monitor-uptime", orgId, monitorId, days],
    queryFn: () => {
      const query = periodQuery(days);
      query.set("timezone", getUserTimeZone());
      return apiFetch<Uptime>(
        `/api/v1/organizations/${orgId}/monitors/${monitorId}/uptime?${query}`,
      );
    },
    enabled: Boolean(orgId && monitorId),
    refetchInterval: 60_000,
  });
}

export function MonitorStateBadge({ monitor }: { monitor: Monitor }) {
  const color = !monitor.enabled
    ? "border-slate-600 text-slate-300"
    : monitor.state === "up"
      ? "border-emerald-600 text-emerald-200"
      : monitor.state === "down"
        ? "border-rose-600 text-rose-200"
        : "border-amber-600 text-amber-200";
  return (
    <span
      className={`rounded-full border px-2 py-0.5 text-xs font-medium ${color}`}
    >
      {monitor.enabled ? formatMonitorState(monitor.state) : "Desligado"}
    </span>
  );
}

// UptimeChart draws one bar per day with checks; the table for screen readers
// has the same numbers.
export function UptimeChart({ uptime }: { uptime: Uptime }) {
  if (uptime.checks === 0) {
    return (
      <p className="text-sm text-slate-300">
        Ainda não há verificações neste período.
      </p>
    );
  }
  return (
    <figure>
      <div aria-hidden="true" className="flex h-12 items-end gap-1">
        {uptime.days.map((d) => {
          const percent = d.uptimePercent ?? 0;
          return (
            <div
              key={d.start}
              title={`${formatDay(d.start)}: ${formatPercent(d.uptimePercent)}`}
              style={{ height: `${Math.max(percent, 8)}%` }}
              className={`max-w-6 flex-1 rounded-sm ${
                percent >= 99.9
                  ? "bg-emerald-500"
                  : percent >= 95
                    ? "bg-amber-500"
                    : "bg-rose-500"
              }`}
            />
          );
        })}
      </div>
      <figcaption className="mt-2 text-xs text-slate-300">
        {formatPercent(uptime.uptimePercent)} disponível · {uptime.checks}{" "}
        verificações · dias em {uptime.timezone}
      </figcaption>
      <table className="sr-only">
        <caption>Disponibilidade por dia</caption>
        <tbody>
          {uptime.days.map((d) => (
            <tr key={d.start}>
              <th scope="row">{formatDay(d.start)}</th>
              <td>{formatPercent(d.uptimePercent)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </figure>
  );
}

function MonitorDetail({
  orgId,
  monitor,
}: {
  orgId: string;
  monitor: Monitor;
}) {
  const [days, setDays] = useState(7);
  const uptimeQ = useUptime(orgId, monitor.id, days);
  const resultsQ = useQuery({
    queryKey: ["monitor-results", orgId, monitor.id],
    queryFn: () =>
      apiFetch<Results>(
        `/api/v1/organizations/${orgId}/monitors/${monitor.id}/results?${periodQuery(1)}&limit=20`,
      ),
    refetchInterval: 30_000,
  });
  const results = resultsQ.data?.items ?? [];

  return (
    <div className="mt-4 space-y-4 border-t border-slate-800 pt-4">
      <label className="flex items-center gap-2 text-xs text-slate-300">
        Período
        <select
          value={days}
          onChange={(e) => setDays(Number(e.target.value))}
          className={inputClass}
        >
          <option value={1}>24 horas</option>
          <option value={7}>7 dias</option>
          <option value={30}>30 dias</option>
        </select>
      </label>
      {uptimeQ.isError ? (
        <ErrorState
          message={getErrorMessage(
            uptimeQ.error,
            "Não foi possível carregar a disponibilidade.",
          )}
          onRetry={() => void uptimeQ.refetch()}
        />
      ) : uptimeQ.data ? (
        <UptimeChart uptime={uptimeQ.data} />
      ) : (
        <LoadingState message="A carregar disponibilidade…" />
      )}

      <h3 className="text-sm font-semibold text-white">
        Últimas verificações (24 horas)
      </h3>
      {resultsQ.isError ? (
        <ErrorState
          message={getErrorMessage(
            resultsQ.error,
            "Não foi possível carregar as verificações.",
          )}
          onRetry={() => void resultsQ.refetch()}
        />
      ) : resultsQ.isLoading ? (
        <LoadingState message="A carregar verificações…" />
      ) : results.length === 0 ? (
        <p className="text-sm text-slate-300">Ainda não há verificações.</p>
      ) : (
        <ul className="space-y-1 text-xs text-slate-200">
          {results.map((r) => (
            <li
              key={r.checkedAt}
              className="flex flex-wrap justify-between gap-2 rounded bg-slate-950 px-3 py-2"
            >
              <span>
                {r.status === "up"
                  ? "Disponível"
                  : `Falhou: ${formatMonitorError(r.errorCode)}`}
                {r.httpStatus ? ` (HTTP ${r.httpStatus})` : ""}
                {r.manual ? " · teste manual" : ""}
                {r.maintenance ? " · em manutenção" : ""}
              </span>
              <span className="text-slate-300">
                {r.latencyMs} ms · <LocalDateTime iso={r.checkedAt} />
              </span>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

export function MonitorsView({
  orgId,
  projectId,
}: {
  orgId: string;
  projectId: string;
}) {
  const qc = useQueryClient();
  const [name, setName] = useState("");
  const [url, setUrl] = useState("");
  const [interval, setInterval] = useState(60);
  const [openId, setOpenId] = useState("");
  const [confirmId, setConfirmId] = useState("");
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const monitorsQ = useMonitors(orgId, projectId);

  const changed = (text: string | null) => {
    setError(null);
    setMessage(text);
    void qc.invalidateQueries({ queryKey: ["monitors", orgId, projectId] });
  };
  const failed = (fallback: string) => (err: unknown) => {
    setMessage(null);
    setError(getErrorMessage(err, fallback));
  };
  const path = (id: string) => `/api/v1/organizations/${orgId}/monitors/${id}`;

  const createMut = useMutation({
    mutationFn: () =>
      apiFetch<Monitor>(
        `/api/v1/organizations/${orgId}/projects/${projectId}/monitors`,
        {
          method: "POST",
          body: JSON.stringify({
            name: name.trim(),
            url: url.trim(),
            intervalSeconds: interval,
          } satisfies Schemas["CreateMonitorRequest"]),
        },
      ),
    onSuccess: () => {
      setName("");
      setUrl("");
      changed(
        "Monitor criado. A primeira verificação corre dentro de segundos.",
      );
    },
    onError: failed(
      "Não foi possível criar o monitor. Confirma que o endereço é público.",
    ),
  });
  const toggleMut = useMutation({
    mutationFn: (m: Monitor) =>
      apiFetch<Monitor>(path(m.id), {
        method: "PATCH",
        body: JSON.stringify({ enabled: !m.enabled }),
      }),
    onSuccess: (m) =>
      changed(m.enabled ? `${m.name} ligado.` : `${m.name} desligado.`),
    onError: failed("Não foi possível alterar o monitor."),
  });
  const testMut = useMutation({
    mutationFn: (id: string) =>
      apiFetch<Schemas["TestMonitorResponse"]>(`${path(id)}/test`, {
        method: "POST",
      }),
    onSuccess: (_, id) => {
      setOpenId(id);
      changed("Teste pedido. O resultado aparece na lista de verificações.");
      window.setTimeout(
        () =>
          void qc.invalidateQueries({
            queryKey: ["monitor-results", orgId, id],
          }),
        3000,
      );
    },
    onError: failed("Não foi possível testar o monitor."),
  });
  const deleteMut = useMutation({
    mutationFn: (id: string) => apiFetch<void>(path(id), { method: "DELETE" }),
    onSuccess: () => {
      setConfirmId("");
      changed("Monitor apagado.");
    },
    onError: failed("Não foi possível apagar o monitor."),
  });

  if (!projectId) {
    return (
      <EmptyState message='Selecciona um projecto em "Projectos e SDK" para gerir monitores.' />
    );
  }
  const monitors = monitorsQ.data?.items ?? [];

  return (
    <div className="space-y-4">
      {error && <ErrorState message={error} />}
      {message && <StatusBanner message={message} />}
      <form
        onSubmit={(e) => {
          e.preventDefault();
          if (name.trim() && url.trim() && !createMut.isPending) {
            createMut.mutate();
          }
        }}
        className="flex flex-wrap gap-3 rounded-xl border border-slate-800 bg-slate-900 p-5"
      >
        <input
          type="text"
          aria-label="Nome do monitor"
          placeholder="Nome"
          maxLength={120}
          value={name}
          onChange={(e) => setName(e.target.value)}
          className={`min-w-40 flex-1 ${inputClass}`}
        />
        <input
          type="url"
          aria-label="Endereço a verificar"
          placeholder="https://exemplo.com/health"
          maxLength={2048}
          value={url}
          onChange={(e) => setUrl(e.target.value)}
          className={`min-w-64 flex-[2] ${inputClass}`}
        />
        <select
          aria-label="Intervalo entre verificações"
          value={interval}
          onChange={(e) => setInterval(Number(e.target.value))}
          className={inputClass}
        >
          <option value={60}>1 minuto</option>
          <option value={300}>5 minutos</option>
          <option value={900}>15 minutos</option>
          <option value={3600}>1 hora</option>
        </select>
        <button
          type="submit"
          disabled={!name.trim() || !url.trim() || createMut.isPending}
          className="rounded-lg bg-indigo-600 px-4 py-2 text-sm font-semibold text-white hover:bg-indigo-500 disabled:opacity-50"
        >
          {createMut.isPending ? "A criar…" : "Criar monitor"}
        </button>
      </form>

      {monitorsQ.isLoading ? (
        <LoadingState message="A carregar monitores…" />
      ) : monitorsQ.isError ? (
        <ErrorState
          message={getErrorMessage(
            monitorsQ.error,
            "Não foi possível carregar os monitores.",
          )}
          onRetry={() => void monitorsQ.refetch()}
        />
      ) : monitors.length === 0 ? (
        <EmptyState message="Ainda não existem monitores neste projecto." />
      ) : (
        monitors.map((m) => (
          <section
            key={m.id}
            aria-label={m.name}
            className="rounded-xl border border-slate-800 bg-slate-900 p-4"
          >
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="min-w-0">
                <h2 className="flex items-center gap-2 font-medium text-white">
                  {m.name} <MonitorStateBadge monitor={m} />
                </h2>
                <p className="break-all text-xs text-slate-300">
                  {m.method} {m.url}
                  {m.lastCheckedAt && (
                    <>
                      {" "}
                      · última verificação{" "}
                      <LocalDateTime iso={m.lastCheckedAt} />
                    </>
                  )}
                </p>
              </div>
              <div className="flex flex-wrap gap-2">
                <button
                  type="button"
                  aria-expanded={openId === m.id}
                  onClick={() => setOpenId(openId === m.id ? "" : m.id)}
                  className={smallButton}
                >
                  Detalhes
                </button>
                <button
                  type="button"
                  disabled={testMut.isPending || !m.enabled}
                  onClick={() => testMut.mutate(m.id)}
                  className={smallButton}
                >
                  Testar agora
                </button>
                <button
                  type="button"
                  disabled={toggleMut.isPending}
                  onClick={() => toggleMut.mutate(m)}
                  className={smallButton}
                >
                  {m.enabled ? "Desligar" : "Ligar"}
                </button>
                <button
                  type="button"
                  disabled={deleteMut.isPending}
                  onClick={() =>
                    confirmId === m.id
                      ? deleteMut.mutate(m.id)
                      : setConfirmId(m.id)
                  }
                  className={smallButton}
                >
                  {confirmId === m.id
                    ? "Confirmar: apagar monitor e histórico"
                    : "Apagar"}
                </button>
              </div>
            </div>
            {openId === m.id && <MonitorDetail orgId={orgId} monitor={m} />}
          </section>
        ))
      )}
    </div>
  );
}
