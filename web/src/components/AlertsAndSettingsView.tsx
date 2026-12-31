import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { apiFetch, getErrorMessage } from "../api/client";
import {
  EmptyState,
  ErrorState,
  LoadingState,
  LocalDateTime,
  StatusBanner,
} from "./ViewState";
import { MetricRules } from "./MetricRules";
import {
  formatAuditResult,
  formatLevel,
  formatRuleType,
} from "../utils/format";
import type { components } from "../api/schema";

type Schemas = components["schemas"];

export function AlertsView({
  orgId,
  projectId,
}: {
  orgId: string;
  projectId: string;
}) {
  const qc = useQueryClient();
  const [name, setName] = useState("");
  const [ruleType, setRuleType] = useState<
    "new_issue" | "regression" | "spike"
  >("new_issue");
  const [teamId, setTeamId] = useState("");
  const [testMsg, setTestMsg] = useState<string | null>(null);
  const [errMsg, setErrMsg] = useState<string | null>(null);

  const teamsQ = useQuery({
    queryKey: ["teams", orgId],
    queryFn: () =>
      apiFetch<Schemas["TeamListResponse"]>(
        `/api/v1/organizations/${orgId}/teams`,
      ),
    enabled: Boolean(orgId),
  });
  const teams = teamsQ.data?.items ?? [];
  const teamName = (id?: string) =>
    teams.find((t) => t.id === id)?.name ??
    "equipa removida (vai para os proprietários)";

  const rulesQ = useQuery({
    queryKey: ["alert-rules", orgId, projectId],
    queryFn: () =>
      apiFetch<Schemas["AlertRuleListResponse"]>(
        `/api/v1/organizations/${orgId}/projects/${projectId}/alert-rules`,
      ),
    enabled: Boolean(orgId && projectId),
  });

  const createMut = useMutation({
    mutationFn: () =>
      apiFetch(
        `/api/v1/organizations/${orgId}/projects/${projectId}/alert-rules`,
        {
          method: "POST",
          body: JSON.stringify({
            name,
            ruleType,
            environment: "production",
            minLevel: "error",
            cooldownMinutes: 15,
            ...(teamId ? { teamId } : {}),
          }),
        },
      ),
    onSuccess: () => {
      setName("");
      setTeamId("");
      setErrMsg(null);
      void qc.invalidateQueries({
        queryKey: ["alert-rules", orgId, projectId],
      });
    },
    onError: (err) => {
      setErrMsg(
        getErrorMessage(err, "Não foi possível criar a regra de alerta."),
      );
    },
  });

  const testMut = useMutation({
    mutationFn: (ruleId: string) =>
      apiFetch<Schemas["TestAlertRuleResponse"]>(
        `/api/v1/organizations/${orgId}/alert-rules/${ruleId}/test`,
        {
          method: "POST",
        },
      ),
    onSuccess: (res) => {
      setErrMsg(null);
      setTestMsg(
        `Teste enviado: ${res.queued} enfileirado(s), ${res.suppressed} suprimido(s).`,
      );
    },
    onError: (err) => {
      setErrMsg(
        getErrorMessage(err, "Não foi possível testar a regra de alerta."),
      );
    },
  });

  if (!projectId) {
    return (
      <EmptyState message='Selecciona um projecto em "Projectos e SDK" para gerir regras de alerta.' />
    );
  }

  const rules = rulesQ.data?.items ?? [];

  return (
    <div className="space-y-4">
      {errMsg && <ErrorState message={errMsg} />}
      {testMsg && <StatusBanner message={testMsg} />}
      <form
        onSubmit={(e) => {
          e.preventDefault();
          if (name.trim() && !createMut.isPending) {
            createMut.mutate();
          }
        }}
        className="rounded-xl border border-slate-800 bg-slate-900 p-5 flex flex-wrap gap-3"
      >
        <input
          type="text"
          aria-label="Nome da regra de alerta"
          placeholder="Nome da regra"
          value={name}
          onChange={(e) => setName(e.target.value)}
          className="flex-1 min-w-48 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
        />
        <select
          aria-label="Tipo de regra de alerta"
          value={ruleType}
          onChange={(e) =>
            setRuleType(e.target.value as "new_issue" | "regression" | "spike")
          }
          className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
        >
          <option value="new_issue">Novo issue</option>
          <option value="regression">Regressão</option>
          <option value="spike">Pico</option>
        </select>
        <label className="sr-only" htmlFor="alert-rule-target">
          Quem recebe o alerta
        </label>
        <select
          id="alert-rule-target"
          value={teamId}
          onChange={(e) => setTeamId(e.target.value)}
          className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
        >
          <option value="">Proprietários da organização</option>
          {teams.map((t) => (
            <option key={t.id} value={t.id}>
              Equipa: {t.name}
            </option>
          ))}
        </select>
        <button
          type="submit"
          disabled={!name.trim() || createMut.isPending}
          className="rounded-lg bg-indigo-600 px-4 py-2 text-sm font-semibold text-white hover:bg-indigo-500 disabled:opacity-50"
        >
          {createMut.isPending ? "A criar…" : "Criar regra"}
        </button>
      </form>

      {rulesQ.isLoading ? (
        <LoadingState message="A carregar regras de alerta…" />
      ) : rulesQ.isError ? (
        <ErrorState
          message={getErrorMessage(
            rulesQ.error,
            "Não foi possível carregar as regras de alerta.",
          )}
          onRetry={() => void rulesQ.refetch()}
        />
      ) : rules.length === 0 ? (
        <EmptyState message="Ainda não existem regras de alerta para este projecto." />
      ) : (
        <div className="space-y-2">
          {rules.map((r) => (
            <div
              key={r.id}
              className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-800 bg-slate-900 p-4"
            >
              <div>
                <div className="font-medium text-white">{r.name}</div>
                <div className="text-xs text-slate-300">
                  {formatRuleType(r.ruleType)} · {r.environment || "todos"} ·
                  nível ≥ {formatLevel(r.minLevel)} · intervalo{" "}
                  {r.cooldownMinutes} min ·{" "}
                  {r.targetKind === "team"
                    ? `equipa ${teamName(r.teamId)}`
                    : "proprietários"}
                </div>
              </div>
              <button
                type="button"
                disabled={testMut.isPending}
                onClick={() => testMut.mutate(r.id)}
                className="rounded-lg bg-slate-800 px-3 py-1.5 text-xs font-medium text-white hover:bg-slate-700 disabled:opacity-50"
              >
                Testar regra
              </button>
            </div>
          ))}
        </div>
      )}

      <MetricRules key={projectId} orgId={orgId} projectId={projectId} />
    </div>
  );
}

export function OrgGovernanceView({ orgId }: { orgId: string }) {
  const usageQ = useQuery({
    queryKey: ["usage", orgId],
    queryFn: () =>
      apiFetch<Schemas["OrganizationUsageResponse"]>(
        `/api/v1/organizations/${orgId}/usage`,
      ),
    enabled: Boolean(orgId),
  });

  const auditQ = useQuery({
    queryKey: ["audit", orgId],
    queryFn: () =>
      apiFetch<Schemas["AuditLogPageResponse"]>(
        `/api/v1/organizations/${orgId}/audit-logs?limit=20`,
      ),
    enabled: Boolean(orgId),
  });

  const auditItems = auditQ.data?.items ?? [];

  return (
    <div className="space-y-6">
      <section className="rounded-xl border border-slate-800 bg-slate-900 p-6">
        <h2 className="text-base font-semibold text-white">Uso e Quotas</h2>
        {usageQ.isLoading ? (
          <p role="status" className="mt-2 text-sm text-slate-300">
            A carregar quotas…
          </p>
        ) : usageQ.isError ? (
          <div className="mt-3">
            <ErrorState
              message={getErrorMessage(
                usageQ.error,
                "Não foi possível carregar o uso e quotas.",
              )}
              onRetry={() => void usageQ.refetch()}
            />
          </div>
        ) : usageQ.data ? (
          <div className="mt-3 grid gap-4 sm:grid-cols-2 text-sm">
            <div className="rounded-lg bg-slate-950 p-4">
              <div className="text-slate-300">Eventos hoje (UTC)</div>
              <div className="mt-1 text-xl font-bold text-white">
                {usageQ.data.eventsUsedToday} / {usageQ.data.eventsLimitDay}
              </div>
            </div>
            <div className="rounded-lg bg-slate-950 p-4">
              <div className="text-slate-300">Eventos este mês (UTC)</div>
              <div className="mt-1 text-xl font-bold text-white">
                {usageQ.data.eventsUsedMonth} / {usageQ.data.eventsLimitMonth}
              </div>
            </div>
            <div className="rounded-lg bg-slate-950 p-4">
              <div className="text-slate-300">Logs hoje (UTC)</div>
              <div className="mt-1 text-xl font-bold text-white">
                {usageQ.data.logsUsedToday} / {usageQ.data.logsLimitDay}
              </div>
            </div>
            <div className="rounded-lg bg-slate-950 p-4">
              <div className="text-slate-300">Spans hoje (UTC)</div>
              <div className="mt-1 text-xl font-bold text-white">
                {usageQ.data.spansUsedToday} / {usageQ.data.spansLimitDay}
              </div>
              {usageQ.data.spansUnsampledToday > 0 && (
                <div className="text-xs text-slate-300">
                  {usageQ.data.spansUnsampledToday} fora da amostra
                </div>
              )}
            </div>
          </div>
        ) : (
          <p className="mt-2 text-sm text-slate-300">
            Sem dados de quotas disponíveis.
          </p>
        )}
      </section>

      <section className="rounded-xl border border-slate-800 bg-slate-900 p-6">
        <h2 className="text-base font-semibold text-white">
          Registo de Auditoria
        </h2>
        <div className="mt-3 space-y-1.5 text-xs">
          {auditQ.isLoading ? (
            <p role="status" className="text-sm text-slate-300">
              A carregar registo de auditoria…
            </p>
          ) : auditQ.isError ? (
            <ErrorState
              message={getErrorMessage(
                auditQ.error,
                "Não foi possível carregar o registo de auditoria.",
              )}
              onRetry={() => void auditQ.refetch()}
            />
          ) : auditItems.length === 0 ? (
            <p className="text-sm text-slate-300">
              Sem registos de auditoria recentes.
            </p>
          ) : (
            auditItems.map((a) => (
              <div
                key={a.id}
                className="flex flex-wrap justify-between gap-2 rounded bg-slate-950 px-3 py-2 text-slate-200"
              >
                <span className="font-mono">{a.action}</span>
                <span className="text-slate-300">
                  {a.resourceType} · {formatAuditResult(a.result)} ·{" "}
                  <LocalDateTime iso={a.createdAt} />
                </span>
              </div>
            ))
          )}
        </div>
      </section>
    </div>
  );
}
