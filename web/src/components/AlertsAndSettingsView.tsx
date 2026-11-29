import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { apiFetch } from "../api/client";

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

  const teamsQ = useQuery({
    queryKey: ["teams", orgId],
    queryFn: () =>
      apiFetch<{
        items: Array<{ id: string; name: string; slug: string }>;
      }>(`/api/v1/organizations/${orgId}/teams`),
    enabled: Boolean(orgId),
  });
  const teams = teamsQ.data?.items ?? [];
  const teamName = (id?: string) =>
    teams.find((t) => t.id === id)?.name ??
    "equipa removida (vai para os owners)";

  const rulesQ = useQuery({
    queryKey: ["alert-rules", orgId, projectId],
    queryFn: () =>
      apiFetch<{
        items: Array<{
          id: string;
          name: string;
          ruleType: string;
          environment?: string;
          minLevel: string;
          cooldownMinutes: number;
          enabled: boolean;
          targetKind: string;
          teamId?: string;
        }>;
      }>(`/api/v1/organizations/${orgId}/projects/${projectId}/alert-rules`),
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
      void qc.invalidateQueries({
        queryKey: ["alert-rules", orgId, projectId],
      });
    },
  });

  const testMut = useMutation({
    mutationFn: (ruleId: string) =>
      apiFetch<{ queued: number; suppressed: number }>(
        `/api/v1/organizations/${orgId}/alert-rules/${ruleId}/test`,
        {
          method: "POST",
        },
      ),
    onSuccess: (res) => {
      setTestMsg(
        `Teste enviado: ${res.queued} enfileirado(s), ${res.suppressed} suprimido(s).`,
      );
    },
  });

  return (
    <div className="space-y-4">
      {testMsg && (
        <div className="rounded-lg border border-indigo-700 bg-indigo-950/50 p-3 text-sm text-indigo-200">
          {testMsg}
        </div>
      )}
      <div className="rounded-xl border border-slate-800 bg-slate-900 p-5 flex flex-wrap gap-3">
        <input
          type="text"
          placeholder="Nome da regra"
          value={name}
          onChange={(e) => setName(e.target.value)}
          className="flex-1 min-w-48 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
        />
        <select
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
          <option value="">Owners da organização</option>
          {teams.map((t) => (
            <option key={t.id} value={t.id}>
              Equipa: {t.name}
            </option>
          ))}
        </select>
        <button
          type="button"
          disabled={!name.trim() || createMut.isPending}
          onClick={() => createMut.mutate()}
          className="rounded-lg bg-indigo-600 px-4 py-2 text-sm font-semibold text-white hover:bg-indigo-500 disabled:opacity-50"
        >
          Criar regra
        </button>
      </div>

      <div className="space-y-2">
        {(rulesQ.data?.items ?? []).map((r) => (
          <div
            key={r.id}
            className="flex items-center justify-between rounded-xl border border-slate-800 bg-slate-900 p-4"
          >
            <div>
              <div className="font-medium text-white">{r.name}</div>
              <div className="text-xs text-slate-400">
                {r.ruleType} · {r.environment || "todos"} · nível ≥ {r.minLevel}{" "}
                · cooldown {r.cooldownMinutes} min ·{" "}
                {r.targetKind === "team"
                  ? `equipa ${teamName(r.teamId)}`
                  : "owners"}
              </div>
            </div>
            <button
              type="button"
              onClick={() => testMut.mutate(r.id)}
              className="rounded-lg bg-slate-800 px-3 py-1.5 text-xs font-medium text-white hover:bg-slate-700"
            >
              Testar regra
            </button>
          </div>
        ))}
      </div>
    </div>
  );
}

export function OrgGovernanceView({ orgId }: { orgId: string }) {
  const usageQ = useQuery({
    queryKey: ["usage", orgId],
    queryFn: () =>
      apiFetch<{
        eventsToday: number;
        eventsThisMonth: number;
        maxEventsPerDay: number;
        maxEventsPerMonth: number;
      }>(`/api/v1/organizations/${orgId}/usage`),
    enabled: Boolean(orgId),
  });

  const auditQ = useQuery({
    queryKey: ["audit", orgId],
    queryFn: () =>
      apiFetch<{
        items: Array<{
          id: string;
          action: string;
          resourceType: string;
          result: string;
          createdAt: string;
        }>;
      }>(`/api/v1/organizations/${orgId}/audit-logs?limit=20`),
    enabled: Boolean(orgId),
  });

  return (
    <div className="space-y-6">
      <div className="rounded-xl border border-slate-800 bg-slate-900 p-6">
        <h2 className="text-base font-semibold text-white">Uso e Quotas</h2>
        {usageQ.data ? (
          <div className="mt-3 grid gap-4 sm:grid-cols-2 text-sm">
            <div className="rounded-lg bg-slate-950 p-4">
              <div className="text-slate-400">Eventos hoje (UTC)</div>
              <div className="mt-1 text-xl font-bold text-white">
                {usageQ.data.eventsToday} / {usageQ.data.maxEventsPerDay}
              </div>
            </div>
            <div className="rounded-lg bg-slate-950 p-4">
              <div className="text-slate-400">Eventos este mês (UTC)</div>
              <div className="mt-1 text-xl font-bold text-white">
                {usageQ.data.eventsThisMonth} / {usageQ.data.maxEventsPerMonth}
              </div>
            </div>
          </div>
        ) : (
          <p className="mt-2 text-sm text-slate-400">A carregar quotas…</p>
        )}
      </div>

      <div className="rounded-xl border border-slate-800 bg-slate-900 p-6">
        <h2 className="text-base font-semibold text-white">
          Registo de Auditoria
        </h2>
        <div className="mt-3 space-y-1.5 text-xs">
          {(auditQ.data?.items ?? []).map((a) => (
            <div
              key={a.id}
              className="flex justify-between rounded bg-slate-950 px-3 py-2 text-slate-300"
            >
              <span className="font-mono">{a.action}</span>
              <span className="text-slate-400">
                {a.resourceType} · {a.result} · {a.createdAt}
              </span>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
