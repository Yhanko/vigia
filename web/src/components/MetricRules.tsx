import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { apiFetch } from "../api/client";
import { useMetricNames } from "../lib/queries";
import { formatNumber, formatSeverity } from "../utils/format";
import { AGGREGATIONS, EnvironmentSelect, parseLabels } from "./MetricsView";
import {
  Badge,
  cardClass,
  ConfirmButton,
  FeedbackBanner,
  Field,
  inputClass,
  Loaded,
  primaryButton,
  severityTone,
  smallButton,
  useFeedback,
  type Schemas,
} from "./ui";
import { LocalDateTime } from "./ViewState";

type Rule = Schemas["MetricRule"];
type NewRule = Schemas["CreateMetricRuleRequest"];
type DryRun = Schemas["MetricRuleDryRunResponse"];

const WINDOWS = ["1m", "5m", "10m", "30m", "1h", "6h", "24h"];

function condition(r: Pick<Rule, "query" | "operator" | "threshold">): string {
  const agg =
    AGGREGATIONS.find(([v]) => v === r.query.aggregation)?.[1] ??
    r.query.aggregation;
  return `${agg} de ${r.query.metric} em ${r.query.window} ${r.operator} ${formatNumber(r.threshold)}`;
}

function RuleState({ rule }: { rule: Rule }) {
  if (!rule.enabled) return <Badge tone="neutral">Desligada</Badge>;
  if (rule.status.state === "firing") {
    return (
      <Badge tone="bad">
        Em alerta
        {rule.status.firing_groups > 1 ? ` (${rule.status.firing_groups})` : ""}
      </Badge>
    );
  }
  return rule.status.state === "pending" ? (
    <Badge tone="warning">A confirmar</Badge>
  ) : (
    <Badge tone="good">Normal</Badge>
  );
}

export function MetricRules({
  orgId,
  projectId,
}: {
  orgId: string;
  projectId: string;
}) {
  const qc = useQueryClient();
  const feedback = useFeedback();
  const namesQ = useMetricNames(orgId, projectId);
  const [name, setName] = useState("");
  const [metric, setMetric] = useState("");
  const [environmentId, setEnvironmentId] = useState("");
  const [aggregation, setAggregation] =
    useState<Schemas["MetricRuleQuery"]["aggregation"]>("avg");
  const [window, setWindow] = useState("5m");
  const [groupBy, setGroupBy] = useState("");
  const [labels, setLabels] = useState("");
  const [operator, setOperator] = useState<Rule["operator"]>(">");
  const [threshold, setThreshold] = useState("");
  const [forMinutes, setForMinutes] = useState(0);
  const [severity, setSeverity] = useState<Rule["severity"]>("warning");
  const [noData, setNoData] = useState<Rule["no_data_behavior"]>("ok");

  const base = `/api/v1/organizations/${orgId}/projects/${projectId}/metric-alert-rules`;
  const one = (id: string) =>
    `/api/v1/organizations/${orgId}/metric-alert-rules/${id}`;
  const rulesQ = useQuery({
    queryKey: ["metric-rules", orgId, projectId],
    queryFn: () => apiFetch<Schemas["MetricRuleListResponse"]>(base),
    enabled: Boolean(orgId && projectId),
    refetchInterval: 60_000,
  });
  const saved = (text: string) => {
    feedback.done(text);
    void qc.invalidateQueries({ queryKey: ["metric-rules", orgId] });
    void qc.invalidateQueries({ queryKey: ["incidents", orgId] });
  };

  const chosen = metric || namesQ.data?.items[0]?.name || "";
  const complete = Boolean(
    name.trim() && chosen && threshold.trim() && !Number.isNaN(+threshold),
  );
  const draft = (): NewRule => ({
    name: name.trim(),
    ...(environmentId ? { environment_id: environmentId } : {}),
    query: {
      version: 1,
      metric: chosen,
      aggregation,
      window,
      filters: parseLabels(labels),
      group_by: groupBy
        .split(",")
        .map((g) => g.trim())
        .filter(Boolean),
    },
    operator,
    threshold: Number(threshold),
    for_seconds: forMinutes * 60,
    severity,
    no_data_behavior: noData,
  });

  const tryMut = useMutation({
    mutationFn: () =>
      apiFetch<DryRun>(`${base}/dry-run`, {
        method: "POST",
        body: JSON.stringify(draft()),
      }),
    onSuccess: () => feedback.done(null),
    onError: feedback.failed("Não foi possível experimentar a regra."),
  });
  const createMut = useMutation({
    mutationFn: () =>
      apiFetch<Rule>(base, { method: "POST", body: JSON.stringify(draft()) }),
    onSuccess: (r) => {
      setName("");
      setThreshold("");
      tryMut.reset();
      saved(`Regra ${r.name} criada.`);
    },
    onError: feedback.failed("Não foi possível criar a regra."),
  });
  const toggleMut = useMutation({
    mutationFn: (r: Rule) =>
      apiFetch<Rule>(one(r.id), {
        method: "PATCH",
        body: JSON.stringify({
          enabled: !r.enabled,
        } satisfies Schemas["UpdateMetricRuleRequest"]),
      }),
    onSuccess: (r) => saved(`${r.name} ${r.enabled ? "ligada" : "desligada"}.`),
    onError: feedback.failed("Não foi possível alterar a regra."),
  });
  const deleteMut = useMutation({
    mutationFn: (id: string) => apiFetch<void>(one(id), { method: "DELETE" }),
    onSuccess: () => saved("Regra apagada."),
    onError: feedback.failed("Não foi possível apagar a regra."),
  });

  return (
    <section aria-label="Regras de métricas" className="space-y-4">
      <h2 className="font-semibold text-white">Regras de métricas</h2>
      <FeedbackBanner feedback={feedback} />
      <form
        aria-label="Nova regra de métrica"
        onSubmit={(e) => {
          e.preventDefault();
          if (complete && !createMut.isPending) createMut.mutate();
        }}
        className={`space-y-4 ${cardClass}`}
      >
        <div className="flex flex-wrap items-end gap-3">
          <Field label="Nome">
            <input
              type="text"
              maxLength={160}
              value={name}
              onChange={(e) => setName(e.target.value)}
              className={inputClass}
            />
          </Field>
          <Field label="Métrica">
            <input
              type="text"
              list="metric-names"
              maxLength={128}
              value={chosen}
              onChange={(e) => setMetric(e.target.value)}
              className={inputClass}
            />
            <datalist id="metric-names">
              {(namesQ.data?.items ?? []).map((m) => (
                <option key={m.name} value={m.name} />
              ))}
            </datalist>
          </Field>
          <Field label="Cálculo">
            <select
              value={aggregation}
              onChange={(e) =>
                setAggregation(e.target.value as typeof aggregation)
              }
              className={inputClass}
            >
              {AGGREGATIONS.filter(([v]) => v !== "rate").map(([v, label]) => (
                <option key={v} value={v}>
                  {label}
                </option>
              ))}
            </select>
          </Field>
          <Field label="Janela">
            <select
              value={window}
              onChange={(e) => setWindow(e.target.value)}
              className={inputClass}
            >
              {WINDOWS.map((w) => (
                <option key={w}>{w}</option>
              ))}
            </select>
          </Field>
          <Field label="Condição">
            <select
              value={operator}
              onChange={(e) => setOperator(e.target.value as Rule["operator"])}
              className={inputClass}
            >
              {[">", ">=", "<", "<=", "==", "!="].map((o) => (
                <option key={o}>{o}</option>
              ))}
            </select>
          </Field>
          <Field label="Limite">
            <input
              type="number"
              step="any"
              value={threshold}
              onChange={(e) => setThreshold(e.target.value)}
              className={`w-28 ${inputClass}`}
            />
          </Field>
          <Field label="Durante">
            <select
              value={forMinutes}
              onChange={(e) => setForMinutes(Number(e.target.value))}
              className={inputClass}
            >
              <option value={0}>Imediato</option>
              <option value={2}>2 minutos</option>
              <option value={5}>5 minutos</option>
              <option value={15}>15 minutos</option>
              <option value={60}>1 hora</option>
            </select>
          </Field>
          <Field label="Gravidade">
            <select
              value={severity}
              onChange={(e) => setSeverity(e.target.value as Rule["severity"])}
              className={inputClass}
            >
              {(["info", "warning", "critical"] as const).map((s) => (
                <option key={s} value={s}>
                  {formatSeverity(s)}
                </option>
              ))}
            </select>
          </Field>
        </div>
        <details className="text-sm text-slate-200">
          <summary className="cursor-pointer">Mais opções</summary>
          <div className="mt-3 flex flex-wrap items-end gap-3">
            <EnvironmentSelect
              orgId={orgId}
              projectId={projectId}
              value={environmentId}
              onChange={setEnvironmentId}
            />
            <Field label="Só com etiquetas (host=web-1)">
              <input
                type="text"
                value={labels}
                onChange={(e) => setLabels(e.target.value)}
                className={inputClass}
              />
            </Field>
            <Field label="Um alerta por etiqueta (host)">
              <input
                type="text"
                value={groupBy}
                onChange={(e) => setGroupBy(e.target.value)}
                className={inputClass}
              />
            </Field>
            <Field label="Quando não há dados">
              <select
                value={noData}
                onChange={(e) =>
                  setNoData(e.target.value as Rule["no_data_behavior"])
                }
                className={inputClass}
              >
                <option value="ok">Considerar normal</option>
                <option value="keep">Manter o estado</option>
                <option value="alert">Alertar</option>
              </select>
            </Field>
          </div>
        </details>
        <div className="flex flex-wrap gap-3">
          <button
            type="submit"
            disabled={!complete || createMut.isPending}
            className={primaryButton}
          >
            Criar regra de métrica
          </button>
          <button
            type="button"
            disabled={!complete || tryMut.isPending}
            onClick={() => tryMut.mutate()}
            className={smallButton}
          >
            Experimentar sem guardar
          </button>
        </div>
        {tryMut.data && (
          <ul
            aria-label="Resultado da experiência"
            className="space-y-1 text-sm text-slate-200"
          >
            {tryMut.data.results.length === 0 && (
              <li>Sem dados nesta janela.</li>
            )}
            {tryMut.data.results.map((r) => (
              <li key={r.scope_key}>
                {Object.entries(r.labels)
                  .map(([k, v]) => `${k}: ${v}`)
                  .join(" · ") || "Total"}
                {": "}
                {r.has_data && r.value !== undefined
                  ? formatNumber(r.value)
                  : "sem dados"}
                {" — "}
                {r.would_alert ? "alertava agora" : "não alertava"}
              </li>
            ))}
          </ul>
        )}
      </form>

      <Loaded query={rulesQ} error="Não foi possível carregar as regras.">
        {({ items }) =>
          items.length === 0 ? (
            <p className="text-sm text-slate-300">
              Ainda não existem regras de métricas neste projecto.
            </p>
          ) : (
            <ul className="space-y-2">
              {items.map((r) => (
                <li
                  key={r.id}
                  className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-800 bg-slate-900 p-4"
                >
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2 font-medium text-white">
                      {r.name} <RuleState rule={r} />
                      <Badge tone={severityTone(r.severity)}>
                        {formatSeverity(r.severity)}
                      </Badge>
                    </div>
                    <p className="break-all text-xs text-slate-300">
                      {condition(r)}
                      {r.status.last_evaluated_at && (
                        <>
                          {" · avaliada "}
                          <LocalDateTime iso={r.status.last_evaluated_at} />
                        </>
                      )}
                    </p>
                    {r.enabled && r.status.last_error && (
                      <p className="text-xs text-amber-200">
                        A última avaliação falhou.
                      </p>
                    )}
                  </div>
                  <div className="flex flex-wrap gap-2">
                    <button
                      type="button"
                      disabled={toggleMut.isPending}
                      onClick={() => toggleMut.mutate(r)}
                      className={smallButton}
                    >
                      {r.enabled ? "Desligar" : "Ligar"}
                    </button>
                    <ConfirmButton
                      label="Apagar"
                      confirm="Confirmar: apagar regra"
                      disabled={deleteMut.isPending}
                      onConfirm={() => deleteMut.mutate(r.id)}
                    />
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
