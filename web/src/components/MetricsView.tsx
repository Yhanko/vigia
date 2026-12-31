import { useState, type PointerEvent } from "react";
import {
  METRIC_RANGES,
  useEnvironments,
  useMetric,
  useMetricNames,
  type MetricAggregation,
  type MetricQuery,
  type MetricRange,
} from "../lib/queries";
import { formatDateTime, formatNumber } from "../utils/format";
import { cardClass, Field, inputClass, Loaded, type Schemas } from "./ui";
import { EmptyState } from "./ViewState";

type Series = Schemas["MetricSeriesResponse"];

// Eight hues that stay apart for colour-blind readers on this background. A
// ninth series is never drawn: the reader is asked to filter.
const COLORS = [
  "#338ced",
  "#e76624",
  "#00a888",
  "#d28e05",
  "#e24d8b",
  "#0aac23",
  "#9887ef",
  "#eb6263",
];
const WIDTH = 640;
const HEIGHT = 200;
const PAD = 6;

export const AGGREGATIONS: ReadonlyArray<readonly [MetricAggregation, string]> =
  [
    ["avg", "Média"],
    ["min", "Mínimo"],
    ["max", "Máximo"],
    ["sum", "Soma"],
    ["count", "Contagem"],
    ["rate", "Por segundo"],
  ];

export function seriesName(s: Pick<Series, "labels" | "name">): string {
  const labels = Object.entries(s.labels);
  return labels.length === 0
    ? s.name
    : labels.map(([k, v]) => `${k}: ${v}`).join(" · ");
}

// MetricChart draws one line per series. The pointer shows the values of one
// moment, and the table has the same numbers.
export function MetricChart({
  data,
  title,
}: {
  data: Schemas["MetricQueryResponse"];
  title: string;
}) {
  const [at, setAt] = useState<number | null>(null);
  const all = data.series.filter((s) => s.points.length > 0);
  // The API gives the series in a fixed order, so a colour stays with its own.
  const series = all.slice(0, COLORS.length);
  if (series.length === 0) {
    return <p className="text-sm text-slate-300">Sem dados neste período.</p>;
  }
  const from = Date.parse(data.from);
  const to = Date.parse(data.to);
  const gap = data.step_seconds * 1500; // half a step more than the step
  const lines = series.map((s) =>
    s.points.map((p) => ({ t: Date.parse(p.timestamp), v: p.value })),
  );
  const values = lines.flat().map((p) => p.v);
  const low = Math.min(0, ...values);
  const high = Math.max(0, ...values) || (low < 0 ? 0 : 1);
  const x = (t: number) => PAD + ((t - from) / (to - from)) * (WIDTH - 2 * PAD);
  const y = (v: number) =>
    HEIGHT - PAD - ((v - low) / (high - low)) * (HEIGHT - 2 * PAD);
  // A missing step breaks the line: no data is not a straight line.
  const path = (line: { t: number; v: number }[]) =>
    line
      .map(
        (p, i) =>
          `${i === 0 || p.t - line[i - 1].t > gap ? "M" : "L"}${x(p.t).toFixed(1)},${y(p.v).toFixed(1)}`,
      )
      .join("");
  const times = [...new Set(lines.flat().map((p) => p.t))].sort(
    (a, b) => a - b,
  );
  const move = (e: PointerEvent<SVGSVGElement>) => {
    const box = e.currentTarget.getBoundingClientRect();
    if (box.width === 0) return;
    const t = from + ((e.clientX - box.left) / box.width) * (to - from);
    setAt(times.reduce((a, b) => (Math.abs(b - t) < Math.abs(a - t) ? b : a)));
  };
  const valueAt = (i: number) =>
    at === null
      ? lines[i][lines[i].length - 1]
      : lines[i].find((p) => p.t === at);

  return (
    <figure>
      <div className="text-xs tabular-nums text-slate-400">
        {formatNumber(high)}
      </div>
      <svg
        role="img"
        aria-label={`${title}: ${all.length} séries, de ${formatNumber(Math.min(...values))} a ${formatNumber(Math.max(...values))}`}
        viewBox={`0 0 ${WIDTH} ${HEIGHT}`}
        preserveAspectRatio="none"
        onPointerMove={move}
        onPointerLeave={() => setAt(null)}
        className="h-48 w-full"
      >
        <line
          x1={0}
          x2={WIDTH}
          y1={y(0)}
          y2={y(0)}
          className="stroke-slate-700"
          vectorEffect="non-scaling-stroke"
        />
        {at !== null && (
          <line
            x1={x(at)}
            x2={x(at)}
            y1={0}
            y2={HEIGHT}
            className="stroke-slate-400"
            vectorEffect="non-scaling-stroke"
          />
        )}
        {lines.map((line, i) => (
          <path
            key={seriesName(series[i])}
            // One point alone has no length: a round cap shows it.
            d={line.length === 1 ? `${path(line)}h0.1` : path(line)}
            fill="none"
            stroke={COLORS[i]}
            strokeWidth={line.length === 1 ? 6 : 2}
            strokeLinecap="round"
            strokeLinejoin="round"
            vectorEffect="non-scaling-stroke"
          />
        ))}
      </svg>
      <div className="text-xs tabular-nums text-slate-400">
        {formatNumber(low)}
      </div>
      <div className="flex justify-between text-xs tabular-nums text-slate-400">
        <span>{formatDateTime(data.from)}</span>
        <span>{formatDateTime(data.to)}</span>
      </div>
      <p className="mt-2 text-xs text-slate-400">
        {at === null
          ? "Último valor"
          : formatDateTime(new Date(at).toISOString())}
      </p>
      <ul className="mt-2 flex flex-wrap gap-x-4 gap-y-1 text-xs text-slate-200">
        {series.map((s, i) => {
          const p = valueAt(i);
          return (
            <li
              key={seriesName(s)}
              className="flex min-w-0 items-center gap-1.5"
            >
              <svg aria-hidden="true" className="h-2 w-4 shrink-0">
                <rect width="16" height="3" y="3" fill={COLORS[i]} />
              </svg>
              <span className="break-all">{seriesName(s)}</span>
              <span className="tabular-nums text-slate-300">
                {p ? formatNumber(p.v) : "—"}
              </span>
            </li>
          );
        })}
      </ul>
      {all.length > series.length && (
        <p className="mt-2 text-xs text-amber-200">
          Mostramos {series.length} de {all.length} séries. Filtra por etiqueta
          para veres as outras.
        </p>
      )}
      <details className="mt-2 text-xs text-slate-300">
        <summary className="cursor-pointer">Ver em tabela</summary>
        <div className="mt-2 max-h-64 overflow-auto">
          <table className="w-full text-left tabular-nums">
            <caption className="sr-only">{title}</caption>
            <thead>
              <tr>
                <th scope="col">Hora</th>
                {series.map((s) => (
                  <th key={seriesName(s)} scope="col">
                    {seriesName(s)}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {[...times].reverse().map((t) => (
                <tr key={t}>
                  <th scope="row" className="font-normal">
                    {formatDateTime(new Date(t).toISOString())}
                  </th>
                  {lines.map((line, i) => {
                    const p = line.find((q) => q.t === t);
                    return (
                      <td key={seriesName(series[i])}>
                        {p ? formatNumber(p.v) : "—"}
                      </td>
                    );
                  })}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </details>
    </figure>
  );
}

export function MetricPanel({
  orgId,
  query,
  title,
}: {
  orgId: string;
  query: MetricQuery;
  title: string;
}) {
  const metricQ = useMetric(orgId, query);
  return (
    <Loaded query={metricQ} error="Não foi possível carregar a métrica.">
      {(data) => <MetricChart data={data} title={title} />}
    </Loaded>
  );
}

// parseLabels reads "host=web-1, region=lda".
export function parseLabels(text: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const part of text.split(",")) {
    const i = part.indexOf("=");
    const key = part.slice(0, i).trim();
    const value = part.slice(i + 1).trim();
    if (i > 0 && key && value) out[key] = value;
  }
  return out;
}

export function EnvironmentSelect({
  orgId,
  projectId,
  value,
  onChange,
}: {
  orgId: string;
  projectId: string;
  value: string;
  onChange: (id: string) => void;
}) {
  const envsQ = useEnvironments(orgId, projectId);
  return (
    <Field label="Ambiente">
      <select
        value={value}
        onChange={(e) => onChange(e.target.value)}
        className={inputClass}
      >
        <option value="">Todos</option>
        {(envsQ.data?.items ?? []).map((e) => (
          <option key={e.id} value={e.id}>
            {e.name}
          </option>
        ))}
      </select>
    </Field>
  );
}

export function MetricsView({
  orgId,
  projectId,
}: {
  orgId: string;
  projectId: string;
}) {
  const [name, setName] = useState("");
  const [environmentId, setEnvironmentId] = useState("");
  const [aggregation, setAggregation] = useState<MetricAggregation>("avg");
  const [range, setRange] = useState<MetricRange>("6h");
  const [labels, setLabels] = useState("");
  const [filters, setFilters] = useState<Record<string, string>>({});
  const namesQ = useMetricNames(orgId, projectId);

  if (!projectId) {
    return (
      <EmptyState message='Selecciona um projecto em "Projectos e SDK" para ver métricas.' />
    );
  }
  return (
    <Loaded query={namesQ} error="Não foi possível carregar as métricas.">
      {({ items }) => {
        if (items.length === 0) {
          return (
            <EmptyState message="Este projecto ainda não enviou métricas. Instala o agente ou usa a API de ingestão." />
          );
        }
        const current = name || items[0].name;
        return (
          <div className="space-y-4">
            <div className={`flex flex-wrap items-end gap-3 ${cardClass}`}>
              <Field label="Métrica">
                <select
                  value={current}
                  onChange={(e) => setName(e.target.value)}
                  className={inputClass}
                >
                  {items.map((m) => (
                    <option key={m.name} value={m.name}>
                      {m.name}
                    </option>
                  ))}
                </select>
              </Field>
              <EnvironmentSelect
                orgId={orgId}
                projectId={projectId}
                value={environmentId}
                onChange={setEnvironmentId}
              />
              <Field label="Cálculo">
                <select
                  value={aggregation}
                  onChange={(e) =>
                    setAggregation(e.target.value as MetricAggregation)
                  }
                  className={inputClass}
                >
                  {AGGREGATIONS.map(([v, label]) => (
                    <option key={v} value={v}>
                      {label}
                    </option>
                  ))}
                </select>
              </Field>
              <Field label="Período">
                <select
                  value={range}
                  onChange={(e) => setRange(e.target.value as MetricRange)}
                  className={inputClass}
                >
                  {Object.entries(METRIC_RANGES).map(([v, r]) => (
                    <option key={v} value={v}>
                      {r.label}
                    </option>
                  ))}
                </select>
              </Field>
              <Field label="Etiquetas (host=web-1)">
                <input
                  type="text"
                  value={labels}
                  onChange={(e) => setLabels(e.target.value)}
                  onBlur={() => setFilters(parseLabels(labels))}
                  onKeyDown={(e) => {
                    if (e.key === "Enter") setFilters(parseLabels(labels));
                  }}
                  className={inputClass}
                />
              </Field>
            </div>
            <section aria-label={current} className={cardClass}>
              <h2 className="mb-3 break-all font-semibold text-white">
                {current}
              </h2>
              <MetricPanel
                orgId={orgId}
                title={current}
                query={{
                  projectId,
                  environmentId,
                  name: current,
                  aggregation,
                  range,
                  filters,
                }}
              />
            </section>
          </div>
        );
      }}
    </Loaded>
  );
}
