import type { components } from "../api/schema";

type Schemas = components["schemas"];
type Config = Schemas["DashboardConfig"];
type Widget = Schemas["DashboardWidget"];
type Draft = Omit<Widget, "id" | "layout" | "projectId"> & {
  projectId?: string | null; // null: the whole organization
};

export interface TemplateData {
  projectId: string;
  metrics: string[];
  monitors: ReadonlyArray<{ id: string; name: string }>;
}

const MAX_WIDGETS = 24;

const incidents = (title = "Incidentes activos"): Draft => ({
  title,
  type: "table",
  source: "incidents",
});
const errors: Draft = {
  title: "Erros recentes",
  type: "table",
  source: "errors",
};
const metric = (
  title: string,
  name: string,
  aggregation: Widget["aggregation"] = "avg",
): Draft => ({
  title,
  type: "line",
  source: "metric",
  metric: name,
  aggregation,
});
const uptime = (d: TemplateData, max: number): Draft[] =>
  d.monitors.slice(0, max).map((m) => ({
    title: m.name,
    type: "bar",
    source: "uptime",
    monitorId: m.id,
  }));
const metricsLike = (d: TemplateData, words: RegExp, max: number): Draft[] =>
  d.metrics
    .filter((m) => words.test(m))
    .slice(0, max)
    .map((m) => metric(m, m));

const HOST: Draft[] = [
  metric("CPU", "host.cpu.utilization"),
  metric("Memória", "host.memory.utilization"),
  metric("Disco", "host.disk.utilization", "max"),
  metric("Rede: recebido por segundo", "host.network.rx_bytes", "rate"),
  metric("Rede: enviado por segundo", "host.network.tx_bytes", "rate"),
];

// The dashboards of README §7.4. Each one starts from what the project sends.
export const TEMPLATES: ReadonlyArray<{
  id: string;
  name: string;
  range: Config["timeRange"];
  widgets: (d: TemplateData) => Draft[];
}> = [
  {
    id: "organization",
    name: "Organização",
    range: "24h",
    widgets: () => [
      { ...incidents("Incidentes da organização"), projectId: null },
      errors,
    ],
  },
  {
    id: "project",
    name: "Projecto",
    range: "24h",
    widgets: (d) => [incidents(), errors, ...uptime(d, 4)],
  },
  {
    id: "environment",
    name: "Ambiente",
    range: "24h",
    widgets: (d) => [incidents(), errors, ...HOST.slice(0, 2), ...uptime(d, 2)],
  },
  {
    id: "api",
    name: "Desempenho da API",
    range: "6h",
    widgets: (d) => [
      ...metricsLike(d, /http|request|latency|duration|api/i, 8),
      ...uptime(d, 4),
      errors,
    ],
  },
  { id: "host", name: "Servidores", range: "6h", widgets: () => HOST },
  {
    id: "uptime",
    name: "Disponibilidade",
    range: "7d",
    widgets: (d) => uptime(d, MAX_WIDGETS),
  },
  {
    id: "errors",
    name: "Erros",
    range: "24h",
    widgets: (d) => [
      errors,
      ...metricsLike(d, /error|exception|fail/i, 4),
      incidents(),
    ],
  },
  {
    id: "incidents",
    name: "Incidentes",
    range: "7d",
    widgets: () => [
      incidents("Incidentes do projecto"),
      { ...incidents("Incidentes da organização"), projectId: null },
    ],
  },
];

export function buildTemplate(id: string, data: TemplateData): Config {
  const template = TEMPLATES.find((t) => t.id === id);
  if (!template) return { schemaVersion: 1, timeRange: "24h", widgets: [] };
  return {
    schemaVersion: 1,
    timeRange: template.range,
    widgets: template
      .widgets(data)
      .slice(0, MAX_WIDGETS)
      .map(({ projectId, ...w }, i) => ({
        ...w,
        id: `w${i + 1}`,
        ...(projectId === null ? {} : { projectId: data.projectId }),
        layout: { x: (i % 2) * 6, y: Math.floor(i / 2) * 4, w: 6, h: 4 },
      })),
  };
}
