import { useQuery } from "@tanstack/react-query";
import { apiFetch } from "../api/client";
import type { components } from "../api/schema";

type Schemas = components["schemas"];

// Queries that more than one view uses.

export function useEnvironments(orgId: string, projectId: string) {
  return useQuery({
    queryKey: ["environments", orgId, projectId],
    queryFn: () =>
      apiFetch<Schemas["EnvironmentListResponse"]>(
        `/api/v1/organizations/${orgId}/projects/${projectId}/environments`,
      ),
    enabled: Boolean(orgId && projectId),
  });
}

export function useMembers(orgId: string) {
  return useQuery({
    queryKey: ["members", orgId],
    queryFn: () =>
      apiFetch<Schemas["MemberListResponse"]>(
        `/api/v1/organizations/${orgId}/members`,
      ),
    enabled: Boolean(orgId),
  });
}

export function useMetricNames(orgId: string, projectId: string) {
  return useQuery({
    queryKey: ["metric-names", orgId, projectId],
    queryFn: () =>
      apiFetch<Schemas["MetricNamesResponse"]>(
        `/api/v1/metrics/names?${new URLSearchParams({ organization_id: orgId, project_id: projectId, limit: "200" })}`,
      ),
    enabled: Boolean(orgId && projectId),
  });
}

export interface IncidentFilter {
  projectId?: string;
  status?: string;
  severity?: string;
  limit?: number;
}

export function useIncidents(orgId: string, filter: IncidentFilter) {
  return useQuery({
    queryKey: ["incidents", orgId, filter],
    queryFn: () => {
      const q = new URLSearchParams({ limit: String(filter.limit ?? 50) });
      if (filter.projectId) q.set("project_id", filter.projectId);
      if (filter.status) q.set("status", filter.status);
      if (filter.severity) q.set("severity", filter.severity);
      return apiFetch<Schemas["IncidentListResponse"]>(
        `/api/v1/organizations/${orgId}/incidents?${q}`,
      );
    },
    enabled: Boolean(orgId),
    refetchInterval: 60_000, // the stream refreshes it sooner
  });
}

const HOUR = 3_600_000;
export const METRIC_RANGES = {
  "1h": { label: "1 hora", ms: HOUR, step: 60 },
  "6h": { label: "6 horas", ms: 6 * HOUR, step: 120 },
  "24h": { label: "24 horas", ms: 24 * HOUR, step: 600 },
  "7d": { label: "7 dias", ms: 7 * 24 * HOUR, step: 3600 },
  "30d": { label: "30 dias", ms: 30 * 24 * HOUR, step: 4 * 3600 },
} as const;
export type MetricRange = keyof typeof METRIC_RANGES;
export type MetricAggregation =
  "avg" | "min" | "max" | "sum" | "count" | "rate";

export interface MetricQuery {
  projectId: string;
  environmentId?: string;
  name: string;
  aggregation: MetricAggregation;
  range: MetricRange;
  filters?: Record<string, string>;
}

// "rate" is the sum of each step divided by its seconds.
export function useMetric(orgId: string, m: MetricQuery) {
  return useQuery({
    queryKey: ["metric", orgId, m],
    queryFn: async () => {
      const { ms, step } = METRIC_RANGES[m.range];
      const to = new Date();
      const q = new URLSearchParams({
        organization_id: orgId,
        project_id: m.projectId,
        name: m.name,
        from: new Date(to.getTime() - ms).toISOString(),
        to: to.toISOString(),
        step: String(step),
        aggregation: m.aggregation === "rate" ? "sum" : m.aggregation,
      });
      if (m.environmentId) q.set("environment_id", m.environmentId);
      for (const [k, v] of Object.entries(m.filters ?? {})) {
        q.append("label", `${k}:${v}`);
      }
      const res = await apiFetch<Schemas["MetricQueryResponse"]>(
        `/api/v1/metrics/query?${q}`,
      );
      if (m.aggregation !== "rate") return res;
      return {
        ...res,
        series: res.series.map((s) => ({
          ...s,
          points: s.points.map((p) => ({
            ...p,
            value: p.value / res.step_seconds,
          })),
        })),
      };
    },
    enabled: Boolean(orgId && m.projectId && m.name),
    refetchInterval: 60_000,
  });
}
