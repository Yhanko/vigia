import type { ReactElement } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { DashboardsView } from "../components/DashboardsView";
import { MonitorsView } from "../components/MonitorsView";
import { OverviewView } from "../components/OverviewView";
import { formatPercent } from "../utils/format";

const monitor = {
  id: "m1",
  projectId: "p1",
  name: "Site <img src=x onerror=alert(1)>",
  url: "https://example.com/health",
  method: "GET",
  enabled: true,
  state: "down",
  stateChangedAt: "2026-12-29T10:00:00Z",
  lastCheckedAt: "2026-12-29T10:05:00Z",
};
const uptime = {
  from: "2026-12-22T00:00:00Z",
  to: "2026-12-29T00:00:00Z",
  timezone: "UTC",
  checks: 1000,
  upChecks: 999,
  uptimePercent: 99.999,
  days: [
    {
      start: "2026-12-28T00:00:00Z",
      checks: 1000,
      upChecks: 999,
      uptimePercent: 99.999,
    },
  ],
};
const dashboard = {
  id: "d1",
  name: "Principal",
  revision: 3,
  config: {
    schemaVersion: 1,
    timeRange: "24h",
    widgets: [
      {
        id: "w1",
        title: "API",
        type: "bar",
        source: "uptime",
        monitorId: "m1",
        layout: { x: 0, y: 0, w: 6, h: 4 },
      },
      {
        id: "w2",
        title: "CPU",
        type: "line",
        source: "metric",
        metric: "cpu",
        aggregation: "avg",
        layout: { x: 6, y: 0, w: 6, h: 4 },
      },
    ],
  },
};

type Reply = { status?: number; body: unknown };

// serve answers by "METHOD path-fragment"; the match furthest to
// the right of the URL wins. It returns the requests made.
function serve(routes: Record<string, Reply>) {
  const calls: Array<{ method: string; url: string; body: unknown }> = [];
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    const url = String(input);
    const method = init?.method ?? "GET";
    calls.push({
      method,
      url,
      body: init?.body ? JSON.parse(String(init.body)) : undefined,
    });
    const key = Object.keys(routes)
      .filter(
        (k) =>
          k.startsWith(`${method} `) &&
          url.includes(k.slice(method.length + 1)),
      )
      .sort(
        (a, b) =>
          url.lastIndexOf(b.split(" ")[1]) - url.lastIndexOf(a.split(" ")[1]),
      )[0];
    const reply = key
      ? routes[key]
      : { status: 404, body: { error: { code: "RESOURCE_NOT_FOUND" } } };
    return new Response(JSON.stringify(reply.body), {
      status: reply.status ?? 200,
    });
  });
  return calls;
}

function show(ui: ReactElement) {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return render(
    <QueryClientProvider client={client}>{ui}</QueryClientProvider>,
  );
}

afterEach(() => vi.restoreAllMocks());

describe("monitors", () => {
  it("shows the state, the uptime and why a check failed, with names as text", async () => {
    serve({
      "GET /monitors": { body: { items: [monitor] } },
      "GET /uptime": { body: uptime },
      "GET /results": {
        body: {
          hasMore: false,
          items: [
            {
              checkedAt: "2026-12-29T10:05:00Z",
              status: "down",
              errorCode: "TIMEOUT",
              latencyMs: 10000,
              attempts: 2,
              manual: false,
              maintenance: false,
            },
          ],
        },
      },
    });
    const { container } = show(<MonitorsView orgId="o1" projectId="p1" />);
    expect(await screen.findByText("Em falha")).toBeInTheDocument();
    expect(container.querySelector("img")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Detalhes" }));
    expect(await screen.findByText(/tempo esgotado/)).toBeInTheDocument();
    expect(await screen.findByText(/99,99% disponível/)).toBeInTheDocument();
  });

  it("creates a monitor and explains a refused address", async () => {
    const calls = serve({
      "GET /monitors": { body: { items: [] } },
      "POST /monitors": {
        status: 400,
        body: { error: { code: "VALIDATION_FAILED", message: "raw detail" } },
      },
    });
    show(<MonitorsView orgId="o1" projectId="p1" />);
    fireEvent.change(screen.getByLabelText("Nome do monitor"), {
      target: { value: " API " },
    });
    fireEvent.change(screen.getByLabelText("Endereço a verificar"), {
      target: { value: "http://10.0.0.1/" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Criar monitor" }));
    const alert = await screen.findByRole("alert");
    expect(alert).not.toHaveTextContent("raw detail");
    expect(calls.find((c) => c.method === "POST")?.body).toEqual({
      name: "API",
      url: "http://10.0.0.1/",
      intervalSeconds: 60,
    });
  });

  it("asks before deleting a monitor and its history", async () => {
    const calls = serve({
      "GET /monitors": { body: { items: [monitor] } },
      "DELETE /monitors/m1": { body: null },
    });
    show(<MonitorsView orgId="o1" projectId="p1" />);
    fireEvent.click(await screen.findByRole("button", { name: "Apagar" }));
    expect(calls.some((c) => c.method === "DELETE")).toBe(false);
    fireEvent.click(screen.getByRole("button", { name: /Confirmar/ }));
    await waitFor(() =>
      expect(calls.some((c) => c.method === "DELETE")).toBe(true),
    );
  });

  it("never rounds an outage up to 100%", () => {
    expect(formatPercent(99.999)).toBe("99,99%");
    expect(formatPercent(undefined)).toBe("Sem dados");
  });
});

describe("overview", () => {
  it("lists failing monitors and unresolved errors", async () => {
    serve({
      "GET /monitors": {
        body: { items: [monitor, { ...monitor, id: "m2", state: "up" }] },
      },
      "GET /issues": { body: { items: [] } },
    });
    show(<OverviewView orgId="o1" projectId="p1" />);
    expect(
      await screen.findByText("1 de 2 monitores em falha"),
    ).toBeInTheDocument();
    expect(
      await screen.findByText("Sem erros por resolver."),
    ).toBeInTheDocument();
  });
});

describe("dashboards", () => {
  const routes = {
    "GET /monitors": { body: { items: [monitor] } },
    "GET /uptime": { body: uptime },
    "GET /dashboards": { body: { items: [dashboard] } },
  };

  it("draws the widgets and says which ones are not available yet", async () => {
    serve(routes);
    show(<DashboardsView orgId="o1" projectId="p1" />);
    expect(await screen.findByText(/99,99% disponível/)).toBeInTheDocument();
    expect(
      screen.getByText("Este tipo de painel ainda não está disponível."),
    ).toBeInTheDocument();
  });

  it("saves a new widget on the revision it read", async () => {
    const calls = serve({
      ...routes,
      "PUT /dashboards/d1": { body: { ...dashboard, revision: 4 } },
    });
    show(<DashboardsView orgId="o1" projectId="p1" />);
    fireEvent.change(await screen.findByLabelText("Painel a adicionar"), {
      target: { value: "errors" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Adicionar painel" }));
    await waitFor(() =>
      expect(calls.some((c) => c.method === "PUT")).toBe(true),
    );
    const body = calls.find((c) => c.method === "PUT")
      ?.body as typeof dashboard;
    expect(body.revision).toBe(3);
    expect(body.config.widgets).toHaveLength(3);
    expect(body.config.widgets[2]).toMatchObject({
      source: "errors",
      layout: { y: 4 },
    });
  });

  it("explains a change made by someone else", async () => {
    serve({
      ...routes,
      "PUT /dashboards/d1": {
        status: 409,
        body: { error: { code: "CONFLICT" } },
      },
    });
    show(<DashboardsView orgId="o1" projectId="p1" />);
    fireEvent.click(
      await screen.findByRole("button", { name: "Remover painel CPU" }),
    );
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Outra pessoa alterou este dashboard",
    );
  });
});
