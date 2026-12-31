import type { ReactElement } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  act,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MetricChart, parseLabels } from "../components/MetricsView";
import { MetricRules } from "../components/MetricRules";
import { IncidentsView } from "../components/IncidentsView";
import { CollectorsView, parsePairs } from "../components/CollectorsView";
import {
  DestinationActions,
  IntegrationForms,
} from "../components/Integrations";
import { Inbox } from "../components/Inbox";
import { parseRoute, routePath } from "../lib/route";
import { useLiveUpdates } from "../lib/stream";
import { buildTemplate, TEMPLATES } from "../lib/dashboardTemplates";

const ORG = "11111111-1111-4111-8111-111111111111";
const INCIDENT = "22222222-2222-4222-8222-222222222222";
const EVIL = "<img src=x onerror=alert(1)>";
const NOW = "2026-12-31T10:00:00Z";

type Reply = { status?: number; body?: unknown };
type Call = { method: string; url: string; body: unknown };

function serve(routes: Record<string, Reply>) {
  const calls: Call[] = [];
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    const url = String(input);
    const method = init?.method ?? "GET";
    calls.push({
      method,
      url,
      body: init?.body ? JSON.parse(String(init.body)) : undefined,
    });
    // The path without its query must end like the route.
    const path = url.split("?")[0];
    const reply = routes[
      Object.keys(routes).find((k) => {
        const [m, end] = k.split(" ");
        return m === method && path.endsWith(end);
      }) ?? ""
    ] ?? { status: 404, body: { error: { code: "RESOURCE_NOT_FOUND" } } };
    return new Response(
      reply.status === 204 ? null : JSON.stringify(reply.body ?? {}),
      { status: reply.status ?? 200 },
    );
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

const type = (label: string | RegExp, value: string) =>
  fireEvent.change(screen.getByLabelText(label), { target: { value } });

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

const incident = {
  id: INCIDENT,
  organization_id: ORG,
  project_id: "p1",
  source_type: "monitor",
  source_id: "m1",
  dedup_key: "k",
  title: `Site em baixo ${EVIL}`,
  severity: "critical",
  status: "open",
  reopen_policy: "reopen",
  opened_at: NOW,
  last_occurred_at: NOW,
  occurrence_count: 2,
  created_at: NOW,
  updated_at: NOW,
};

describe("incidents", () => {
  const routes: Record<string, Reply> = {
    "GET /incidents": { body: { items: [incident] } },
    [`GET /incidents/${INCIDENT}`]: { body: incident },
    [`GET /incidents/${INCIDENT}/events`]: {
      body: {
        items: [
          {
            id: "e1",
            incident_id: INCIDENT,
            event_type: "note",
            actor_user_id: "u1",
            body: `[clica](javascript:alert(1)) ${EVIL}`,
            metadata: {},
            created_at: NOW,
          },
        ],
      },
    },
    "GET /members": {
      body: {
        items: [
          {
            userId: "u1",
            name: "Ana",
            email: "ana@example.com",
            status: "active",
          },
        ],
      },
    },
    "GET /issues": { body: { items: [] } },
    "GET /silences": { body: { items: [] } },
    "GET /maintenance-windows": { body: { items: [] } },
    "POST /acknowledge": { body: { ...incident, status: "acknowledged" } },
    "POST /assign": { body: incident },
    "POST /notes": { body: {} },
    "POST /silences": { body: {} },
  };
  const view = (
    <IncidentsView
      orgId={ORG}
      projectId="p1"
      incidentId={INCIDENT}
      onSelect={() => {}}
      onOpenIssue={() => {}}
    />
  );

  it("shows titles and notes as text, never as HTML or links", async () => {
    serve(routes);
    const { container } = show(view);
    await screen.findByText(/clica.*javascript:alert/);
    expect(screen.getAllByText(incident.title)).toHaveLength(2);
    expect(container.querySelector("img, a, script")).toBeNull();
  });

  it("acknowledges, assigns and adds a note", async () => {
    const calls = serve(routes);
    show(view);
    fireEvent.click(await screen.findByText("Reconhecer"));
    await screen.findByText("Incidente reconhecido.");
    await screen.findByRole("option", { name: "Ana" });
    type("Responsável", "u1");
    await screen.findByText("Incidente atribuído.");
    type("Nova nota", " A investigar ");
    fireEvent.click(screen.getByText("Acrescentar nota"));
    await screen.findByText("Nota acrescentada.");
    const sent = calls.filter((c) => c.method === "POST");
    expect(sent.map((c) => c.url.split("/").pop())).toEqual([
      "acknowledge",
      "assign",
      "notes",
    ]);
    expect(sent[1].body).toEqual({ assigned_to: "u1" });
    expect(sent[2].body).toEqual({ body: "A investigar" });
  });

  it("creates a silence for the project, and refuses an end before the start", async () => {
    const calls = serve(routes);
    show(view);
    const form = within(await screen.findByLabelText("Novo silêncio"));
    fireEvent.change(form.getByLabelText("Motivo do silêncio"), {
      target: { value: "Migração" },
    });
    const start = form.getByLabelText("Início");
    fireEvent.change(start, { target: { value: "2099-01-01T10:00" } });
    expect(form.getByText("Silenciar")).toHaveProperty("disabled", true);
    fireEvent.change(form.getByLabelText("Fim"), {
      target: { value: "2099-01-01T12:00" },
    });
    fireEvent.click(form.getByText("Silenciar"));
    await screen.findByText("Silêncio criado.");
    expect(calls.find((c) => c.method === "POST")?.body).toEqual({
      project_id: "p1",
      reason: "Migração",
      match_labels: {},
      starts_at: new Date("2099-01-01T10:00").toISOString(),
      ends_at: new Date("2099-01-01T12:00").toISOString(),
    });
  });
});

describe("metrics", () => {
  const point = (minute: number, value: number) => ({
    timestamp: `2026-12-31T10:${String(minute).padStart(2, "0")}:00Z`,
    value,
    count: 1,
  });
  const chart = (series: number) => ({
    name: "cpu",
    aggregation: "avg",
    step_seconds: 60,
    from: "2026-12-31T10:00:00Z",
    to: "2026-12-31T11:00:00Z",
    series: Array.from({ length: series }, (_, i) => ({
      name: "cpu",
      type: "gauge",
      labels: { host: `web-${i} ${EVIL}` },
      points: [point(1, 1), point(2, 2), point(10, 3)],
    })),
  });

  it("breaks the line where data is missing and gives the values in a table", () => {
    const { container } = render(<MetricChart data={chart(1)} title="cpu" />);
    const d = container.querySelector("path")?.getAttribute("d") ?? "";
    expect(d.match(/M/g)).toHaveLength(2);
    expect(d).not.toContain("NaN");
    expect(screen.getAllByRole("row", { hidden: true })).toHaveLength(4);
    expect(container.querySelector("img")).toBeNull();
  });

  it("says when there are more series than lines, or none", () => {
    const { container, rerender } = render(
      <MetricChart data={chart(10)} title="cpu" />,
    );
    expect(container.querySelectorAll("path")).toHaveLength(8);
    expect(screen.getByText(/Mostramos 8 de 10 séries/)).toBeTruthy();
    rerender(<MetricChart data={chart(0)} title="cpu" />);
    expect(screen.getByText("Sem dados neste período.")).toBeTruthy();
  });

  it("reads label filters and mappings", () => {
    expect(parseLabels("host=web-1, region = lda, =x, y=")).toEqual({
      host: "web-1",
      region: "lda",
    });
    expect(parsePairs("title = $.a[?(@.b=1)]\n\nx")).toEqual({
      title: "$.a[?(@.b=1)]",
    });
  });

  it("tries a rule without saving it, then creates it", async () => {
    const calls = serve({
      "GET /names": { body: { items: [{ name: "cpu", type: "gauge" }] } },
      "GET /environments": { body: { items: [] } },
      "GET /metric-alert-rules": { body: { items: [] } },
      "POST /dry-run": {
        body: {
          results: [
            {
              scope_key: "a",
              labels: { host: "web-1" },
              has_data: true,
              value: 95,
              would_alert: true,
            },
          ],
        },
      },
      "POST /metric-alert-rules": { body: { id: "r1", name: "CPU alta" } },
    });
    show(<MetricRules orgId={ORG} projectId="p1" />);
    await waitFor(() =>
      expect(screen.getByLabelText("Métrica")).toHaveProperty("value", "cpu"),
    );
    type("Nome", "CPU alta");
    type("Limite", "90");
    type("Durante", "5");
    type("Um alerta por etiqueta (host)", "host");
    fireEvent.click(screen.getByText("Experimentar sem guardar"));
    expect(await screen.findByText(/host: web-1/)).toHaveProperty(
      "textContent",
      "host: web-1: 95 — alertava agora",
    );
    expect(
      calls
        .filter((c) => c.method === "POST")
        .map((c) => c.url.split("/").pop()),
    ).toEqual(["dry-run"]);
    fireEvent.click(screen.getByText("Criar regra de métrica"));
    await screen.findByText("Regra CPU alta criada.");
    expect(calls.filter((c) => c.method === "POST").at(-1)?.body).toMatchObject(
      {
        name: "CPU alta",
        operator: ">",
        threshold: 90,
        for_seconds: 300,
        query: { version: 1, metric: "cpu", window: "5m", group_by: ["host"] },
      },
    );
  });
});

describe("integrations and collectors", () => {
  it("shows the signing secret once and only until it is saved", async () => {
    const calls = serve({
      "POST /webhook": {
        status: 201,
        body: { id: "d1", signing_secret: "whsec_x" },
      },
    });
    show(<IntegrationForms orgId={ORG} />);
    type("Nome da integração", "CI");
    type("Endereço HTTPS", "https://hooks.example.com/x");
    fireEvent.click(screen.getByText("Criar integração"));
    await screen.findByText("whsec_x");
    fireEvent.click(screen.getByText("Já guardei"));
    expect(screen.queryByText("whsec_x")).toBeNull();
    expect(calls[0].body).toEqual({
      name: "CI",
      url: "https://hooks.example.com/x",
    });
  });

  it("asks for the password when the API needs a recent sign-in", async () => {
    const calls = serve({
      "POST /rotate-secret": {
        status: 403,
        body: { error: { code: "REAUTH_REQUIRED" } },
      },
      "POST /auth/reauth": { body: { csrfToken: "next" } },
    });
    show(
      <DestinationActions
        orgId={ORG}
        destination={{
          id: "d1",
          organizationId: ORG,
          channel: "webhook",
          name: "CI",
          status: "active",
          shared: true,
          createdAt: NOW,
        }}
      />,
    );
    fireEvent.click(screen.getByText("Mudar segredo"));
    expect(calls).toHaveLength(0); // the first click only asks
    fireEvent.click(screen.getByText("Confirmar: criar segredo novo"));
    await screen.findByLabelText("Palavra-passe");
    type("Palavra-passe", "test-password");
    fireEvent.click(screen.getByText("Confirmar"));
    await screen.findByText("Sessão confirmada. Repete agora a acção.");
    expect(screen.queryByLabelText("Palavra-passe")).toBeNull();
    expect(calls[1].body).toEqual({ password: "test-password" });
  });

  const collector = {
    id: "c1",
    organization_id: ORG,
    project_id: "p1",
    name: "ERP",
    kind: "db_readonly",
    output_kind: "events",
    enabled: true,
    interval_seconds: 300,
    timeout_seconds: 10,
    config: {
      engine: "postgres",
      host: "db.example.com",
      port: 5432,
      database: "erp",
      username: "ro",
      schema: "public",
      view: "v",
      columns: ["id", "at"],
      cursor_column: "at",
      tiebreaker_column: "id",
      limit: 50,
    },
    has_credentials: true,
    consecutive_failures: 0,
    next_run_at: NOW,
    created_at: NOW,
    updated_at: NOW,
  };

  it("keeps the credentials and the hidden fields when a collector changes", async () => {
    const calls = serve({
      "GET /collectors": { body: { items: [collector] } },
      "GET /environments": { body: { items: [] } },
      "PATCH /collectors/c1": { body: collector },
    });
    show(<CollectorsView orgId={ORG} projectId="p1" />);
    fireEvent.click(await screen.findByText("Alterar"));
    const form = within(screen.getByLabelText("Alterar coletor"));
    fireEvent.change(form.getByLabelText("Vista ou tabela"), {
      target: { value: "v2" },
    });
    fireEvent.click(form.getByText("Guardar coletor"));
    await screen.findByText("Coletor ERP guardado.");
    expect(calls.find((c) => c.method === "PATCH")?.body).toEqual({
      name: "ERP",
      interval_seconds: 300,
      config: { ...collector.config, view: "v2", column_mapping: {} },
    });
  });
});

describe("in-app notifications and links", () => {
  it("accepts only addresses of this application", () => {
    const path = `/organizations/${ORG}/incidents/${INCIDENT}`;
    const route = parseRoute(path);
    expect(route).toEqual({ orgId: ORG, kind: "incidents", id: INCIDENT });
    expect(route && routePath(route)).toBe(path);
    for (const bad of [
      "https://evil.example/x",
      `//evil.example${path}`,
      "javascript:alert(1)",
      `/organizations/${ORG}/incidents/../x`,
      "/",
    ]) {
      expect(parseRoute(bad)).toBeNull();
    }
  });

  it("opens the incident and marks the notification as read", async () => {
    const calls = serve({
      "GET /notifications": {
        body: {
          items: [
            {
              id: "n1",
              incident_id: INCIDENT,
              event_type: "opened",
              severity: "critical",
              title: "CPU",
              body: EVIL,
              resource_url: "https://evil.example/x",
              created_at: NOW,
            },
          ],
        },
      },
      "PATCH /notifications/n1/read": { body: {} },
    });
    const open = vi.fn();
    const { container } = show(<Inbox orgId={ORG} onOpen={open} />);
    fireEvent.click(await screen.findByText("Abrir"));
    expect(open).toHaveBeenCalledWith({
      orgId: ORG,
      kind: "incidents",
      id: INCIDENT,
    });
    await waitFor(() =>
      expect(calls.some((c) => c.method === "PATCH")).toBe(true),
    );
    expect(container.querySelector("img, a")).toBeNull();
  });
});

describe("live updates", () => {
  class FakeSource extends EventTarget {
    static all: FakeSource[] = [];
    onopen: (() => void) | null = null;
    onerror: (() => void) | null = null;
    close = vi.fn();
    constructor(readonly url: string) {
      super();
      FakeSource.all.push(this);
    }
  }
  function Live() {
    useLiveUpdates(ORG);
    return null;
  }

  it("asks for a new ticket on every connection and resumes where it was", async () => {
    FakeSource.all = [];
    vi.stubGlobal("EventSource", FakeSource);
    vi.useFakeTimers();
    let tickets = 0;
    vi.spyOn(globalThis, "fetch").mockImplementation(async () => {
      tickets += 1;
      return new Response(JSON.stringify({ ticket: `t${tickets}` }));
    });
    const client = new QueryClient();
    const invalidate = vi.spyOn(client, "invalidateQueries");
    const { unmount } = render(
      <QueryClientProvider client={client}>
        <Live />
      </QueryClientProvider>,
    );
    await act(() => vi.advanceTimersByTimeAsync(0));
    const first = FakeSource.all[0];
    expect(first.url).toContain("ticket=t1");
    first.dispatchEvent(
      new MessageEvent("incident.created", { lastEventId: "5-0" }),
    );
    expect(invalidate).toHaveBeenCalledWith({ queryKey: ["incidents", ORG] });

    first.onerror?.();
    expect(first.close).toHaveBeenCalled();
    await act(() => vi.advanceTimersByTimeAsync(5_000));
    expect(FakeSource.all[1].url).toContain("ticket=t2");
    expect(FakeSource.all[1].url).toContain("lastEventId=5-0");

    unmount();
    expect(FakeSource.all[1].close).toHaveBeenCalled();
    await vi.advanceTimersByTimeAsync(120_000);
    expect(FakeSource.all).toHaveLength(2);
  });
});

describe("dashboard templates", () => {
  it("has the eight of the product, all within the limits of the API", () => {
    expect(TEMPLATES).toHaveLength(8);
    for (const t of TEMPLATES) {
      const { widgets } = buildTemplate(t.id, {
        projectId: "p1",
        metrics: ["http.request.duration", "errors.total"],
        monitors: Array.from({ length: 40 }, (_, i) => ({
          id: `m${i}`,
          name: `M${i}`,
        })),
      });
      expect(widgets.length).toBeGreaterThan(0);
      expect(widgets.length).toBeLessThanOrEqual(24);
      expect(new Set(widgets.map((w) => w.id)).size).toBe(widgets.length);
      for (const w of widgets) {
        expect(Boolean(w.metric)).toBe(w.source === "metric");
        expect(Boolean(w.monitorId)).toBe(w.source === "uptime");
      }
    }
  });
});
