import type { ReactElement } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { spanTree, TelemetryView } from "../components/TelemetryView";
import { formatDuration } from "../utils/format";
import type { components } from "../api/schema";

type Span = components["schemas"]["SpanResponse"];

const HTML = "<img src=x onerror=alert(1)>";
const TRACE = "5b8efff798038103d269b633813fc60c";

function span(spanId: string, parentSpanId?: string, more?: Partial<Span>) {
  return {
    spanId,
    parentSpanId,
    projectId: "p1",
    time: "2026-12-30T10:00:00Z",
    service: "api",
    name: `span ${spanId}`,
    kind: "server",
    status: "unset",
    durationUs: 1500,
    attributes: {},
    resource: {},
    events: [],
    droppedAttributes: 0,
    ...more,
  } satisfies Span;
}

function serve(answer: (url: string, init?: RequestInit) => unknown) {
  const urls: string[] = [];
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    urls.push(`${init?.method ?? "GET"} ${String(input)}`);
    const body = answer(String(input), init);
    return body
      ? new Response(JSON.stringify(body))
      : new Response('{"error":{"code":"QUERY_TOO_EXPENSIVE"}}', {
          status: 422,
        });
  });
  return urls;
}

function show(traceId = "", onOpenTrace = vi.fn()) {
  const ui: ReactElement = (
    <TelemetryView
      orgId="o1"
      projectId="p1"
      traceId={traceId}
      onOpenTrace={onOpenTrace}
    />
  );
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return render(
    <QueryClientProvider client={client}>{ui}</QueryClientProvider>,
  );
}

const log = (id: string) => ({
  id,
  time: "2026-12-30T10:00:00Z",
  receivedAt: "2026-12-30T10:00:01Z",
  severity: 17,
  level: "error",
  service: "checkout",
  body: `falhou ${id} ${HTML}`,
  traceId: TRACE,
  attributes: { nota: HTML },
  resource: {},
  droppedAttributes: 2,
});

afterEach(() => vi.restoreAllMocks());

describe("logs", () => {
  it("shows content as text, opens the trace and loads the next page", async () => {
    const urls = serve((url) =>
      url.includes("cursor=next")
        ? { items: [log("l2")] }
        : { items: [log("l1")], nextCursor: "next" },
    );
    const open = vi.fn();
    const { container } = show("", open);
    fireEvent.click(await screen.findByText(/falhou l1/));
    expect(screen.getByText(HTML)).toBeInTheDocument();
    expect(container.querySelector("img")).toBeNull();
    expect(screen.getByText(/2 atributos ou eventos/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Ver trace" }));
    expect(open).toHaveBeenCalledWith(TRACE);

    fireEvent.click(screen.getByRole("button", { name: "Carregar mais" }));
    expect(await screen.findByText(/falhou l2/)).toBeInTheDocument();
    expect(screen.getByText(/falhou l1/)).toBeInTheDocument();
    const range = (u: string) => new URLSearchParams(u.split("?")[1]).get("to");
    expect(range(urls[1])).toBe(range(urls[0]));
  });

  it("limits a text search to a day and explains a slow one", async () => {
    const urls = serve((url) => !url.includes("q=") && { items: [] });
    show();
    await screen.findByText(/Nenhum log neste período/);
    fireEvent.change(screen.getByLabelText("Período"), {
      target: { value: String(7 * 24 * 3600) },
    });
    fireEvent.change(screen.getByLabelText("Texto a procurar"), {
      target: { value: "100% & mais" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Pesquisar" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(
      /demorou demasiado/,
    );
    const q = new URLSearchParams(urls.at(-1)?.split("?")[1]);
    expect(q.get("q")).toBe("100% & mais");
    expect(Date.parse(q.get("to")!) - Date.parse(q.get("from")!)).toBe(
      24 * 3600 * 1000,
    );
  });
});

describe("traces", () => {
  it("orders spans as a tree, also with missing parents and loops", () => {
    const rows = spanTree([
      span("a"),
      span("b", "a"),
      span("orphan", "missing"),
      span("c", "b"),
      span("d", "a"),
      span("x", "y"),
      span("y", "x"),
      span("self", "self"),
    ]);
    expect(rows.map((r) => `${r.span.spanId}${r.depth}`)).toEqual([
      "a0",
      "b1",
      "c2",
      "d1",
      "orphan0",
      "x0",
      "y1",
      "self0",
    ]);
  });

  it("shows a partial trace with its errors", async () => {
    serve(() => ({
      traceId: TRACE,
      spans: [
        span("a", undefined, { name: HTML }),
        span("b", "gone", { status: "error" }),
      ],
      truncated: false,
      partial: true,
      errors: [
        {
          projectId: "p1",
          issueId: "i1",
          eventId: "e1",
          title: "TypeError",
          level: "error",
          receivedAt: "2026-12-30T10:00:00Z",
        },
      ],
    }));
    const { container } = show(TRACE);
    expect(await screen.findByText(/Trace parcial/)).toBeInTheDocument();
    expect(screen.getByText(/TypeError/)).toBeInTheDocument();
    expect(screen.getByText(HTML)).toBeInTheDocument();
    expect(container.querySelector("img")).toBeNull();
    expect(screen.getAllByText("1,5 ms")).toHaveLength(2);
  });

  it("saves the sample of the project", async () => {
    const bodies: unknown[] = [];
    serve((url, init) => {
      if (init?.method === "PATCH") {
        bodies.push(JSON.parse(String(init.body)));
      }
      return url.includes("/traces")
        ? { items: [] }
        : {
            items: [
              {
                id: "p1",
                name: "Loja",
                platform: "go",
                traceSamplePercent: 100,
              },
            ],
          };
    });
    show();
    fireEvent.click(screen.getByRole("button", { name: "Traces" }));
    fireEvent.change(await screen.findByLabelText(/Percentagem de traces/), {
      target: { value: "25" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Guardar" }));
    await waitFor(() =>
      expect(bodies).toEqual([
        { name: "Loja", platform: "go", traceSamplePercent: 25 },
      ]),
    );
  });
});

it("shows the calls between services", async () => {
  serve((url) =>
    url.includes("/service-map")
      ? {
          nodes: [{ service: "web", spans: 9, errors: 0, p95Us: 900 }],
          edges: [
            {
              source: "web",
              target: "db",
              calls: 4,
              errors: 1,
              p95Us: 2_500_000,
            },
          ],
          truncated: true,
        }
      : { items: [] },
  );
  show();
  fireEvent.click(screen.getByRole("button", { name: "Serviços" }));
  expect(await screen.findByRole("cell", { name: "db" })).toBeInTheDocument();
  expect(screen.getByRole("cell", { name: "2,5 s" })).toBeInTheDocument();
  expect(screen.getByText(/números são dos mais recentes/)).toBeInTheDocument();
});

it("formats durations", () => {
  expect([0, 999, 1000, 1_000_000].map(formatDuration)).toEqual([
    "0 µs",
    "999 µs",
    "1 ms",
    "1 s",
  ]);
});
