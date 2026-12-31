import { useState, type FormEvent, type ReactNode } from "react";
import {
  useInfiniteQuery,
  useMutation,
  useQuery,
  useQueryClient,
} from "@tanstack/react-query";
import { apiFetch, getErrorMessage } from "../api/client";
import type { components } from "../api/schema";
import {
  EmptyState,
  ErrorState,
  LoadingState,
  LocalDateTime,
  StatusBanner,
} from "./ViewState";
import { formatDuration } from "../utils/format";

type Schemas = components["schemas"];
type Log = Schemas["LogResponse"];
type Span = Schemas["SpanResponse"];
type Trace = Schemas["TraceResponse"];
type ServiceMap = Schemas["ServiceMapResponse"];

const inputClass =
  "rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white";
const smallButton =
  "rounded-lg bg-slate-800 px-3 py-1.5 text-xs font-medium text-white hover:bg-slate-700 disabled:opacity-50";
const card = "rounded-xl border border-slate-800 bg-slate-900 p-4";

const PERIODS = [
  [15 * 60, "15 minutos"],
  [3600, "1 hora"],
  [24 * 3600, "24 horas"],
  [7 * 24 * 3600, "7 dias"],
] as const;
const DAY = 24 * 3600;

const LEVEL_COLORS: Record<Log["level"], string> = {
  trace: "text-slate-400",
  debug: "text-slate-300",
  info: "text-sky-300",
  warn: "text-amber-300",
  error: "text-rose-300",
  fatal: "text-rose-200 font-bold",
};

function period(seconds: number) {
  const to = new Date();
  return {
    from: new Date(to.getTime() - seconds * 1000).toISOString(),
    to: to.toISOString(),
  };
}

// query builds a query string without the empty values.
function query(values: Record<string, string>) {
  return new URLSearchParams(
    Object.entries(values).filter(([, v]) => v !== ""),
  ).toString();
}

function PeriodSelect({
  value,
  max = Infinity,
  onChange,
}: {
  value: number;
  max?: number;
  onChange: (seconds: number) => void;
}) {
  return (
    <select
      aria-label="Período"
      value={value}
      onChange={(e) => onChange(Number(e.target.value))}
      className={inputClass}
    >
      {PERIODS.filter(([s]) => s <= max).map(([s, label]) => (
        <option key={s} value={s}>
          {label}
        </option>
      ))}
    </select>
  );
}

// Everything the application sent is shown as text, never as HTML or Markdown.
function Attributes({
  title,
  values,
}: {
  title: string;
  values: Record<string, unknown>;
}) {
  const entries = Object.entries(values);
  if (entries.length === 0) {
    return null;
  }
  return (
    <div>
      <h4 className="text-xs font-semibold text-slate-300">{title}</h4>
      <dl className="mt-1 space-y-0.5 text-xs">
        {entries.map(([k, v]) => (
          <div key={k} className="flex flex-wrap gap-2">
            <dt className="font-mono text-slate-400">{k}</dt>
            <dd className="break-all font-mono text-slate-100">
              {typeof v === "string" ? v : JSON.stringify(v)}
            </dd>
          </div>
        ))}
      </dl>
    </div>
  );
}

function Dropped({ count }: { count: number }) {
  return count > 0 ? (
    <p className="text-xs text-amber-200">
      {count} atributos ou eventos foram cortados por excederem os limites.
    </p>
  ) : null;
}

interface PagedQuery {
  isLoading: boolean;
  isError: boolean;
  error: unknown;
  hasNextPage: boolean;
  isFetchingNextPage: boolean;
  refetch: () => unknown;
  fetchNextPage: () => unknown;
}

// Paged shows the state of a list and the button for its next page.
function Paged({
  q,
  empty,
  isEmpty,
  children,
}: {
  q: PagedQuery;
  empty: string;
  isEmpty: boolean;
  children: ReactNode;
}) {
  if (q.isLoading) {
    return <LoadingState message="A pesquisar…" />;
  }
  if (isEmpty && !q.isError) {
    return <EmptyState message={empty} />;
  }
  return (
    <>
      {children}
      {q.isError ? (
        <ErrorState
          message={getErrorMessage(q.error, "Não foi possível pesquisar.")}
          onRetry={() => void q.refetch()}
        />
      ) : (
        q.hasNextPage && (
          <button
            type="button"
            disabled={q.isFetchingNextPage}
            onClick={() => void q.fetchNextPage()}
            className={smallButton}
          >
            {q.isFetchingNextPage ? "A carregar…" : "Carregar mais"}
          </button>
        )
      )}
    </>
  );
}

function LogRow({
  log,
  onOpenTrace,
}: {
  log: Log;
  onOpenTrace: (traceId: string) => void;
}) {
  const [open, setOpen] = useState(false);
  const { traceId } = log;
  return (
    <li className="rounded bg-slate-950">
      <button
        type="button"
        aria-expanded={open}
        onClick={() => setOpen(!open)}
        className="flex w-full items-baseline gap-3 px-3 py-2 text-left text-xs hover:bg-slate-900"
      >
        <LocalDateTime iso={log.time} className="shrink-0 text-slate-400" />
        <span className={`w-10 shrink-0 uppercase ${LEVEL_COLORS[log.level]}`}>
          {log.level}
        </span>
        <span className="shrink-0 text-slate-300">{log.service}</span>
        <span
          className={`min-w-0 font-mono text-slate-100 ${
            open ? "whitespace-pre-wrap break-all" : "truncate"
          }`}
        >
          {log.body}
        </span>
      </button>
      {open && (
        <div className="space-y-3 border-t border-slate-800 px-3 py-3">
          {traceId && (
            <button
              type="button"
              onClick={() => onOpenTrace(traceId)}
              className={smallButton}
            >
              Ver trace
            </button>
          )}
          <Attributes title="Atributos" values={log.attributes} />
          <Attributes title="Recurso" values={log.resource} />
          <Dropped count={log.droppedAttributes} />
        </div>
      )}
    </li>
  );
}

interface LogSearch {
  seconds: number;
  q: string;
  service: string;
  minSeverity: string;
  traceId: string;
}

function LogsPanel({
  base,
  onOpenTrace,
}: {
  base: string;
  onOpenTrace: (traceId: string) => void;
}) {
  const [form, setForm] = useState<LogSearch>({
    seconds: 3600,
    q: "",
    service: "",
    minSeverity: "",
    traceId: "",
  });
  // A search keeps its period while its pages load.
  const [search, setSearch] = useState(() => ({ ...form, ...period(3600) }));
  const set = (change: Partial<LogSearch>) => setForm({ ...form, ...change });
  const text = form.q.trim();

  const logsQ = useInfiniteQuery({
    queryKey: ["logs", base, search],
    queryFn: ({ pageParam }) =>
      apiFetch<Schemas["LogListResponse"]>(
        `${base}/logs?${query({
          from: search.from,
          to: search.to,
          q: search.q,
          service: search.service,
          minSeverity: search.minSeverity,
          traceId: search.traceId,
          cursor: pageParam,
        })}`,
      ),
    initialPageParam: "",
    getNextPageParam: (page) => page.nextCursor,
    retry: false,
  });
  const logs = logsQ.data?.pages.flatMap((p) => p.items) ?? [];

  const submit = (e: FormEvent) => {
    e.preventDefault();
    // Text has no index: the API accepts at most a day.
    const seconds = text ? Math.min(form.seconds, DAY) : form.seconds;
    setForm({ ...form, seconds });
    setSearch({
      seconds,
      q: text,
      service: form.service.trim(),
      minSeverity: form.minSeverity,
      traceId: form.traceId.trim(),
      ...period(seconds),
    });
  };

  return (
    <div className="space-y-4">
      <form onSubmit={submit} className={`flex flex-wrap gap-3 ${card}`}>
        <input
          type="search"
          aria-label="Texto a procurar"
          placeholder="Contém… (mínimo 3 caracteres)"
          minLength={3}
          maxLength={200}
          value={form.q}
          onChange={(e) => set({ q: e.target.value })}
          className={`min-w-56 flex-[2] ${inputClass}`}
        />
        <input
          type="text"
          aria-label="Serviço"
          placeholder="Serviço"
          value={form.service}
          onChange={(e) => set({ service: e.target.value })}
          className={`min-w-32 flex-1 ${inputClass}`}
        />
        <input
          type="text"
          aria-label="Trace ID"
          placeholder="Trace ID"
          pattern="[0-9a-fA-F]{32}"
          title="32 caracteres hexadecimais"
          value={form.traceId}
          onChange={(e) => set({ traceId: e.target.value })}
          className={`min-w-32 flex-1 ${inputClass}`}
        />
        <select
          aria-label="Severidade mínima"
          value={form.minSeverity}
          onChange={(e) => set({ minSeverity: e.target.value })}
          className={inputClass}
        >
          <option value="">Qualquer severidade</option>
          <option value="info">Info ou acima</option>
          <option value="warn">Aviso ou acima</option>
          <option value="error">Erro ou acima</option>
          <option value="fatal">Só fatal</option>
        </select>
        <PeriodSelect
          value={text ? Math.min(form.seconds, DAY) : form.seconds}
          max={text ? DAY : Infinity}
          onChange={(seconds) => set({ seconds })}
        />
        <button
          type="submit"
          className="rounded-lg bg-indigo-600 px-4 py-2 text-sm font-semibold text-white hover:bg-indigo-500"
        >
          Pesquisar
        </button>
      </form>
      <Paged
        q={logsQ}
        isEmpty={logs.length === 0}
        empty="Nenhum log neste período com estes filtros."
      >
        <ul className="space-y-1">
          {logs.map((l) => (
            <LogRow key={l.id} log={l} onOpenTrace={onOpenTrace} />
          ))}
        </ul>
      </Paged>
    </div>
  );
}

function SampleForm({
  orgId,
  projectId,
}: {
  orgId: string;
  projectId: string;
}) {
  const qc = useQueryClient();
  const [value, setValue] = useState<string | null>(null);
  const projectsQ = useQuery({
    queryKey: ["projects", orgId],
    queryFn: () =>
      apiFetch<Schemas["ProjectListResponse"]>(
        `/api/v1/organizations/${orgId}/projects`,
      ),
  });
  const saveMut = useMutation({
    mutationFn: (change: Schemas["UpdateProjectRequest"]) =>
      apiFetch<Schemas["ProjectResponse"]>(
        `/api/v1/organizations/${orgId}/projects/${projectId}`,
        {
          method: "PATCH",
          body: JSON.stringify(change),
        },
      ),
    onSuccess: () => {
      setValue(null);
      void qc.invalidateQueries({ queryKey: ["projects", orgId] });
    },
  });
  const current = projectsQ.data?.items.find((p) => p.id === projectId);
  if (!current) {
    return null;
  }
  const shown = value ?? String(current.traceSamplePercent);
  return (
    <div className="space-y-2">
      {saveMut.isError && (
        <ErrorState
          message={getErrorMessage(
            saveMut.error,
            "Não foi possível guardar a amostragem.",
          )}
        />
      )}
      {saveMut.isSuccess && value === null && (
        <StatusBanner message="Amostragem guardada. Aplica-se dentro de um minuto." />
      )}
      <form
        onSubmit={(e) => {
          e.preventDefault();
          saveMut.mutate({
            name: current.name,
            platform: current.platform,
            traceSamplePercent: Number(shown),
          });
        }}
        className="flex flex-wrap items-center gap-2 text-xs text-slate-300"
      >
        <label className="flex items-center gap-2">
          Percentagem de traces guardados
          <input
            type="number"
            min={0}
            max={100}
            step={1}
            required
            value={shown}
            onChange={(e) => setValue(e.target.value)}
            className={`w-20 ${inputClass}`}
          />
        </label>
        <button
          type="submit"
          disabled={value === null || saveMut.isPending}
          className={smallButton}
        >
          Guardar
        </button>
        <span>Spans com erro são sempre guardados.</span>
      </form>
    </div>
  );
}

function TracesPanel({
  base,
  sample,
  onOpenTrace,
}: {
  base: string;
  sample: ReactNode;
  onOpenTrace: (traceId: string) => void;
}) {
  const [form, setForm] = useState({
    seconds: 3600,
    service: "",
    status: "",
    minDurationMs: "",
  });
  const [search, setSearch] = useState(() => ({ ...form, ...period(3600) }));
  const tracesQ = useInfiniteQuery({
    queryKey: ["traces", base, search],
    queryFn: ({ pageParam }) =>
      apiFetch<Schemas["TraceListResponse"]>(
        `${base}/traces?${query({
          from: search.from,
          to: search.to,
          service: search.service.trim(),
          status: search.status,
          minDurationMs: search.minDurationMs,
          cursor: pageParam,
        })}`,
      ),
    initialPageParam: "",
    getNextPageParam: (page) => page.nextCursor,
    retry: false,
  });
  const traces = tracesQ.data?.pages.flatMap((p) => p.items) ?? [];

  return (
    <div className="space-y-4">
      <form
        onSubmit={(e) => {
          e.preventDefault();
          setSearch({ ...form, ...period(form.seconds) });
        }}
        className={`flex flex-wrap gap-3 ${card}`}
      >
        <input
          type="text"
          aria-label="Serviço"
          placeholder="Serviço"
          value={form.service}
          onChange={(e) => setForm({ ...form, service: e.target.value })}
          className={`min-w-40 flex-1 ${inputClass}`}
        />
        <select
          aria-label="Estado"
          value={form.status}
          onChange={(e) => setForm({ ...form, status: e.target.value })}
          className={inputClass}
        >
          <option value="">Com e sem erro</option>
          <option value="error">Só com erro</option>
          <option value="ok">Só sem erro</option>
        </select>
        <input
          type="number"
          aria-label="Duração mínima em milissegundos"
          placeholder="Duração mínima (ms)"
          min={0}
          step={1}
          value={form.minDurationMs}
          onChange={(e) => setForm({ ...form, minDurationMs: e.target.value })}
          className={`w-48 ${inputClass}`}
        />
        <PeriodSelect
          value={form.seconds}
          onChange={(seconds) => setForm({ ...form, seconds })}
        />
        <button
          type="submit"
          className="rounded-lg bg-indigo-600 px-4 py-2 text-sm font-semibold text-white hover:bg-indigo-500"
        >
          Pesquisar
        </button>
      </form>
      {sample}
      <Paged
        q={tracesQ}
        isEmpty={traces.length === 0}
        empty="Nenhum trace neste período com estes filtros."
      >
        <ul className="space-y-1">
          {traces.map((t) => (
            <li key={`${t.traceId}-${t.rootSpanId}`}>
              <button
                type="button"
                onClick={() => onOpenTrace(t.traceId)}
                className="flex w-full flex-wrap items-baseline justify-between gap-2 rounded bg-slate-950 px-3 py-2 text-left text-xs hover:bg-slate-900"
              >
                <span className="min-w-0 break-all">
                  <span className="text-slate-300">{t.service}</span>{" "}
                  <span className="font-medium text-white">{t.name}</span>
                  {t.status === "error" && (
                    <span className="ml-2 text-rose-300">Erro</span>
                  )}
                </span>
                <span className="text-slate-300">
                  {formatDuration(t.durationUs)} ·{" "}
                  <LocalDateTime iso={t.time} />
                </span>
              </button>
            </li>
          ))}
        </ul>
      </Paged>
    </div>
  );
}

export interface SpanRow {
  span: Span;
  depth: number;
}

// spanTree orders spans as a tree. A span whose parent is missing becomes a
// root, and so does one left in a loop: the ids come from the application.
export function spanTree(spans: Span[]): SpanRow[] {
  const ids = new Set(spans.map((s) => s.spanId));
  const children = new Map<string, Span[]>();
  const roots: Span[] = [];
  for (const s of spans) {
    if (s.parentSpanId && ids.has(s.parentSpanId)) {
      const siblings = children.get(s.parentSpanId);
      if (siblings) {
        siblings.push(s);
      } else {
        children.set(s.parentSpanId, [s]);
      }
    } else {
      roots.push(s);
    }
  }
  const rows: SpanRow[] = [];
  const seen = new Set<Span>();
  for (const root of [...roots, ...spans]) {
    const stack: SpanRow[] = [{ span: root, depth: 0 }];
    for (let row = stack.pop(); row; row = stack.pop()) {
      if (seen.has(row.span)) {
        continue;
      }
      seen.add(row.span);
      rows.push(row);
      const next = children.get(row.span.spanId) ?? [];
      for (let i = next.length - 1; i >= 0; i--) {
        stack.push({ span: next[i], depth: row.depth + 1 });
      }
    }
  }
  return rows;
}

function SpanLine({
  row,
  start,
  total,
}: {
  row: SpanRow;
  start: number;
  total: number;
}) {
  const [open, setOpen] = useState(false);
  const { span, depth } = row;
  const failed = span.status === "error";
  const left = Math.min(((Date.parse(span.time) - start) / total) * 100, 99);
  const width = Math.min((span.durationUs / 1000 / total) * 100, 100 - left);
  return (
    <li className="rounded bg-slate-950">
      <button
        type="button"
        aria-expanded={open}
        onClick={() => setOpen(!open)}
        className="grid w-full grid-cols-[minmax(0,2fr)_minmax(0,3fr)_5rem] items-center gap-3 px-3 py-1.5 text-left text-xs hover:bg-slate-900"
      >
        <span
          className="truncate"
          style={{ paddingLeft: `${Math.min(depth, 20) * 0.75}rem` }}
        >
          <span className="text-slate-400">{span.service}</span>{" "}
          <span className={failed ? "text-rose-300" : "text-white"}>
            {span.name}
          </span>
          {failed && <span className="sr-only"> (erro)</span>}
        </span>
        <span aria-hidden="true" className="relative h-2 rounded bg-slate-800">
          <span
            className={`absolute h-2 rounded ${failed ? "bg-rose-500" : "bg-indigo-400"}`}
            style={{ left: `${left}%`, width: `${Math.max(width, 0.5)}%` }}
          />
        </span>
        <span className="text-right text-slate-300">
          {formatDuration(span.durationUs)}
        </span>
      </button>
      {open && (
        <div className="space-y-3 border-t border-slate-800 px-3 py-3">
          <p className="text-xs text-slate-300">
            Tipo: {span.kind} · início <LocalDateTime iso={span.time} />
          </p>
          <Attributes title="Atributos" values={span.attributes} />
          <Attributes title="Recurso" values={span.resource} />
          {span.events.map((e, i) => (
            <Attributes
              key={i}
              title={`Evento: ${e.name}`}
              values={e.attributes}
            />
          ))}
          <Dropped count={span.droppedAttributes} />
        </div>
      )}
    </li>
  );
}

function TraceDetail({
  orgId,
  traceId,
  onBack,
}: {
  orgId: string;
  traceId: string;
  onBack: () => void;
}) {
  const traceQ = useQuery({
    queryKey: ["trace", orgId, traceId],
    queryFn: () =>
      apiFetch<Trace>(
        `/api/v1/organizations/${orgId}/traces/${encodeURIComponent(traceId)}`,
      ),
    retry: false,
  });
  const spans = traceQ.data?.spans ?? [];
  let start = Infinity;
  let end = -Infinity;
  for (const s of spans) {
    const at = Date.parse(s.time);
    start = Math.min(start, at);
    end = Math.max(end, at + s.durationUs / 1000);
  }
  const total = Math.max(end - start, 0.001);

  return (
    <section aria-label="Trace" className="space-y-4">
      <div className="flex flex-wrap items-center gap-3">
        <button type="button" onClick={onBack} className={smallButton}>
          Voltar
        </button>
        <h2 className="break-all font-mono text-sm text-white">{traceId}</h2>
      </div>
      {traceQ.isLoading ? (
        <LoadingState message="A carregar trace…" />
      ) : traceQ.isError ? (
        <ErrorState
          message={getErrorMessage(
            traceQ.error,
            "Não foi possível carregar o trace.",
          )}
          onRetry={() => void traceQ.refetch()}
        />
      ) : traceQ.data ? (
        <>
          {traceQ.data.truncated && (
            <StatusBanner
              message={`O trace foi cortado: só aparecem os primeiros ${spans.length} spans.`}
            />
          )}
          {traceQ.data.partial && (
            <StatusBanner message="Trace parcial: faltam spans, por amostragem ou por ainda não terem chegado." />
          )}
          {traceQ.data.errors.length > 0 && (
            <div className={card}>
              <h3 className="text-sm font-semibold text-white">
                Erros neste trace
              </h3>
              <ul className="mt-2 space-y-1 text-xs text-rose-200">
                {traceQ.data.errors.map((e) => (
                  <li key={e.eventId} className="break-all">
                    {e.title} · <LocalDateTime iso={e.receivedAt} />
                  </li>
                ))}
              </ul>
            </div>
          )}
          <ul className="space-y-1">
            {spanTree(spans).map((row) => (
              <SpanLine
                key={`${row.span.spanId}-${row.span.time}`}
                row={row}
                start={start}
                total={total}
              />
            ))}
          </ul>
        </>
      ) : null}
    </section>
  );
}

function MapPanel({ base }: { base: string }) {
  const [seconds, setSeconds] = useState(3600);
  const mapQ = useQuery({
    queryKey: ["service-map", base, seconds],
    queryFn: () =>
      apiFetch<ServiceMap>(`${base}/service-map?${query(period(seconds))}`),
    retry: false,
  });
  const map = mapQ.data;
  return (
    <div className="space-y-4">
      <PeriodSelect value={seconds} max={3600} onChange={setSeconds} />
      {mapQ.isLoading ? (
        <LoadingState message="A calcular ligações…" />
      ) : mapQ.isError ? (
        <ErrorState
          message={getErrorMessage(
            mapQ.error,
            "Não foi possível calcular as ligações.",
          )}
          onRetry={() => void mapQ.refetch()}
        />
      ) : !map || map.nodes.length === 0 ? (
        <EmptyState message="Nenhum serviço enviou spans neste período." />
      ) : (
        <>
          {map.truncated && (
            <StatusBanner message="Há mais spans do que os analisados: os números são dos mais recentes." />
          )}
          <ul className="grid gap-3 sm:grid-cols-3">
            {map.nodes.map((n) => (
              <li key={n.service} className={card}>
                <div className="break-all font-medium text-white">
                  {n.service}
                </div>
                <div className="text-xs text-slate-300">
                  {n.spans} spans ·{" "}
                  <span className={n.errors > 0 ? "text-rose-300" : ""}>
                    {n.errors} com erro
                  </span>{" "}
                  · p95 {formatDuration(n.p95Us)}
                </div>
              </li>
            ))}
          </ul>
          {map.edges.length === 0 ? (
            <p className="text-sm text-slate-300">
              Sem chamadas entre serviços neste período.
            </p>
          ) : (
            <div className={`overflow-x-auto ${card}`}>
              <table className="w-full text-left text-xs text-slate-200">
                <caption className="mb-2 text-left text-sm font-semibold text-white">
                  Chamadas entre serviços
                </caption>
                <thead className="text-slate-400">
                  <tr>
                    <th scope="col">De</th>
                    <th scope="col">Para</th>
                    <th scope="col">Chamadas</th>
                    <th scope="col">Erros</th>
                    <th scope="col">p95</th>
                  </tr>
                </thead>
                <tbody>
                  {map.edges.map((e) => (
                    <tr key={JSON.stringify([e.source, e.target])}>
                      <td className="break-all py-1">{e.source}</td>
                      <td className="break-all">{e.target}</td>
                      <td>{e.calls}</td>
                      <td className={e.errors > 0 ? "text-rose-300" : ""}>
                        {e.errors}
                      </td>
                      <td>{formatDuration(e.p95Us)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </>
      )}
    </div>
  );
}

const PANELS = [
  ["logs", "Logs"],
  ["traces", "Traces"],
  ["map", "Serviços"],
] as const;

export function TelemetryView({
  orgId,
  projectId,
  traceId,
  onOpenTrace,
}: {
  orgId: string;
  projectId: string;
  traceId: string;
  onOpenTrace: (traceId: string) => void;
}) {
  const [panel, setPanel] = useState<(typeof PANELS)[number][0]>("logs");
  if (traceId) {
    return (
      <TraceDetail
        orgId={orgId}
        traceId={traceId}
        onBack={() => onOpenTrace("")}
      />
    );
  }
  if (!projectId) {
    return (
      <EmptyState message='Selecciona um projecto em "Projectos e SDK" para ver logs e traces.' />
    );
  }
  const base = `/api/v1/organizations/${orgId}/projects/${projectId}`;
  return (
    <div className="space-y-4">
      <div role="group" aria-label="Tipo de dados" className="flex gap-2">
        {PANELS.map(([id, label]) => (
          <button
            key={id}
            type="button"
            aria-pressed={panel === id}
            onClick={() => setPanel(id)}
            className={`rounded-lg px-3 py-1.5 text-sm ${
              panel === id
                ? "bg-indigo-600 text-white"
                : "bg-slate-800 text-slate-200 hover:bg-slate-700"
            }`}
          >
            {label}
          </button>
        ))}
      </div>
      {panel === "logs" ? (
        <LogsPanel key={base} base={base} onOpenTrace={onOpenTrace} />
      ) : panel === "traces" ? (
        <TracesPanel
          key={base}
          base={base}
          sample={<SampleForm orgId={orgId} projectId={projectId} />}
          onOpenTrace={onOpenTrace}
        />
      ) : (
        <MapPanel key={base} base={base} />
      )}
    </div>
  );
}
