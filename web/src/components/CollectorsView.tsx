import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { apiFetch } from "../api/client";
import { EnvironmentSelect } from "./MetricsView";
import {
  Badge,
  cardClass,
  ConfirmButton,
  FeedbackBanner,
  Field,
  inputClass,
  Loaded,
  primaryButton,
  smallButton,
  useFeedback,
  type Feedback,
  type Schemas,
} from "./ui";
import { EmptyState, LocalDateTime } from "./ViewState";

type Collector = Schemas["Collector"];
type HTTPConfig = Schemas["CollectorHTTPConfig"];
type DBConfig = Schemas["CollectorDatabaseConfig"];

const INTERVALS: ReadonlyArray<readonly [number, string]> = [
  [60, "1 minuto"],
  [300, "5 minutos"],
  [900, "15 minutos"],
  [3600, "1 hora"],
  [86400, "1 dia"],
];

// parsePairs reads one "campo = origem" per line.
export function parsePairs(text: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const line of text.split("\n")) {
    const i = line.indexOf("=");
    const key = line.slice(0, i).trim();
    const value = line.slice(i + 1).trim();
    if (i > 0 && key && value) out[key] = value;
  }
  return out;
}

const pairsText = (pairs: unknown): string =>
  Object.entries((pairs ?? {}) as Record<string, string>)
    .map(([k, v]) => `${k} = ${v}`)
    .join("\n");

function CollectorForm({
  orgId,
  projectId,
  collector,
  feedback,
  onSaved,
}: {
  orgId: string;
  projectId: string;
  collector?: Collector;
  feedback: Feedback;
  onSaved: (text: string) => void;
}) {
  const [name, setName] = useState(collector?.name ?? "");
  const [kind, setKind] = useState<Collector["kind"]>(
    collector?.kind ?? "http_get_json",
  );
  const [output, setOutput] = useState<Collector["output_kind"]>(
    collector?.output_kind ?? "events",
  );
  const [environmentId, setEnvironmentId] = useState("");
  const [interval, setInterval] = useState(collector?.interval_seconds ?? 300);
  // Only the fields shown are changed; the others go back as they came.
  const [config, setConfig] = useState<Record<string, unknown>>(
    collector
      ? {
          ...collector.config,
          ...(Array.isArray(collector.config.columns)
            ? { columns: collector.config.columns.join(", ") }
            : {}),
        }
      : {},
  );
  const [mapping, setMapping] = useState(
    pairsText(
      kind === "db_readonly"
        ? collector?.config.column_mapping
        : collector?.config.mapping,
    ),
  );
  const [headerName, setHeaderName] =
    useState<NonNullable<Schemas["CollectorCredentials"]["header_name"]>>(
      "Authorization",
    );
  const [secret, setSecret] = useState("");

  const text = (key: string, label: string, placeholder?: string) => (
    <Field key={key} label={label}>
      <input
        type="text"
        value={String(config[key] ?? "")}
        placeholder={placeholder}
        onChange={(e) => setConfig({ ...config, [key]: e.target.value })}
        className={inputClass}
      />
    </Field>
  );
  const db = kind === "db_readonly";
  const buildConfig = (): Schemas["CollectorConfig"] => {
    if (db) {
      return {
        ...config,
        engine: "postgres",
        schema: config.schema || "public",
        port: Number(config.port ?? 5432),
        columns: String(config.columns ?? "")
          .split(",")
          .map((c) => c.trim())
          .filter(Boolean),
        column_mapping: parsePairs(mapping),
      } as unknown as DBConfig;
    }
    return { ...config, mapping: parsePairs(mapping) } as unknown as HTTPConfig;
  };
  const credentials = (): Schemas["CollectorCredentials"] | undefined =>
    !secret
      ? undefined
      : db
        ? { db_pass: secret }
        : { auth_header: secret, header_name: headerName };

  const saveMut = useMutation({
    mutationFn: () => {
      const common = {
        name: name.trim(),
        interval_seconds: interval,
        config: buildConfig(),
        ...(secret ? { credentials: credentials() } : {}),
      };
      return collector
        ? apiFetch<Collector>(
            `/api/v1/organizations/${orgId}/collectors/${collector.id}`,
            {
              method: "PATCH",
              body: JSON.stringify(
                common satisfies Schemas["UpdateCollectorRequest"],
              ),
            },
          )
        : apiFetch<Collector>(
            `/api/v1/organizations/${orgId}/projects/${projectId}/collectors`,
            {
              method: "POST",
              body: JSON.stringify({
                ...common,
                kind,
                output_kind: output,
                timeout_seconds: 10,
                ...(environmentId ? { environment_id: environmentId } : {}),
              } satisfies Schemas["CreateCollectorRequest"]),
            },
          );
    },
    onSuccess: (c) => {
      setSecret("");
      onSaved(`Coletor ${c.name} guardado.`);
    },
    onError: feedback.failed(
      "Não foi possível guardar o coletor. Confirma os campos.",
    ),
  });

  return (
    <form
      aria-label={collector ? "Alterar coletor" : "Novo coletor"}
      onSubmit={(e) => {
        e.preventDefault();
        if (name.trim() && !saveMut.isPending) saveMut.mutate();
      }}
      className={`space-y-4 ${cardClass}`}
    >
      <div className="flex flex-wrap items-end gap-3">
        <Field label="Nome">
          <input
            type="text"
            maxLength={120}
            value={name}
            onChange={(e) => setName(e.target.value)}
            className={inputClass}
          />
        </Field>
        {!collector && (
          <>
            <Field label="Origem">
              <select
                value={kind}
                onChange={(e) => {
                  setKind(e.target.value as typeof kind);
                  setConfig({});
                  setMapping("");
                  setSecret("");
                }}
                className={inputClass}
              >
                <option value="http_get_json">API HTTP (JSON)</option>
                <option value="db_readonly">PostgreSQL (só leitura)</option>
              </select>
            </Field>
            <Field label="Guardar como">
              <select
                value={output}
                onChange={(e) => setOutput(e.target.value as typeof output)}
                className={inputClass}
              >
                <option value="events">Eventos</option>
                <option value="metrics">Métricas</option>
              </select>
            </Field>
            <EnvironmentSelect
              orgId={orgId}
              projectId={projectId}
              value={environmentId}
              onChange={setEnvironmentId}
            />
          </>
        )}
        <Field label="De quanto em quanto tempo">
          <select
            value={interval}
            onChange={(e) => setInterval(Number(e.target.value))}
            className={inputClass}
          >
            {!INTERVALS.some(([s]) => s === interval) && (
              <option value={interval}>{interval} segundos</option>
            )}
            {INTERVALS.map(([s, label]) => (
              <option key={s} value={s}>
                {label}
              </option>
            ))}
          </select>
        </Field>
      </div>
      <div className="flex flex-wrap items-end gap-3">
        {db ? (
          <>
            {text("host", "Servidor", "db.exemplo.ao")}
            <Field label="Porta">
              <input
                type="number"
                min={1024}
                max={65535}
                value={Number(config.port ?? 5432)}
                onChange={(e) =>
                  setConfig({ ...config, port: Number(e.target.value) })
                }
                className={`w-24 ${inputClass}`}
              />
            </Field>
            {text("database", "Base de dados")}
            {text("username", "Utilizador só de leitura")}
            {text("schema", "Esquema", "public")}
            {text("view", "Vista ou tabela")}
            {text("columns", "Colunas (separadas por vírgula)")}
            {text("cursor_column", "Coluna de ordem", "updated_at")}
            {text("tiebreaker_column", "Coluna única", "id")}
          </>
        ) : (
          <>
            {text("url", "Endereço", "https://api.exemplo.ao/eventos")}
            {text("items_path", "Lista de itens", "$.items[*]")}
            {text("cursor_field", "Campo de ordem", "$.updated_at")}
            {text("tiebreaker_field", "Campo único", "$.id")}
            {text("cursor_query_param", "Parâmetro de continuação", "since")}
          </>
        )}
        <label className="flex items-center gap-2 text-xs text-slate-300">
          <input
            type="checkbox"
            checked={Boolean(config.cursor_is_temporal)}
            onChange={(e) =>
              setConfig({ ...config, cursor_is_temporal: e.target.checked })
            }
          />
          A ordem é uma data
        </label>
      </div>
      <Field
        label={
          output === "metrics"
            ? "Correspondência, uma por linha (name, value)"
            : "Correspondência, uma por linha (title, severity, event_type)"
        }
      >
        <textarea
          rows={3}
          value={mapping}
          onChange={(e) => setMapping(e.target.value)}
          placeholder={db ? "title = descricao" : "title = $.descricao"}
          className={`font-mono ${inputClass}`}
        />
      </Field>
      {db && (
        <details className="text-sm text-slate-200">
          <summary className="cursor-pointer">Certificado próprio</summary>
          <textarea
            aria-label="Certificado da autoridade (PEM)"
            rows={3}
            value={String(config.custom_ca_pem ?? "")}
            onChange={(e) =>
              setConfig({ ...config, custom_ca_pem: e.target.value })
            }
            className={`mt-2 w-full font-mono ${inputClass}`}
          />
        </details>
      )}
      <div className="flex flex-wrap items-end gap-3">
        {!db && (
          <Field label="Cabeçalho de autenticação">
            <select
              value={headerName}
              onChange={(e) =>
                setHeaderName(e.target.value as typeof headerName)
              }
              className={inputClass}
            >
              <option>Authorization</option>
              <option>X-API-Key</option>
            </select>
          </Field>
        )}
        <Field
          label={`${db ? "Palavra-passe da base de dados" : "Valor do cabeçalho (opcional)"}${collector?.has_credentials ? " — vazio mantém o actual" : ""}`}
        >
          <input
            type="password"
            autoComplete="off"
            value={secret}
            onChange={(e) => setSecret(e.target.value)}
            className={inputClass}
          />
        </Field>
        <button
          type="submit"
          disabled={!name.trim() || saveMut.isPending}
          className={primaryButton}
        >
          {collector ? "Guardar coletor" : "Criar coletor"}
        </button>
      </div>
    </form>
  );
}

export function CollectorsView({
  orgId,
  projectId,
}: {
  orgId: string;
  projectId: string;
}) {
  const qc = useQueryClient();
  const feedback = useFeedback();
  const [editing, setEditing] = useState("");
  const [formKey, setFormKey] = useState(0);
  const one = (id: string) => `/api/v1/organizations/${orgId}/collectors/${id}`;
  const listQ = useQuery({
    queryKey: ["collectors", orgId, projectId],
    queryFn: () =>
      apiFetch<Schemas["CollectorListResponse"]>(
        `/api/v1/organizations/${orgId}/projects/${projectId}/collectors`,
      ),
    enabled: Boolean(orgId && projectId),
    refetchInterval: 60_000,
  });
  const saved = (text: string) => {
    feedback.done(text);
    void qc.invalidateQueries({ queryKey: ["collectors", orgId] });
  };
  const toggleMut = useMutation({
    mutationFn: (c: Collector) =>
      apiFetch<Collector>(one(c.id), {
        method: "PATCH",
        body: JSON.stringify({
          enabled: !c.enabled,
        } satisfies Schemas["UpdateCollectorRequest"]),
      }),
    onSuccess: (c) => saved(`${c.name} ${c.enabled ? "ligado" : "desligado"}.`),
    onError: feedback.failed("Não foi possível alterar o coletor."),
  });
  const testMut = useMutation({
    mutationFn: (id: string) =>
      apiFetch<Schemas["CollectorPreviewResponse"]>(`${one(id)}/test`, {
        method: "POST",
      }),
    onSuccess: (r) =>
      feedback.done(
        r.preview.length > 0
          ? "A origem respondeu. Nada foi guardado."
          : "A origem respondeu, sem itens novos.",
      ),
    onError: feedback.failed("O teste falhou."),
  });
  const runMut = useMutation({
    mutationFn: (id: string) =>
      apiFetch<Schemas["CollectorRunResponse"]>(`${one(id)}/run`, {
        method: "POST",
      }),
    onSuccess: () => saved("Recolha pedida."),
    onError: feedback.failed("Não foi possível pedir a recolha."),
  });
  const deleteMut = useMutation({
    mutationFn: (id: string) => apiFetch<void>(one(id), { method: "DELETE" }),
    onSuccess: () => saved("Coletor apagado."),
    onError: feedback.failed("Não foi possível apagar o coletor."),
  });

  if (!projectId) {
    return (
      <EmptyState message='Selecciona um projecto em "Projectos e SDK" para ver os coletores.' />
    );
  }
  return (
    <div className="space-y-4">
      <p className="text-sm text-slate-300">
        Um coletor vai buscar dados a uma API ou a uma base de dados tua. As
        credenciais são cifradas e nunca voltam a ser mostradas.
      </p>
      <FeedbackBanner feedback={feedback} />
      <CollectorForm
        key={`${projectId}/${formKey}`}
        orgId={orgId}
        projectId={projectId}
        feedback={feedback}
        onSaved={(text) => {
          setFormKey(formKey + 1);
          saved(text);
        }}
      />
      <Loaded query={listQ} error="Não foi possível carregar os coletores.">
        {({ items }) =>
          items.length === 0 ? (
            <EmptyState message="Este projecto ainda não tem coletores." />
          ) : (
            <ul className="space-y-2">
              {items.map((c) => (
                <li key={c.id} className={`space-y-3 ${cardClass}`}>
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2 font-medium text-white">
                        {c.name}
                        {!c.enabled ? (
                          <Badge tone="neutral">Desligado</Badge>
                        ) : c.consecutive_failures > 0 ? (
                          <Badge tone="bad">
                            {c.consecutive_failures}{" "}
                            {c.consecutive_failures === 1 ? "falha" : "falhas"}
                          </Badge>
                        ) : c.last_run_at ? (
                          <Badge tone="good">A recolher</Badge>
                        ) : (
                          <Badge tone="neutral">Por correr</Badge>
                        )}
                      </div>
                      <p className="text-xs text-slate-300">
                        {c.kind === "db_readonly" ? "PostgreSQL" : "API HTTP"} ·{" "}
                        {c.output_kind === "metrics" ? "métricas" : "eventos"}
                        {c.last_run_at && (
                          <>
                            {" · última recolha "}
                            <LocalDateTime iso={c.last_run_at} />
                          </>
                        )}
                        {c.last_error_code &&
                          ` · último erro: ${c.last_error_code}`}
                      </p>
                    </div>
                    <div className="flex flex-wrap gap-2">
                      <button
                        type="button"
                        disabled={testMut.isPending}
                        onClick={() => testMut.mutate(c.id)}
                        className={smallButton}
                      >
                        Testar
                      </button>
                      <button
                        type="button"
                        disabled={!c.enabled || runMut.isPending}
                        onClick={() => runMut.mutate(c.id)}
                        className={smallButton}
                      >
                        Recolher agora
                      </button>
                      <button
                        type="button"
                        aria-expanded={editing === c.id}
                        onClick={() => setEditing(editing === c.id ? "" : c.id)}
                        className={smallButton}
                      >
                        Alterar
                      </button>
                      <button
                        type="button"
                        disabled={toggleMut.isPending}
                        onClick={() => toggleMut.mutate(c)}
                        className={smallButton}
                      >
                        {c.enabled ? "Desligar" : "Ligar"}
                      </button>
                      <ConfirmButton
                        label="Apagar"
                        confirm="Confirmar: apagar coletor"
                        disabled={deleteMut.isPending}
                        onConfirm={() => deleteMut.mutate(c.id)}
                      />
                    </div>
                  </div>
                  {testMut.data && testMut.variables === c.id && (
                    <pre
                      aria-label="Amostra"
                      className="max-h-64 overflow-auto rounded bg-slate-950 p-3 text-xs text-slate-200"
                    >
                      {JSON.stringify(testMut.data.preview, null, 2)}
                    </pre>
                  )}
                  {editing === c.id && (
                    <CollectorForm
                      orgId={orgId}
                      projectId={projectId}
                      collector={c}
                      feedback={feedback}
                      onSaved={(text) => {
                        setEditing("");
                        saved(text);
                      }}
                    />
                  )}
                </li>
              ))}
            </ul>
          )
        }
      </Loaded>
    </div>
  );
}
