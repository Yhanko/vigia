import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { apiFetch, APIError } from "../api/client";
import { EmptyState, ErrorState, LoadingState } from "./ViewState";
import { formatCredentialKind, formatDateTime } from "../utils/format";

export function CredentialsView({
  orgId,
  projectId,
}: {
  orgId: string;
  projectId: string;
}) {
  const qc = useQueryClient();
  const [name, setName] = useState("");
  const [kind, setKind] = useState<"dsn" | "ingest" | "client">("dsn");
  const [scopes, setScopes] = useState("sourcemaps:write");
  const [oneTimeSecret, setOneTimeSecret] = useState<string | null>(null);
  const [errMsg, setErrMsg] = useState<string | null>(null);

  const credsQ = useQuery({
    queryKey: ["credentials", orgId, projectId],
    queryFn: () =>
      apiFetch<{
        items: Array<{
          id: string;
          name: string;
          kind: string;
          prefix: string;
          dsn?: string;
          scopes?: string[];
          revokedAt?: string | null;
          createdAt: string;
        }>;
      }>(`/api/v1/organizations/${orgId}/projects/${projectId}/credentials`),
    enabled: Boolean(orgId && projectId),
  });

  const createMut = useMutation({
    mutationFn: () =>
      apiFetch<{ secret?: string; dsn?: string }>(
        `/api/v1/organizations/${orgId}/projects/${projectId}/credentials`,
        {
          method: "POST",
          body: JSON.stringify({
            name,
            kind,
            scopes:
              kind === "client"
                ? scopes
                    .split(",")
                    .map((s) => s.trim())
                    .filter(Boolean)
                : [],
          }),
        },
      ),
    onSuccess: (res) => {
      setName("");
      setErrMsg(null);
      setOneTimeSecret(res.secret || res.dsn || null);
      void qc.invalidateQueries({
        queryKey: ["credentials", orgId, projectId],
      });
    },
    onError: (err) => {
      setErrMsg(
        err instanceof APIError
          ? err.message
          : "Erro ao criar credencial (pode exigir re-autenticação recente).",
      );
    },
  });

  const rotateMut = useMutation({
    mutationFn: (credId: string) =>
      apiFetch<{ secret?: string; dsn?: string }>(
        `/api/v1/organizations/${orgId}/credentials/${credId}/rotate`,
        { method: "POST" },
      ),
    onSuccess: (res) => {
      setErrMsg(null);
      setOneTimeSecret(res.secret || res.dsn || null);
      void qc.invalidateQueries({
        queryKey: ["credentials", orgId, projectId],
      });
    },
    onError: (err) => {
      setErrMsg(
        err instanceof APIError ? err.message : "Erro ao rodar credencial.",
      );
    },
  });

  const revokeMut = useMutation({
    mutationFn: (credId: string) =>
      apiFetch(`/api/v1/organizations/${orgId}/credentials/${credId}`, {
        method: "DELETE",
      }),
    onSuccess: () => {
      setErrMsg(null);
      void qc.invalidateQueries({
        queryKey: ["credentials", orgId, projectId],
      });
    },
    onError: (err) => {
      setErrMsg(
        err instanceof APIError ? err.message : "Erro ao revogar credencial.",
      );
    },
  });

  if (!projectId) {
    return (
      <EmptyState message='Selecciona um projecto em "Projectos e SDK" para gerir chaves DSN, chaves de ingestão e tokens CLI.' />
    );
  }

  const credentials = credsQ.data?.items ?? [];

  return (
    <div className="space-y-6">
      {errMsg && <ErrorState message={errMsg} />}

      {oneTimeSecret && (
        <div
          role="status"
          aria-live="polite"
          className="rounded-xl border border-amber-600 bg-amber-950/40 p-4 space-y-2"
        >
          <div className="text-sm font-semibold text-amber-100">
            Segredo mostrado apenas uma vez — copia e guarda agora
          </div>
          <pre className="overflow-x-auto rounded bg-slate-950 p-3 font-mono text-xs text-amber-100">
            {oneTimeSecret}
          </pre>
          <button
            type="button"
            onClick={() => setOneTimeSecret(null)}
            className="rounded bg-amber-800 px-3 py-1 text-xs font-medium text-white hover:bg-amber-700"
          >
            Já guardei, ocultar
          </button>
        </div>
      )}

      <section className="rounded-xl border border-slate-800 bg-slate-900 p-6 space-y-4">
        <h2 className="text-base font-semibold text-white">Nova Credencial</h2>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            if (name.trim() && !createMut.isPending) {
              createMut.mutate();
            }
          }}
          className="flex flex-wrap gap-3"
        >
          <input
            type="text"
            aria-label="Nome da credencial"
            placeholder="Ex.: CI Source Maps"
            value={name}
            onChange={(e) => setName(e.target.value)}
            className="flex-1 min-w-48 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
          />
          <select
            aria-label="Tipo de credencial"
            value={kind}
            onChange={(e) =>
              setKind(e.target.value as "dsn" | "ingest" | "client")
            }
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
          >
            <option value="dsn">DSN (SDKs Sentry)</option>
            <option value="ingest">Chave de ingestão (vg_ing_)</option>
            <option value="client">Token CLI / Cliente (vg_cli_)</option>
          </select>
          {kind === "client" && (
            <input
              type="text"
              aria-label="Âmbitos (scopes) do token CLI"
              placeholder="sourcemaps:write"
              value={scopes}
              onChange={(e) => setScopes(e.target.value)}
              className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
            />
          )}
          <button
            type="submit"
            disabled={!name.trim() || createMut.isPending}
            className="rounded-lg bg-indigo-600 px-4 py-2 text-sm font-semibold text-white hover:bg-indigo-500 disabled:opacity-50"
          >
            {createMut.isPending ? "A criar…" : "Criar credencial"}
          </button>
        </form>
      </section>

      <section className="rounded-xl border border-slate-800 bg-slate-900 p-6 space-y-3">
        <h2 className="text-base font-semibold text-white">
          Credenciais do Projecto
        </h2>
        {credsQ.isLoading ? (
          <LoadingState message="A carregar credenciais…" />
        ) : credsQ.isError ? (
          <ErrorState
            message={
              credsQ.error instanceof APIError
                ? credsQ.error.message
                : "Não foi possível carregar as credenciais."
            }
            onRetry={() => void credsQ.refetch()}
          />
        ) : credentials.length === 0 ? (
          <p className="text-sm text-slate-300">
            Ainda não existem credenciais criadas para este projecto.
          </p>
        ) : (
          credentials.map((c) => (
            <div
              key={c.id}
              className="flex flex-wrap items-center justify-between gap-3 rounded-lg bg-slate-950 p-4 text-sm"
            >
              <div>
                <div className="font-medium text-white">
                  {c.name}{" "}
                  <span className="ml-1 rounded bg-slate-800 px-2 py-0.5 text-xs text-slate-200">
                    {formatCredentialKind(c.kind)}
                  </span>
                </div>
                <div className="mt-1 font-mono text-xs text-slate-300">
                  prefixo: {c.prefix}
                  {c.dsn ? ` · ${c.dsn}` : ""}
                </div>
                <div className="mt-1 text-xs text-slate-400">
                  Criada em{" "}
                  <time dateTime={c.createdAt} title={c.createdAt}>
                    {formatDateTime(c.createdAt)}
                  </time>
                </div>
              </div>
              <div className="flex items-center gap-2">
                {!c.revokedAt ? (
                  <>
                    <button
                      type="button"
                      disabled={rotateMut.isPending || revokeMut.isPending}
                      onClick={() => rotateMut.mutate(c.id)}
                      className="rounded border border-slate-700 px-3 py-1 text-xs text-slate-200 hover:bg-slate-800 disabled:opacity-50"
                    >
                      Rodar
                    </button>
                    <button
                      type="button"
                      disabled={rotateMut.isPending || revokeMut.isPending}
                      onClick={() => revokeMut.mutate(c.id)}
                      className="rounded border border-rose-800 px-3 py-1 text-xs text-rose-200 hover:bg-rose-950 disabled:opacity-50"
                    >
                      Revogar
                    </button>
                  </>
                ) : (
                  <span className="text-xs text-rose-300">Revogada</span>
                )}
              </div>
            </div>
          ))
        )}
      </section>
    </div>
  );
}
