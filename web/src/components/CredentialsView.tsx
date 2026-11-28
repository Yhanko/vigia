import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { apiFetch, APIError } from "../api/client";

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
      <div className="rounded-xl border border-slate-800 bg-slate-900 p-6 text-sm text-slate-400">
        Seleccione um projecto em &ldquo;Projectos &amp; SDK&rdquo; para gerir
        chaves DSN, chaves de ingestão e tokens CLI.
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {errMsg && (
        <div
          role="alert"
          className="rounded-lg border border-rose-700 bg-rose-950/60 p-3 text-sm text-rose-200"
        >
          {errMsg}
        </div>
      )}

      {oneTimeSecret && (
        <div className="rounded-xl border border-amber-600 bg-amber-950/40 p-4 space-y-2">
          <div className="text-sm font-semibold text-amber-200">
            Segredo mostrado apenas uma vez — copie e guarde agora
          </div>
          <pre className="overflow-x-auto rounded bg-slate-950 p-3 font-mono text-xs text-amber-100">
            {oneTimeSecret}
          </pre>
          <button
            type="button"
            onClick={() => setOneTimeSecret(null)}
            className="rounded bg-amber-800 px-3 py-1 text-xs text-white hover:bg-amber-700"
          >
            Já guardei, ocultar
          </button>
        </div>
      )}

      <section className="rounded-xl border border-slate-800 bg-slate-900 p-6 space-y-4">
        <h2 className="text-base font-semibold text-white">Nova Credencial</h2>
        <div className="flex flex-wrap gap-3">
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
            <option value="ingest">Ingest Key (vg_ing_)</option>
            <option value="client">Client / CLI Token (vg_cli_)</option>
          </select>
          {kind === "client" && (
            <input
              type="text"
              aria-label="Scopes do token CLI"
              placeholder="sourcemaps:write"
              value={scopes}
              onChange={(e) => setScopes(e.target.value)}
              className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
            />
          )}
          <button
            type="button"
            disabled={!name.trim() || createMut.isPending}
            onClick={() => createMut.mutate()}
            className="rounded-lg bg-indigo-600 px-4 py-2 text-sm font-semibold text-white hover:bg-indigo-500 disabled:opacity-50"
          >
            Criar credencial
          </button>
        </div>
      </section>

      <section className="rounded-xl border border-slate-800 bg-slate-900 p-6 space-y-3">
        <h2 className="text-base font-semibold text-white">
          Credenciais do Projecto
        </h2>
        {(credsQ.data?.items ?? []).map((c) => (
          <div
            key={c.id}
            className="flex flex-wrap items-center justify-between gap-3 rounded-lg bg-slate-950 p-4 text-sm"
          >
            <div>
              <div className="font-medium text-white">
                {c.name}{" "}
                <span className="ml-1 rounded bg-slate-800 px-2 py-0.5 text-xs text-slate-300">
                  {c.kind}
                </span>
              </div>
              <div className="mt-1 font-mono text-xs text-slate-400">
                prefixo: {c.prefix}
                {c.dsn ? ` · ${c.dsn}` : ""}
              </div>
            </div>
            <div className="flex items-center gap-2">
              {!c.revokedAt ? (
                <>
                  <button
                    type="button"
                    onClick={() => rotateMut.mutate(c.id)}
                    className="rounded border border-slate-700 px-3 py-1 text-xs text-slate-200 hover:bg-slate-800"
                  >
                    Rodar
                  </button>
                  <button
                    type="button"
                    onClick={() => revokeMut.mutate(c.id)}
                    className="rounded border border-rose-800 px-3 py-1 text-xs text-rose-300 hover:bg-rose-950"
                  >
                    Revogar
                  </button>
                </>
              ) : (
                <span className="text-xs text-rose-400">Revogada</span>
              )}
            </div>
          </div>
        ))}
      </section>
    </div>
  );
}
