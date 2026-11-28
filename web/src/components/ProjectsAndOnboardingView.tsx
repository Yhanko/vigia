import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { apiFetch } from "../api/client";
import { SDK_GUIDES } from "../data/sdkGuides";

export interface ProjectItem {
  id: string;
  publicId: number;
  name: string;
  slug: string;
  platform: string;
}

export function ProjectsAndOnboardingView({
  orgId,
  selectedProjectId,
  onSelectProject,
}: {
  orgId: string;
  selectedProjectId: string;
  onSelectProject: (projectId: string) => void;
}) {
  const qc = useQueryClient();
  const [name, setName] = useState("");
  const [slug, setSlug] = useState("");
  const [platform, setPlatform] = useState("node");
  const [createdDSN, setCreatedDSN] = useState<string>("");

  const projectsQ = useQuery({
    queryKey: ["projects", orgId],
    queryFn: () =>
      apiFetch<{ items: ProjectItem[] }>(
        `/api/v1/organizations/${orgId}/projects`,
      ),
    enabled: Boolean(orgId),
  });

  // "A aguardar o primeiro evento" polling every 5s when a project is selected.
  const firstEventQ = useQuery({
    queryKey: ["first-event-poll", orgId, selectedProjectId],
    queryFn: () =>
      apiFetch<{ items: Array<{ id: string; title: string }> }>(
        `/api/v1/organizations/${orgId}/projects/${selectedProjectId}/issues?limit=1`,
      ),
    enabled: Boolean(orgId && selectedProjectId),
    refetchInterval: 5000,
  });

  const createProjMut = useMutation({
    mutationFn: async () => {
      const proj = await apiFetch<ProjectItem>(
        `/api/v1/organizations/${orgId}/projects`,
        {
          method: "POST",
          body: JSON.stringify({ name, slug, platform }),
        },
      );
      const dsn = await apiFetch<{ dsn?: string }>(
        `/api/v1/organizations/${orgId}/credentials`,
        {
          method: "POST",
          body: JSON.stringify({
            projectId: proj.id,
            kind: "dsn",
            name: "DSN Principal",
          }),
        },
      );
      return { proj, dsn: dsn.dsn ?? "" };
    },
    onSuccess: ({ proj, dsn }) => {
      setName("");
      setSlug("");
      setCreatedDSN(dsn);
      onSelectProject(proj.id);
      void qc.invalidateQueries({ queryKey: ["projects", orgId] });
    },
  });

  const guide = SDK_GUIDES.find((g) => g.id === platform) ?? SDK_GUIDES[0];
  const dsnDisplay =
    createdDSN || "https://<PUBLIC_KEY>@ingest.vigia.ao/<PROJECT_ID>";
  const hasFirstEvent = (firstEventQ.data?.items?.length ?? 0) > 0;

  return (
    <div className="space-y-6">
      <div className="rounded-xl border border-slate-800 bg-slate-900 p-6">
        <h2 className="text-base font-semibold text-white">Criar projecto</h2>
        <div className="mt-4 grid gap-3 sm:grid-cols-4">
          <input
            type="text"
            placeholder="Nome (ex. API Pagamentos)"
            value={name}
            onChange={(e) => {
              setName(e.target.value);
              setSlug(
                e.target.value
                  .toLowerCase()
                  .replace(/[^a-z0-9]+/g, "-")
                  .replace(/(^-|-$)/g, ""),
              );
            }}
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
          />
          <input
            type="text"
            placeholder="slug"
            value={slug}
            onChange={(e) => setSlug(e.target.value)}
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white font-mono"
          />
          <select
            value={platform}
            onChange={(e) => setPlatform(e.target.value)}
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
          >
            {SDK_GUIDES.map((g) => (
              <option key={g.id} value={g.id}>
                {g.label}
              </option>
            ))}
          </select>
          <button
            type="button"
            disabled={!name.trim() || !slug.trim() || createProjMut.isPending}
            onClick={() => createProjMut.mutate()}
            className="rounded-lg bg-indigo-600 px-4 py-2 text-sm font-semibold text-white hover:bg-indigo-500 disabled:opacity-50"
          >
            Criar projecto
          </button>
        </div>
      </div>

      {selectedProjectId && (
        <div
          className={`rounded-xl border p-4 text-sm ${
            hasFirstEvent
              ? "border-emerald-700 bg-emerald-950/50 text-emerald-200"
              : "border-amber-700 bg-amber-950/40 text-amber-200"
          }`}
        >
          {hasFirstEvent
            ? "Primeiro evento recebido com sucesso! Já podes explorar os issues deste projecto."
            : "A aguardar o primeiro evento… envia um erro de teste usando o snippet abaixo (verificação automática a cada 5 s)."}
        </div>
      )}

      <div className="rounded-xl border border-slate-800 bg-slate-900 p-6 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-base font-semibold text-white">
            Guia de instalação SDK ({guide.label})
          </h3>
          <div className="flex flex-wrap gap-1.5">
            {SDK_GUIDES.map((g) => (
              <button
                key={g.id}
                type="button"
                onClick={() => setPlatform(g.id)}
                className={`rounded px-2.5 py-1 text-xs ${
                  platform === g.id
                    ? "bg-indigo-600 text-white"
                    : "bg-slate-800 text-slate-300 hover:bg-slate-700"
                }`}
              >
                {g.label}
              </button>
            ))}
          </div>
        </div>
        <div className="rounded-lg bg-slate-950 p-3 font-mono text-xs text-emerald-300">
          {guide.installCmd}
        </div>
        <pre className="overflow-x-auto rounded-lg bg-slate-950 p-4 font-mono text-xs text-slate-200">
          {guide.snippet(dsnDisplay)}
        </pre>
      </div>

      <div className="grid gap-3 sm:grid-cols-3">
        {(projectsQ.data?.items ?? []).map((p) => (
          <button
            key={p.id}
            type="button"
            onClick={() => onSelectProject(p.id)}
            className={`rounded-xl border p-4 text-left ${
              selectedProjectId === p.id
                ? "border-indigo-500 bg-slate-900"
                : "border-slate-800 bg-slate-900/60"
            }`}
          >
            <div className="font-semibold text-white">{p.name}</div>
            <div className="text-xs text-slate-400 font-mono">
              {p.slug} · {p.platform}
            </div>
          </button>
        ))}
      </div>
    </div>
  );
}
