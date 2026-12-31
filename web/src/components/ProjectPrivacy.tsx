import { useState } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { apiFetch, getErrorMessage } from "../api/client";
import { ErrorState, StatusBanner } from "./ViewState";
import { cardClass, primaryButton, type Schemas } from "./ui";

type Privacy = Schemas["ProjectPrivacy"];

function Choice({
  label,
  hint,
  checked,
  onChange,
}: {
  label: string;
  hint: string;
  checked: boolean;
  onChange: (checked: boolean) => void;
}) {
  return (
    <label className="flex items-start gap-3 text-sm text-slate-200">
      <input
        type="checkbox"
        checked={checked}
        onChange={(e) => onChange(e.target.checked)}
        className="mt-1"
      />
      <span>
        {label}
        <span className="block text-xs text-slate-400">{hint}</span>
      </span>
    </label>
  );
}

// ProjectPrivacy edits what a project keeps from its events (CTO #44).
export function ProjectPrivacy({
  orgId,
  project,
}: {
  orgId: string;
  project: Schemas["ProjectResponse"];
}) {
  const qc = useQueryClient();
  const [draft, setDraft] = useState<Privacy | null>(null);
  const shown = draft ?? project.privacy;
  const filters = shown.inboundFilters;
  const saveMut = useMutation({
    mutationFn: (body: Privacy) =>
      apiFetch<Schemas["ProjectResponse"]>(
        `/api/v1/organizations/${orgId}/projects/${project.id}/privacy`,
        { method: "PUT", body: JSON.stringify(body) },
      ),
    onSuccess: async () => {
      await qc.invalidateQueries({ queryKey: ["projects", orgId] });
      setDraft(null);
    },
  });
  const setFilter = (change: Partial<Privacy["inboundFilters"]>) =>
    setDraft({ ...shown, inboundFilters: { ...filters, ...change } });

  return (
    <section aria-label="Privacidade e filtros" className={cardClass}>
      <h3 className="text-base font-semibold text-white">
        Privacidade e filtros de {project.name}
      </h3>
      <p className="mt-1 text-xs text-slate-400">
        Só proprietários e administradores podem alterar. Aplica-se aos eventos
        que chegarem a partir de agora; os guardados não mudam.
      </p>
      <form
        className="mt-4 space-y-3"
        onSubmit={(e) => {
          e.preventDefault();
          saveMut.mutate(shown);
        }}
      >
        <Choice
          label="Guardar o corpo dos pedidos HTTP"
          hint="Pode ter dados pessoais. As passwords e os tokens reconhecidos são sempre removidos."
          checked={shown.allowRequestBody}
          onChange={(v) => setDraft({ ...shown, allowRequestBody: v })}
        />
        <Choice
          label="Guardar o endereço IP completo do utilizador"
          hint="Desligado, guarda-se só a rede (por exemplo 203.0.113.0/24)."
          checked={shown.allowUserIp}
          onChange={(v) => setDraft({ ...shown, allowUserIp: v })}
        />
        <Choice
          label="Ignorar erros de extensões do browser"
          hint="Os eventos ignorados não contam na quota."
          checked={filters.browserExtensions}
          onChange={(v) => setFilter({ browserExtensions: v })}
        />
        <Choice
          label="Ignorar erros de localhost"
          hint="Para não misturar o desenvolvimento com a produção."
          checked={filters.localhost}
          onChange={(v) => setFilter({ localhost: v })}
        />
        <Choice
          label="Ignorar erros causados por robôs"
          hint="Motores de busca e outros programas que percorrem o site."
          checked={filters.crawlers}
          onChange={(v) => setFilter({ crawlers: v })}
        />
        {saveMut.isError && (
          <ErrorState
            message={getErrorMessage(
              saveMut.error,
              "Não foi possível guardar a privacidade.",
            )}
          />
        )}
        {saveMut.isSuccess && draft === null && (
          <StatusBanner message="Privacidade guardada. Já está em vigor." />
        )}
        <button
          type="submit"
          disabled={draft === null || saveMut.isPending}
          className={primaryButton}
        >
          Guardar privacidade
        </button>
      </form>
    </section>
  );
}
