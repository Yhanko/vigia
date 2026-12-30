import { useState, type ReactNode } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { apiFetch } from "../api/client";
import { localInputToISO, toLocalInput } from "../utils/format";
import { EnvironmentSelect, parseLabels } from "./MetricsView";
import {
  Badge,
  cardClass,
  ConfirmButton,
  FeedbackBanner,
  Field,
  inputClass,
  Loaded,
  primaryButton,
  useFeedback,
  type Schemas,
} from "./ui";
import { LocalDateTime } from "./ViewState";

const HOUR = 3_600_000;

interface Period {
  id: string;
  project_id?: string;
  environment_id?: string;
  starts_at: string;
  ends_at: string;
  cancelled_at?: string;
}

function PeriodList<T extends Period>({
  items,
  empty,
  text,
  cancelLabel,
  pending,
  onCancel,
}: {
  items: T[];
  empty: string;
  text: (item: T) => ReactNode;
  cancelLabel: string;
  pending: boolean;
  onCancel: (id: string) => void;
}) {
  const now = Date.now();
  const current = items.filter(
    (i) => !i.cancelled_at && Date.parse(i.ends_at) > now,
  );
  if (current.length === 0) {
    return <p className="text-sm text-slate-300">{empty}</p>;
  }
  return (
    <ul className="space-y-2">
      {current.map((i) => (
        <li
          key={i.id}
          className="flex flex-wrap items-center justify-between gap-2 rounded-lg bg-slate-950 px-3 py-2 text-sm"
        >
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2 break-words text-white">
              {text(i)}
              {Date.parse(i.starts_at) > now ? (
                <Badge tone="neutral">Agendado</Badge>
              ) : (
                <Badge tone="warning">Activo</Badge>
              )}
            </div>
            <div className="text-xs text-slate-300">
              {i.project_id ? "Um projecto" : "Toda a organização"}
              {i.environment_id ? ", um ambiente" : ""} ·{" "}
              <LocalDateTime iso={i.starts_at} /> até{" "}
              <LocalDateTime iso={i.ends_at} />
            </div>
          </div>
          <ConfirmButton
            label="Cancelar"
            confirm={cancelLabel}
            disabled={pending}
            onConfirm={() => onCancel(i.id)}
          />
        </li>
      ))}
    </ul>
  );
}

function usePeriodForm(projectId: string) {
  const [wholeOrg, setWholeOrg] = useState(!projectId);
  const [environmentId, setEnvironmentId] = useState("");
  const [starts, setStarts] = useState(() => toLocalInput(new Date()));
  const [ends, setEnds] = useState(() =>
    toLocalInput(new Date(Date.now() + HOUR)),
  );
  const all = wholeOrg || !projectId;
  const from = localInputToISO(starts);
  const to = localInputToISO(ends);
  return {
    all,
    setWholeOrg,
    environmentId,
    setEnvironmentId,
    starts,
    setStarts,
    ends,
    setEnds,
    valid: Boolean(from && to && from < to),
    scope: () => ({
      ...(all ? {} : { project_id: projectId }),
      ...(!all && environmentId ? { environment_id: environmentId } : {}),
      starts_at: from,
      ends_at: to,
    }),
  };
}

function PeriodFields({
  orgId,
  projectId,
  form,
}: {
  orgId: string;
  projectId: string;
  form: ReturnType<typeof usePeriodForm>;
}) {
  return (
    <>
      <Field label="Início">
        <input
          type="datetime-local"
          value={form.starts}
          onChange={(e) => form.setStarts(e.target.value)}
          className={inputClass}
        />
      </Field>
      <Field label="Fim">
        <input
          type="datetime-local"
          value={form.ends}
          onChange={(e) => form.setEnds(e.target.value)}
          className={inputClass}
        />
      </Field>
      {projectId && (
        <Field label="Abrangência">
          <select
            value={form.all ? "org" : "project"}
            onChange={(e) => form.setWholeOrg(e.target.value === "org")}
            className={inputClass}
          >
            <option value="project">Projecto seleccionado</option>
            <option value="org">Toda a organização</option>
          </select>
        </Field>
      )}
      {!form.all && (
        <EnvironmentSelect
          orgId={orgId}
          projectId={projectId}
          value={form.environmentId}
          onChange={form.setEnvironmentId}
        />
      )}
    </>
  );
}

function Silences({ orgId, projectId }: { orgId: string; projectId: string }) {
  const qc = useQueryClient();
  const feedback = useFeedback();
  const form = usePeriodForm(projectId);
  const [reason, setReason] = useState("");
  const [labels, setLabels] = useState("");
  const base = `/api/v1/organizations/${orgId}/silences`;
  const listQ = useQuery({
    queryKey: ["silences", orgId],
    queryFn: () => apiFetch<Schemas["SilenceListResponse"]>(base),
  });
  const saved = (text: string) => {
    feedback.done(text);
    void qc.invalidateQueries({ queryKey: ["silences", orgId] });
  };
  const createMut = useMutation({
    mutationFn: () =>
      apiFetch<Schemas["Silence"]>(base, {
        method: "POST",
        body: JSON.stringify({
          ...form.scope(),
          reason: reason.trim(),
          match_labels: parseLabels(labels),
        } satisfies Schemas["CreateSilenceRequest"]),
      }),
    onSuccess: () => {
      setReason("");
      setLabels("");
      saved("Silêncio criado.");
    },
    onError: feedback.failed("Não foi possível criar o silêncio."),
  });
  const cancelMut = useMutation({
    mutationFn: (id: string) =>
      apiFetch<void>(`${base}/${id}`, { method: "DELETE" }),
    onSuccess: () => saved("Silêncio cancelado."),
    onError: feedback.failed("Não foi possível cancelar o silêncio."),
  });
  const ready = Boolean(reason.trim()) && form.valid && !createMut.isPending;

  return (
    <section
      aria-label="Silêncios"
      className={`min-w-0 space-y-4 ${cardClass}`}
    >
      <h2 className="font-semibold text-white">Silêncios</h2>
      <p className="text-xs text-slate-300">
        Um silêncio suspende os avisos. Se o problema continuar quando terminar,
        o aviso é enviado nessa altura.
      </p>
      <FeedbackBanner feedback={feedback} />
      <form
        aria-label="Novo silêncio"
        onSubmit={(e) => {
          e.preventDefault();
          if (ready) createMut.mutate();
        }}
        className="flex flex-wrap items-end gap-3"
      >
        <Field label="Motivo do silêncio">
          <input
            type="text"
            maxLength={512}
            value={reason}
            onChange={(e) => setReason(e.target.value)}
            className={inputClass}
          />
        </Field>
        <PeriodFields orgId={orgId} projectId={projectId} form={form} />
        <Field label="Só com etiquetas (host=web-1)">
          <input
            type="text"
            value={labels}
            onChange={(e) => setLabels(e.target.value)}
            className={inputClass}
          />
        </Field>
        <button type="submit" disabled={!ready} className={primaryButton}>
          Silenciar
        </button>
      </form>
      <Loaded query={listQ} error="Não foi possível carregar os silêncios.">
        {({ items }) => (
          <PeriodList
            items={items}
            empty="Nenhum silêncio activo."
            text={(s) => s.reason}
            cancelLabel="Confirmar: voltar a avisar"
            pending={cancelMut.isPending}
            onCancel={(id) => cancelMut.mutate(id)}
          />
        )}
      </Loaded>
    </section>
  );
}

function Maintenance({
  orgId,
  projectId,
}: {
  orgId: string;
  projectId: string;
}) {
  const qc = useQueryClient();
  const feedback = useFeedback();
  const form = usePeriodForm(projectId);
  const [title, setTitle] = useState("");
  const base = `/api/v1/organizations/${orgId}/maintenance-windows`;
  const listQ = useQuery({
    queryKey: ["maintenance", orgId],
    queryFn: () => apiFetch<Schemas["MaintenanceWindowListResponse"]>(base),
  });
  const saved = (text: string) => {
    feedback.done(text);
    void qc.invalidateQueries({ queryKey: ["maintenance", orgId] });
  };
  const createMut = useMutation({
    mutationFn: () =>
      apiFetch<Schemas["MaintenanceWindow"]>(base, {
        method: "POST",
        body: JSON.stringify({
          ...form.scope(),
          title: title.trim(),
        } satisfies Schemas["CreateMaintenanceWindowRequest"]),
      }),
    onSuccess: () => {
      setTitle("");
      saved("Manutenção agendada.");
    },
    onError: feedback.failed("Não foi possível agendar a manutenção."),
  });
  const cancelMut = useMutation({
    mutationFn: (id: string) =>
      apiFetch<void>(`${base}/${id}`, { method: "DELETE" }),
    onSuccess: () => saved("Manutenção cancelada."),
    onError: feedback.failed("Não foi possível cancelar a manutenção."),
  });
  const ready = Boolean(title.trim()) && form.valid && !createMut.isPending;

  return (
    <section
      aria-label="Janelas de manutenção"
      className={`min-w-0 space-y-4 ${cardClass}`}
    >
      <h2 className="font-semibold text-white">Janelas de manutenção</h2>
      <p className="text-xs text-slate-300">
        Durante a manutenção, as falhas dos monitores e das regras não geram
        avisos.
      </p>
      <FeedbackBanner feedback={feedback} />
      <form
        aria-label="Nova manutenção"
        onSubmit={(e) => {
          e.preventDefault();
          if (ready) createMut.mutate();
        }}
        className="flex flex-wrap items-end gap-3"
      >
        <Field label="Título da manutenção">
          <input
            type="text"
            maxLength={160}
            value={title}
            onChange={(e) => setTitle(e.target.value)}
            className={inputClass}
          />
        </Field>
        <PeriodFields orgId={orgId} projectId={projectId} form={form} />
        <button type="submit" disabled={!ready} className={primaryButton}>
          Agendar
        </button>
      </form>
      <Loaded query={listQ} error="Não foi possível carregar a manutenção.">
        {({ items }) => (
          <PeriodList
            items={items}
            empty="Nenhuma manutenção agendada."
            text={(w) => w.title}
            cancelLabel="Confirmar: cancelar manutenção"
            pending={cancelMut.isPending}
            onCancel={(id) => cancelMut.mutate(id)}
          />
        )}
      </Loaded>
    </section>
  );
}

export function SilencesAndMaintenance(props: {
  orgId: string;
  projectId: string;
}) {
  // A new project starts new forms: the environment belongs to the old one.
  const key = `${props.orgId}/${props.projectId}`;
  return (
    <div className="grid gap-4 lg:grid-cols-2">
      <Silences key={`s${key}`} {...props} />
      <Maintenance key={`m${key}`} {...props} />
    </div>
  );
}
