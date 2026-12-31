import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { apiFetch } from "../api/client";
import { useMembers } from "../lib/queries";
import {
  formatChannel,
  getUserTimeZone,
  localInputToISO,
  toLocalInput,
} from "../utils/format";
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
  type Schemas,
} from "./ui";
import { LocalDateTime } from "./ViewState";

type Policy = Schemas["EscalationPolicy"];
type Level = Schemas["EscalationLevel"];
type Target = Schemas["EscalationTarget"];
type Schedule = Schemas["OnCallSchedule"];
type ScheduleRequest = Schemas["OnCallScheduleRequest"];
interface Option {
  id: string;
  label: string;
}

const HOUR = 3_600_000;
const MAX_LEVELS = 10;

const replaceAt = <T,>(list: T[], index: number, value: T) =>
  list.map((x, i) => (i === index ? value : x));
const removeAt = <T,>(list: T[], index: number) =>
  list.filter((_, i) => i !== index);

// usePeople gives the members that can be on call, and the name of anybody.
function usePeople(orgId: string) {
  const members = useMembers(orgId).data?.items ?? [];
  const label = (m: (typeof members)[number]) => m.name || m.email;
  return {
    people: members
      .filter((m) => m.status === "active")
      .map((m) => ({ id: m.userId, label: label(m) })),
    nameOf: (id: string) => {
      const m = members.find((x) => x.userId === id);
      return m ? label(m) : "Utilizador removido";
    },
  };
}

function useSchedules(orgId: string) {
  return useQuery({
    queryKey: ["on-call", orgId],
    queryFn: () =>
      apiFetch<Schemas["OnCallScheduleListResponse"]>(
        `/api/v1/organizations/${orgId}/on-call-schedules`,
      ),
    refetchInterval: 60_000,
  });
}

function Targets({
  targets,
  groups,
  onChange,
}: {
  targets: Target[];
  groups: Record<Target["type"], { title: string; options: Option[] }>;
  onChange: (targets: Target[]) => void;
}) {
  const kinds = Object.keys(groups) as Target["type"][];
  const nameOf = (t: Target) =>
    groups[t.type].options.find((o) => o.id === t.id)?.label ?? "Já não existe";
  return (
    <div className="flex flex-wrap items-center gap-2">
      {targets.map((t, i) => (
        <button
          key={`${t.type}:${t.id}`}
          type="button"
          aria-label={`Retirar ${nameOf(t)}`}
          onClick={() => onChange(removeAt(targets, i))}
          className={smallButton}
        >
          {nameOf(t)} ✕
        </button>
      ))}
      <select
        aria-label="Acrescentar quem avisar"
        value=""
        onChange={(e) => {
          const [type, id] = e.target.value.split(":");
          onChange([...targets, { type: type as Target["type"], id }]);
        }}
        className={inputClass}
      >
        <option value="">Acrescentar…</option>
        {kinds.map((type) => {
          const free = groups[type].options.filter(
            (o) => !targets.some((t) => t.type === type && t.id === o.id),
          );
          return free.length === 0 ? null : (
            <optgroup key={type} label={groups[type].title}>
              {free.map((o) => (
                <option key={o.id} value={`${type}:${o.id}`}>
                  {o.label}
                </option>
              ))}
            </optgroup>
          );
        })}
      </select>
    </div>
  );
}

function PolicyForm({ orgId, saved }: { orgId: string; saved: Policy }) {
  const qc = useQueryClient();
  const feedback = useFeedback();
  const [draft, setDraft] = useState<Policy | null>(null);
  const policy = draft ?? saved;
  const { people } = usePeople(orgId);
  const schedules = useSchedules(orgId).data?.items ?? [];
  const destinationsQ = useQuery({
    queryKey: ["notification-destinations", orgId],
    queryFn: () =>
      apiFetch<Schemas["NotificationDestinationListResponse"]>(
        `/api/v1/organizations/${orgId}/notification-destinations`,
      ),
  });
  const groups = {
    schedule: {
      title: "Turnos",
      options: schedules.map((s) => ({ id: s.id, label: s.name })),
    },
    user: { title: "Pessoas", options: people },
    destination: {
      title: "Integrações",
      options: (destinationsQ.data?.items ?? [])
        // A channel of one project does not get the incidents of the others.
        .filter((d) => d.shared && !d.projectId && d.status === "active")
        .map((d) => ({
          id: d.id,
          label: `${d.name} (${formatChannel(d.channel)})`,
        })),
    },
  };
  const saveMut = useMutation({
    mutationFn: (body: Policy) =>
      apiFetch<Policy>(`/api/v1/organizations/${orgId}/escalation-policy`, {
        method: "PUT",
        body: JSON.stringify(body),
      }),
    onSuccess: (stored) => {
      qc.setQueryData(["escalation-policy", orgId], stored);
      setDraft(null);
      feedback.done("Escalonamento guardado.");
    },
    onError: feedback.failed("Não foi possível guardar o escalonamento."),
  });
  const change = (part: Partial<Policy>) => setDraft({ ...policy, ...part });
  const setLevel = (i: number, part: Partial<Level>) =>
    change({
      levels: replaceAt(policy.levels, i, { ...policy.levels[i], ...part }),
    });
  const complete =
    (!policy.enabled || policy.levels.length > 0) &&
    policy.levels.every(
      (l) =>
        l.targets.length > 0 && l.wait_minutes >= 1 && l.wait_minutes <= 1440,
    );

  return (
    <form
      aria-label="Política de escalonamento"
      onSubmit={(e) => {
        e.preventDefault();
        if (complete && !saveMut.isPending) saveMut.mutate(policy);
      }}
      className="space-y-4"
    >
      <FeedbackBanner feedback={feedback} />
      <div className="flex flex-wrap items-end gap-4">
        <label className="flex items-center gap-2 py-2 text-sm text-slate-200">
          <input
            type="checkbox"
            checked={policy.enabled}
            onChange={(e) => change({ enabled: e.target.checked })}
          />
          Escalonamento ligado
        </label>
        <Field label="A partir da severidade">
          <select
            value={policy.min_severity}
            onChange={(e) =>
              change({ min_severity: e.target.value as Policy["min_severity"] })
            }
            className={inputClass}
          >
            <option value="info">Informação</option>
            <option value="warning">Aviso</option>
            <option value="critical">Crítica</option>
          </select>
        </Field>
        <Field label="Repetições de toda a lista">
          <input
            type="number"
            min={0}
            max={5}
            required
            value={policy.repeat_count}
            onChange={(e) => change({ repeat_count: Number(e.target.value) })}
            className={`w-24 ${inputClass}`}
          />
        </Field>
      </div>
      <ol className="space-y-3">
        {policy.levels.map((l, i) => (
          <li
            key={i}
            aria-label={`Nível ${i + 1}`}
            className="space-y-2 rounded-lg bg-slate-950 p-3"
          >
            <div className="flex flex-wrap items-center justify-between gap-2 text-sm text-white">
              Nível {i + 1}
              <button
                type="button"
                onClick={() => change({ levels: removeAt(policy.levels, i) })}
                className={smallButton}
              >
                Retirar nível {i + 1}
              </button>
            </div>
            <Targets
              targets={l.targets}
              groups={groups}
              onChange={(targets) => setLevel(i, { targets })}
            />
            <Field label="Minutos à espera de resposta">
              <input
                type="number"
                min={1}
                max={1440}
                required
                value={l.wait_minutes}
                onChange={(e) =>
                  setLevel(i, { wait_minutes: Number(e.target.value) })
                }
                className={`w-24 ${inputClass}`}
              />
            </Field>
          </li>
        ))}
      </ol>
      <div className="flex flex-wrap gap-3">
        <button
          type="button"
          disabled={policy.levels.length >= MAX_LEVELS}
          onClick={() =>
            change({
              levels: [...policy.levels, { wait_minutes: 10, targets: [] }],
            })
          }
          className={smallButton}
        >
          Acrescentar nível
        </button>
        <button
          type="submit"
          disabled={draft === null || !complete || saveMut.isPending}
          className={primaryButton}
        >
          Guardar escalonamento
        </button>
      </div>
    </form>
  );
}

function ScheduleForm({
  people,
  nameOf,
  initial,
  pending,
  onSave,
  onCancel,
}: {
  people: Option[];
  nameOf: (id: string) => string;
  initial?: Schedule;
  pending: boolean;
  onSave: (body: ScheduleRequest) => void;
  onCancel: () => void;
}) {
  const [form, setForm] = useState<ScheduleRequest>(() => ({
    name: initial?.name ?? "",
    timezone: initial?.timezone ?? getUserTimeZone(),
    rotation: initial?.rotation ?? "weekly",
    handover_time: initial?.handover_time ?? "09:00",
    start_date: initial?.start_date ?? toLocalInput(new Date()).slice(0, 10),
    participants: initial?.participants ?? [],
  }));
  const set = (part: Partial<ScheduleRequest>) => setForm({ ...form, ...part });
  const ready = form.name.trim() && form.participants.length > 0 && !pending;
  return (
    <form
      aria-label={initial ? `Editar turno ${initial.name}` : "Novo turno"}
      onSubmit={(e) => {
        e.preventDefault();
        if (ready) onSave({ ...form, name: form.name.trim() });
      }}
      className="space-y-3 rounded-lg bg-slate-950 p-3"
    >
      <div className="flex flex-wrap items-end gap-3">
        <Field label="Nome do turno">
          <input
            type="text"
            maxLength={120}
            value={form.name}
            onChange={(e) => set({ name: e.target.value })}
            className={inputClass}
          />
        </Field>
        <Field label="Rotação">
          <select
            value={form.rotation}
            onChange={(e) =>
              set({ rotation: e.target.value as ScheduleRequest["rotation"] })
            }
            className={inputClass}
          >
            <option value="daily">Diária</option>
            <option value="weekly">Semanal</option>
          </select>
        </Field>
        <Field label="Primeiro dia">
          <input
            type="date"
            required
            value={form.start_date}
            onChange={(e) => set({ start_date: e.target.value })}
            className={inputClass}
          />
        </Field>
        <Field label="Hora da passagem">
          <input
            type="time"
            required
            value={form.handover_time}
            onChange={(e) => set({ handover_time: e.target.value })}
            className={inputClass}
          />
        </Field>
        <Field label="Fuso horário">
          <input
            type="text"
            required
            maxLength={64}
            value={form.timezone}
            onChange={(e) => set({ timezone: e.target.value })}
            className={inputClass}
          />
        </Field>
      </div>
      <div className="flex flex-wrap items-center gap-2 text-sm text-slate-200">
        {form.participants.map((id, i) => (
          <button
            key={id}
            type="button"
            aria-label={`Retirar ${nameOf(id)} do turno`}
            onClick={() =>
              set({ participants: removeAt(form.participants, i) })
            }
            className={smallButton}
          >
            {i + 1}. {nameOf(id)} ✕
          </button>
        ))}
        <select
          aria-label="Acrescentar pessoa ao turno"
          value=""
          onChange={(e) =>
            set({ participants: [...form.participants, e.target.value] })
          }
          className={inputClass}
        >
          <option value="">Acrescentar pessoa…</option>
          {people
            .filter((p) => !form.participants.includes(p.id))
            .map((p) => (
              <option key={p.id} value={p.id}>
                {p.label}
              </option>
            ))}
        </select>
      </div>
      <div className="flex gap-3">
        <button type="submit" disabled={!ready} className={primaryButton}>
          Guardar turno
        </button>
        <button type="button" onClick={onCancel} className={smallButton}>
          Cancelar
        </button>
      </div>
    </form>
  );
}

function OverrideForm({
  schedule,
  people,
  pending,
  onSave,
}: {
  schedule: Schedule;
  people: Option[];
  pending: boolean;
  onSave: (body: Schemas["OnCallOverrideRequest"]) => void;
}) {
  const [user, setUser] = useState("");
  const [starts, setStarts] = useState(() => toLocalInput(new Date()));
  const [ends, setEnds] = useState(() =>
    toLocalInput(new Date(Date.now() + 8 * HOUR)),
  );
  const from = localInputToISO(starts);
  const to = localInputToISO(ends);
  const ready = user && from && to && from < to && !pending;
  return (
    <form
      aria-label={`Substituição em ${schedule.name}`}
      onSubmit={(e) => {
        e.preventDefault();
        if (ready) onSave({ user_id: user, starts_at: from, ends_at: to });
      }}
      className="flex flex-wrap items-end gap-3"
    >
      <Field label="Quem substitui">
        <select
          value={user}
          onChange={(e) => setUser(e.target.value)}
          className={inputClass}
        >
          <option value="">Escolhe…</option>
          {people.map((p) => (
            <option key={p.id} value={p.id}>
              {p.label}
            </option>
          ))}
        </select>
      </Field>
      <Field label="De">
        <input
          type="datetime-local"
          value={starts}
          onChange={(e) => setStarts(e.target.value)}
          className={inputClass}
        />
      </Field>
      <Field label="Até">
        <input
          type="datetime-local"
          value={ends}
          onChange={(e) => setEnds(e.target.value)}
          className={inputClass}
        />
      </Field>
      <button type="submit" disabled={!ready} className={smallButton}>
        Substituir
      </button>
    </form>
  );
}

function Schedules({ orgId }: { orgId: string }) {
  const qc = useQueryClient();
  const feedback = useFeedback();
  const listQ = useSchedules(orgId);
  const { people, nameOf } = usePeople(orgId);
  const [editing, setEditing] = useState(""); // a schedule ID, or "new"
  const actMut = useMutation({
    mutationFn: ({
      method,
      path = "",
      body,
    }: {
      method: string;
      path?: string;
      body?: object;
      done: string;
    }) =>
      apiFetch<unknown>(
        `/api/v1/organizations/${orgId}/on-call-schedules${path}`,
        { method, ...(body ? { body: JSON.stringify(body) } : {}) },
      ),
    onSuccess: (_, { done }) => {
      setEditing("");
      feedback.done(done);
      void qc.invalidateQueries({ queryKey: ["on-call", orgId] });
    },
    onError: feedback.failed("Não foi possível guardar o turno."),
  });
  const form = (initial?: Schedule) => (
    <ScheduleForm
      people={people}
      nameOf={nameOf}
      initial={initial}
      pending={actMut.isPending}
      onCancel={() => setEditing("")}
      onSave={(body) =>
        actMut.mutate({
          method: initial ? "PUT" : "POST",
          path: initial ? `/${initial.id}` : "",
          body,
          done: "Turno guardado.",
        })
      }
    />
  );

  return (
    <div className="space-y-3">
      <FeedbackBanner feedback={feedback} />
      <Loaded query={listQ} error="Não foi possível carregar os turnos.">
        {({ items }) =>
          items.length === 0 ? (
            <p className="text-sm text-slate-300">Ainda não há turnos.</p>
          ) : (
            <ul className="space-y-3">
              {items.map((s) => (
                <li
                  key={s.id}
                  aria-label={`Turno ${s.name}`}
                  className="space-y-3 rounded-lg bg-slate-950 p-3 text-sm"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="flex min-w-0 flex-wrap items-center gap-2 break-words text-white">
                      {s.name}
                      {s.on_call_user_id ? (
                        <Badge tone="good">
                          De serviço: {nameOf(s.on_call_user_id)}
                        </Badge>
                      ) : (
                        <Badge tone="bad">Ninguém de serviço</Badge>
                      )}
                    </span>
                    <span className="flex gap-2">
                      <button
                        type="button"
                        onClick={() => setEditing(s.id)}
                        className={smallButton}
                      >
                        Editar
                      </button>
                      <ConfirmButton
                        label="Apagar"
                        confirm="Confirmar: apagar o turno"
                        disabled={actMut.isPending}
                        onConfirm={() =>
                          actMut.mutate({
                            method: "DELETE",
                            path: `/${s.id}`,
                            done: "Turno apagado.",
                          })
                        }
                      />
                    </span>
                  </div>
                  <p className="text-xs text-slate-300">
                    {s.rotation === "daily" ? "Diária" : "Semanal"}, às{" "}
                    {s.handover_time} ({s.timezone}). Ordem:{" "}
                    {s.participants.map(nameOf).join(", ")}. Próxima passagem:{" "}
                    <LocalDateTime iso={s.next_handover_at} />
                  </p>
                  {s.overrides.map((o) => (
                    <div
                      key={o.id}
                      className="flex flex-wrap items-center gap-2 text-xs text-slate-300"
                    >
                      <span>
                        {nameOf(o.user_id)} substitui de{" "}
                        <LocalDateTime iso={o.starts_at} /> até{" "}
                        <LocalDateTime iso={o.ends_at} />
                      </span>
                      <ConfirmButton
                        label="Retirar"
                        confirm="Confirmar: retirar a substituição"
                        disabled={actMut.isPending}
                        onConfirm={() =>
                          actMut.mutate({
                            method: "DELETE",
                            path: `/${s.id}/overrides/${o.id}`,
                            done: "Substituição retirada.",
                          })
                        }
                      />
                    </div>
                  ))}
                  {editing === s.id ? (
                    form(s)
                  ) : (
                    <OverrideForm
                      key={s.overrides.length}
                      schedule={s}
                      people={people}
                      pending={actMut.isPending}
                      onSave={(body) =>
                        actMut.mutate({
                          method: "POST",
                          path: `/${s.id}/overrides`,
                          body,
                          done: "Substituição criada.",
                        })
                      }
                    />
                  )}
                </li>
              ))}
            </ul>
          )
        }
      </Loaded>
      {editing === "new" ? (
        form()
      ) : (
        <button
          type="button"
          onClick={() => setEditing("new")}
          className={smallButton}
        >
          Novo turno
        </button>
      )}
    </div>
  );
}

// Escalation edits who is told while nobody acknowledges an incident (ADR-044).
export function Escalation({ orgId }: { orgId: string }) {
  const policyQ = useQuery({
    queryKey: ["escalation-policy", orgId],
    queryFn: () =>
      apiFetch<Policy>(`/api/v1/organizations/${orgId}/escalation-policy`),
  });
  return (
    <section
      aria-label="Escalonamento e turnos"
      className={`min-w-0 space-y-6 ${cardClass}`}
    >
      <div className="space-y-4">
        <h2 className="font-semibold text-white">Escalonamento</h2>
        <p className="text-xs text-slate-300">
          Avisa o nível seguinte enquanto ninguém reconhecer o incidente. Só
          proprietários e administradores podem alterar.
        </p>
        <Loaded
          query={policyQ}
          error="Não foi possível carregar o escalonamento."
        >
          {(saved) => <PolicyForm key={orgId} orgId={orgId} saved={saved} />}
        </Loaded>
      </div>
      <div className="space-y-4">
        <h2 className="font-semibold text-white">Turnos</h2>
        <Schedules key={orgId} orgId={orgId} />
      </div>
    </section>
  );
}
