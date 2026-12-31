import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { apiFetch } from "../api/client";
import { useIncidents, useMembers } from "../lib/queries";
import {
  formatEscalation,
  formatIncidentEvent,
  formatIncidentSource,
  formatIncidentStatus,
  formatSeverity,
} from "../utils/format";
import { Escalation } from "./Escalation";
import { SilencesAndMaintenance } from "./SilencesAndMaintenance";
import {
  Badge,
  cardClass,
  FeedbackBanner,
  Field,
  inputClass,
  Loaded,
  primaryButton,
  severityTone,
  smallButton,
  useFeedback,
  type Schemas,
} from "./ui";
import { EmptyState, LocalDateTime } from "./ViewState";

type Incident = Schemas["Incident"];

export function IncidentBadges({ incident }: { incident: Incident }) {
  return (
    <>
      <Badge tone={severityTone(incident.severity)}>
        {formatSeverity(incident.severity)}
      </Badge>
      <Badge
        tone={
          incident.status === "open"
            ? "bad"
            : incident.status === "acknowledged"
              ? "warning"
              : "good"
        }
      >
        {formatIncidentStatus(incident.status)}
      </Badge>
    </>
  );
}

function IncidentDetail({
  orgId,
  incidentId,
  onOpenIssue,
}: {
  orgId: string;
  incidentId: string;
  onOpenIssue: (issueId: string) => void;
}) {
  const qc = useQueryClient();
  const feedback = useFeedback();
  const [note, setNote] = useState("");
  const [issueId, setIssueId] = useState("");
  const base = `/api/v1/organizations/${orgId}/incidents/${incidentId}`;

  const incidentQ = useQuery({
    queryKey: ["incident", orgId, incidentId],
    queryFn: () => apiFetch<Incident>(base),
    refetchInterval: 60_000,
  });
  const eventsQ = useQuery({
    queryKey: ["incident", orgId, incidentId, "events"],
    queryFn: () =>
      apiFetch<Schemas["IncidentEventListResponse"]>(`${base}/events`),
    refetchInterval: 60_000,
  });
  const membersQ = useMembers(orgId);
  const members = membersQ.data?.items ?? [];
  const memberName = (id?: string) => {
    const m = members.find((x) => x.userId === id);
    return m ? m.name || m.email : "Utilizador removido";
  };
  const projectId = incidentQ.data?.project_id;
  const issuesQ = useQuery({
    queryKey: ["issues", orgId, projectId, "to-link"],
    queryFn: () =>
      apiFetch<Schemas["IssueListResponse"]>(
        `/api/v1/organizations/${orgId}/projects/${projectId}/issues?limit=50`,
      ),
    enabled: Boolean(projectId),
  });

  const actMut = useMutation({
    mutationFn: ({
      path,
      body,
    }: {
      path: string;
      body?: object;
      done: string;
    }) =>
      apiFetch<unknown>(`${base}/${path}`, {
        method: "POST",
        ...(body ? { body: JSON.stringify(body) } : {}),
      }),
    onSuccess: (_, { path, done }) => {
      if (path === "notes") setNote("");
      if (path === "link-issue") setIssueId("");
      feedback.done(done);
      void qc.invalidateQueries({ queryKey: ["incident", orgId, incidentId] });
      void qc.invalidateQueries({ queryKey: ["incidents", orgId] });
    },
    onError: feedback.failed("Não foi possível alterar o incidente."),
  });

  return (
    <div className="space-y-4">
      <FeedbackBanner feedback={feedback} />
      <Loaded query={incidentQ} error="Não foi possível carregar o incidente.">
        {(inc) => (
          <article aria-label="Incidente" className={`space-y-4 ${cardClass}`}>
            <div>
              <h2 className="break-words font-semibold text-white">
                {inc.title}
              </h2>
              <div className="mt-2 flex flex-wrap items-center gap-2 text-xs text-slate-300">
                <IncidentBadges incident={inc} />
                {formatIncidentSource(inc.source_type)} · aberto{" "}
                <LocalDateTime iso={inc.opened_at} /> · {inc.occurrence_count}{" "}
                {inc.occurrence_count === 1 ? "ocorrência" : "ocorrências"}
              </div>
            </div>
            <div className="flex flex-wrap items-end gap-2">
              {inc.status === "open" && (
                <button
                  type="button"
                  disabled={actMut.isPending}
                  onClick={() =>
                    actMut.mutate({
                      path: "acknowledge",
                      done: "Incidente reconhecido.",
                    })
                  }
                  className={primaryButton}
                >
                  Reconhecer
                </button>
              )}
              {inc.status !== "resolved" && (
                <button
                  type="button"
                  disabled={actMut.isPending}
                  onClick={() =>
                    actMut.mutate({
                      path: "resolve",
                      done: "Incidente resolvido.",
                    })
                  }
                  className={primaryButton}
                >
                  Resolver
                </button>
              )}
              <Field label="Responsável">
                <select
                  value={inc.assigned_to ?? ""}
                  disabled={actMut.isPending}
                  onChange={(e) =>
                    actMut.mutate({
                      path: "assign",
                      body: {
                        assigned_to: e.target.value,
                      } satisfies Schemas["AssignIncidentRequest"],
                      done: "Incidente atribuído.",
                    })
                  }
                  className={inputClass}
                >
                  <option value="" disabled>
                    Por atribuir
                  </option>
                  {inc.assigned_to &&
                    !members.some((m) => m.userId === inc.assigned_to) && (
                      <option value={inc.assigned_to}>
                        {memberName(inc.assigned_to)}
                      </option>
                    )}
                  {members
                    .filter(
                      (m) =>
                        m.status === "active" || m.userId === inc.assigned_to,
                    )
                    .map((m) => (
                      <option key={m.userId} value={m.userId}>
                        {m.name || m.email}
                      </option>
                    ))}
                </select>
              </Field>
            </div>

            {inc.linked_issue_id ? (
              <button
                type="button"
                onClick={() => onOpenIssue(inc.linked_issue_id ?? "")}
                className={smallButton}
              >
                Abrir o issue ligado
              </button>
            ) : (
              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  if (issueId && !actMut.isPending) {
                    actMut.mutate({
                      path: "link-issue",
                      body: {
                        issue_id: issueId,
                      } satisfies Schemas["LinkIncidentIssueRequest"],
                      done: "Issue ligado ao incidente.",
                    });
                  }
                }}
                className="flex flex-wrap items-end gap-2"
              >
                <Field label="Issue relacionado">
                  <select
                    value={issueId}
                    onChange={(e) => setIssueId(e.target.value)}
                    className={`max-w-xs ${inputClass}`}
                  >
                    <option value="">Escolhe um issue…</option>
                    {(issuesQ.data?.items ?? []).map((i) => (
                      <option key={i.id} value={i.id}>
                        {i.title}
                      </option>
                    ))}
                  </select>
                </Field>
                <button
                  type="submit"
                  disabled={!issueId || actMut.isPending}
                  className={smallButton}
                >
                  Ligar issue
                </button>
              </form>
            )}

            <section aria-label="Cronologia">
              <h3 className="mb-2 text-sm font-semibold text-white">
                Cronologia
              </h3>
              <Loaded
                query={eventsQ}
                error="Não foi possível carregar a cronologia."
              >
                {({ items }) => (
                  <ol className="space-y-2 border-l border-slate-700 pl-4 text-sm">
                    {items.map((ev) => (
                      <li key={ev.id}>
                        <div className="text-slate-200">
                          {formatIncidentEvent(ev.event_type)}
                          <span className="text-xs text-slate-400">
                            {" · "}
                            <LocalDateTime iso={ev.created_at} />
                            {ev.actor_user_id &&
                              ` · ${memberName(ev.actor_user_id)}`}
                          </span>
                        </div>
                        {ev.body && (
                          <p className="whitespace-pre-wrap break-words text-slate-300">
                            {formatEscalation(
                              ev.event_type,
                              ev.metadata,
                              memberName,
                            ) || ev.body}
                          </p>
                        )}
                      </li>
                    ))}
                  </ol>
                )}
              </Loaded>
            </section>

            <form
              onSubmit={(e) => {
                e.preventDefault();
                if (note.trim() && !actMut.isPending) {
                  actMut.mutate({
                    path: "notes",
                    body: {
                      body: note.trim(),
                    } satisfies Schemas["AddIncidentNoteRequest"],
                    done: "Nota acrescentada.",
                  });
                }
              }}
              className="space-y-2"
            >
              <Field label="Nova nota">
                <textarea
                  rows={3}
                  maxLength={4000}
                  value={note}
                  onChange={(e) => setNote(e.target.value)}
                  className={inputClass}
                />
              </Field>
              <button
                type="submit"
                disabled={!note.trim() || actMut.isPending}
                className={smallButton}
              >
                Acrescentar nota
              </button>
            </form>
          </article>
        )}
      </Loaded>
    </div>
  );
}

export function IncidentsView({
  orgId,
  projectId,
  incidentId,
  onSelect,
  onOpenIssue,
}: {
  orgId: string;
  projectId: string;
  incidentId?: string;
  onSelect: (id: string) => void;
  onOpenIssue: (issueId: string) => void;
}) {
  const [status, setStatus] = useState("");
  const [severity, setSeverity] = useState("");
  const listQ = useIncidents(orgId, { projectId, status, severity });

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end gap-3">
        <Field label="Estado">
          <select
            value={status}
            onChange={(e) => setStatus(e.target.value)}
            className={inputClass}
          >
            <option value="">Todos</option>
            {["open", "acknowledged", "resolved"].map((s) => (
              <option key={s} value={s}>
                {formatIncidentStatus(s)}
              </option>
            ))}
          </select>
        </Field>
        <Field label="Gravidade">
          <select
            value={severity}
            onChange={(e) => setSeverity(e.target.value)}
            className={inputClass}
          >
            <option value="">Todas</option>
            {["critical", "warning", "info"].map((s) => (
              <option key={s} value={s}>
                {formatSeverity(s)}
              </option>
            ))}
          </select>
        </Field>
        <p className="text-xs text-slate-300">
          {projectId
            ? "Incidentes do projecto seleccionado."
            : "Incidentes de todos os projectos."}
        </p>
      </div>
      <div className="grid gap-4 lg:grid-cols-2">
        <section aria-label="Lista de incidentes" className="min-w-0">
          <Loaded
            query={listQ}
            error="Não foi possível carregar os incidentes."
          >
            {({ items }) =>
              items.length === 0 ? (
                <EmptyState message="Sem incidentes para estes filtros." />
              ) : (
                <ul className="space-y-2">
                  {items.map((i) => (
                    <li key={i.id}>
                      <button
                        type="button"
                        aria-current={i.id === incidentId ? "true" : undefined}
                        onClick={() => onSelect(i.id)}
                        className={`w-full rounded-xl border p-4 text-left ${
                          i.id === incidentId
                            ? "border-indigo-500 bg-slate-900"
                            : "border-slate-800 bg-slate-900/60 hover:border-slate-700"
                        }`}
                      >
                        <span className="block break-words text-sm font-medium text-white">
                          {i.title}
                        </span>
                        <span className="mt-2 flex flex-wrap items-center gap-2 text-xs text-slate-300">
                          <IncidentBadges incident={i} />
                          <LocalDateTime iso={i.last_occurred_at} />
                        </span>
                      </button>
                    </li>
                  ))}
                </ul>
              )
            }
          </Loaded>
        </section>
        <div className="min-w-0">
          {incidentId ? (
            <IncidentDetail
              key={incidentId}
              orgId={orgId}
              incidentId={incidentId}
              onOpenIssue={onOpenIssue}
            />
          ) : (
            <EmptyState message="Escolhe um incidente para veres a cronologia." />
          )}
        </div>
      </div>
      <SilencesAndMaintenance orgId={orgId} projectId={projectId} />
      <Escalation orgId={orgId} />
    </div>
  );
}
