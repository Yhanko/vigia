import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { apiFetch, APIError } from "../api/client";
import { ErrorState } from "./ViewState";
import { formatDateTime, formatMemberRole } from "../utils/format";

export function MembersAndTeamsView({ orgId }: { orgId: string }) {
  const qc = useQueryClient();
  const [inviteEmail, setInviteEmail] = useState("");
  const [inviteRole, setInviteRole] = useState<"admin" | "member" | "viewer">(
    "member",
  );
  const [teamName, setTeamName] = useState("");
  const [feedback, setFeedback] = useState<string | null>(null);
  const [errMsg, setErrMsg] = useState<string | null>(null);

  const membersQ = useQuery({
    queryKey: ["members", orgId],
    queryFn: () =>
      apiFetch<{
        items: Array<{
          id: string;
          userId: string;
          email: string;
          name: string;
          role: string;
          status: string;
        }>;
      }>(`/api/v1/organizations/${orgId}/members`),
    enabled: Boolean(orgId),
  });

  const invitesQ = useQuery({
    queryKey: ["invitations", orgId],
    queryFn: () =>
      apiFetch<{
        items: Array<{
          id: string;
          email: string;
          role: string;
          expiresAt: string;
        }>;
      }>(`/api/v1/organizations/${orgId}/invitations`),
    enabled: Boolean(orgId),
  });

  const teamsQ = useQuery({
    queryKey: ["teams", orgId],
    queryFn: () =>
      apiFetch<{
        items: Array<{ id: string; name: string; slug: string }>;
      }>(`/api/v1/organizations/${orgId}/teams`),
    enabled: Boolean(orgId),
  });

  const inviteMut = useMutation({
    mutationFn: () =>
      apiFetch(`/api/v1/organizations/${orgId}/invitations`, {
        method: "POST",
        body: JSON.stringify({ email: inviteEmail, role: inviteRole }),
      }),
    onSuccess: () => {
      setInviteEmail("");
      setErrMsg(null);
      setFeedback("Convite enviado com sucesso.");
      void qc.invalidateQueries({ queryKey: ["invitations", orgId] });
    },
    onError: (err) => {
      setFeedback(null);
      setErrMsg(
        err instanceof APIError ? err.message : "Erro ao enviar convite.",
      );
    },
  });

  const revokeInviteMut = useMutation({
    mutationFn: (invId: string) =>
      apiFetch(`/api/v1/organizations/${orgId}/invitations/${invId}`, {
        method: "DELETE",
      }),
    onSuccess: () => {
      setErrMsg(null);
      setFeedback("Convite revogado.");
      void qc.invalidateQueries({ queryKey: ["invitations", orgId] });
    },
    onError: (err) => {
      setFeedback(null);
      setErrMsg(
        err instanceof APIError ? err.message : "Erro ao revogar convite.",
      );
    },
  });

  const createTeamMut = useMutation({
    mutationFn: () =>
      apiFetch(`/api/v1/organizations/${orgId}/teams`, {
        method: "POST",
        body: JSON.stringify({ name: teamName }),
      }),
    onSuccess: () => {
      setTeamName("");
      setErrMsg(null);
      setFeedback("Equipa criada.");
      void qc.invalidateQueries({ queryKey: ["teams", orgId] });
    },
    onError: (err) => {
      setFeedback(null);
      setErrMsg(
        err instanceof APIError ? err.message : "Erro ao criar equipa.",
      );
    },
  });

  const deleteTeamMut = useMutation({
    mutationFn: (teamId: string) =>
      apiFetch(`/api/v1/organizations/${orgId}/teams/${teamId}`, {
        method: "DELETE",
      }),
    onSuccess: () => {
      setErrMsg(null);
      setFeedback("Equipa eliminada.");
      void qc.invalidateQueries({ queryKey: ["teams", orgId] });
    },
    onError: (err) => {
      setFeedback(null);
      setErrMsg(
        err instanceof APIError ? err.message : "Erro ao eliminar equipa.",
      );
    },
  });

  const members = membersQ.data?.items ?? [];
  const invites = invitesQ.data?.items ?? [];
  const teams = teamsQ.data?.items ?? [];

  return (
    <div className="space-y-6">
      {errMsg && <ErrorState message={errMsg} />}
      {feedback && (
        <div
          role="status"
          aria-live="polite"
          className="rounded-lg border border-indigo-700 bg-indigo-950/50 p-3 text-sm text-indigo-100"
        >
          {feedback}
        </div>
      )}

      <section className="rounded-xl border border-slate-800 bg-slate-900 p-6 space-y-4">
        <h2 className="text-base font-semibold text-white">
          Membros da Organização
        </h2>
        {membersQ.isLoading ? (
          <p role="status" className="text-sm text-slate-300">
            A carregar membros…
          </p>
        ) : membersQ.isError ? (
          <ErrorState
            message={
              membersQ.error instanceof APIError
                ? membersQ.error.message
                : "Não foi possível carregar os membros."
            }
            onRetry={() => void membersQ.refetch()}
          />
        ) : (
          <div className="space-y-2">
            {members.map((m) => (
              <div
                key={m.id}
                className="flex flex-wrap items-center justify-between gap-2 rounded-lg bg-slate-950 px-4 py-3 text-sm"
              >
                <div>
                  <div className="font-medium text-white">{m.name}</div>
                  <div className="text-xs text-slate-300">{m.email}</div>
                </div>
                <span className="rounded bg-slate-800 px-2.5 py-1 text-xs font-medium text-slate-200">
                  {formatMemberRole(m.role)}
                </span>
              </div>
            ))}
            {members.length === 0 && (
              <p className="text-sm text-slate-300">Sem membros registados.</p>
            )}
          </div>
        )}
      </section>

      <section className="rounded-xl border border-slate-800 bg-slate-900 p-6 space-y-4">
        <h2 className="text-base font-semibold text-white">Convidar Membro</h2>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            if (inviteEmail.trim() && !inviteMut.isPending) {
              inviteMut.mutate();
            }
          }}
          className="flex flex-wrap gap-3"
        >
          <input
            type="email"
            aria-label="Email do convidado"
            placeholder="nome@empresa.ao"
            value={inviteEmail}
            onChange={(e) => setInviteEmail(e.target.value)}
            className="flex-1 min-w-52 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
          />
          <select
            aria-label="Função do convidado"
            value={inviteRole}
            onChange={(e) =>
              setInviteRole(e.target.value as "admin" | "member" | "viewer")
            }
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
          >
            <option value="admin">Administrador</option>
            <option value="member">Membro</option>
            <option value="viewer">Leitura</option>
          </select>
          <button
            type="submit"
            disabled={!inviteEmail.trim() || inviteMut.isPending}
            className="rounded-lg bg-indigo-600 px-4 py-2 text-sm font-semibold text-white hover:bg-indigo-500 disabled:opacity-50"
          >
            {inviteMut.isPending ? "A enviar…" : "Enviar convite"}
          </button>
        </form>
        {invitesQ.isLoading ? (
          <p role="status" className="text-xs text-slate-300">
            A carregar convites pendentes…
          </p>
        ) : invitesQ.isError ? (
          <ErrorState
            message={
              invitesQ.error instanceof APIError
                ? invitesQ.error.message
                : "Não foi possível carregar os convites."
            }
            onRetry={() => void invitesQ.refetch()}
          />
        ) : invites.length === 0 ? (
          <p className="text-xs text-slate-300">Sem convites pendentes.</p>
        ) : (
          <div className="space-y-2">
            {invites.map((inv) => (
              <div
                key={inv.id}
                className="flex flex-wrap items-center justify-between gap-2 rounded-lg bg-slate-950 px-4 py-2.5 text-xs text-slate-200"
              >
                <span>
                  {inv.email} · {formatMemberRole(inv.role)} · expira em{" "}
                  <time dateTime={inv.expiresAt} title={inv.expiresAt}>
                    {formatDateTime(inv.expiresAt)}
                  </time>
                </span>
                <button
                  type="button"
                  disabled={revokeInviteMut.isPending}
                  onClick={() => revokeInviteMut.mutate(inv.id)}
                  className="rounded border border-rose-800 px-2.5 py-1 text-rose-200 hover:bg-rose-950 disabled:opacity-50"
                >
                  Revogar
                </button>
              </div>
            ))}
          </div>
        )}
      </section>

      <section className="rounded-xl border border-slate-800 bg-slate-900 p-6 space-y-4">
        <h2 className="text-base font-semibold text-white">Equipas</h2>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            if (teamName.trim() && !createTeamMut.isPending) {
              createTeamMut.mutate();
            }
          }}
          className="flex flex-wrap gap-3"
        >
          <input
            type="text"
            aria-label="Nome da equipa"
            placeholder="Ex.: Backend Core"
            value={teamName}
            onChange={(e) => setTeamName(e.target.value)}
            className="flex-1 min-w-48 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
          />
          <button
            type="submit"
            disabled={!teamName.trim() || createTeamMut.isPending}
            className="rounded-lg bg-indigo-600 px-4 py-2 text-sm font-semibold text-white hover:bg-indigo-500 disabled:opacity-50"
          >
            {createTeamMut.isPending ? "A criar…" : "Criar equipa"}
          </button>
        </form>
        {teamsQ.isLoading ? (
          <p role="status" className="text-xs text-slate-300">
            A carregar equipas…
          </p>
        ) : teamsQ.isError ? (
          <ErrorState
            message={
              teamsQ.error instanceof APIError
                ? teamsQ.error.message
                : "Não foi possível carregar as equipas."
            }
            onRetry={() => void teamsQ.refetch()}
          />
        ) : teams.length === 0 ? (
          <p className="text-xs text-slate-300">
            Ainda não existem equipas nesta organização.
          </p>
        ) : (
          <div className="space-y-2">
            {teams.map((team) => (
              <div
                key={team.id}
                className="flex flex-wrap items-center justify-between gap-2 rounded-lg bg-slate-950 px-4 py-2.5 text-sm"
              >
                <div>
                  <span className="font-medium text-white">{team.name}</span>
                  <span className="ml-2 text-xs text-slate-300">
                    ({team.slug})
                  </span>
                </div>
                <button
                  type="button"
                  disabled={deleteTeamMut.isPending}
                  onClick={() => deleteTeamMut.mutate(team.id)}
                  className="rounded border border-rose-800 px-2.5 py-1 text-xs text-rose-200 hover:bg-rose-950 disabled:opacity-50"
                >
                  Eliminar
                </button>
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}
