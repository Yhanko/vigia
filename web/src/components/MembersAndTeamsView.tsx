import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { apiFetch, APIError } from "../api/client";

export function MembersAndTeamsView({ orgId }: { orgId: string }) {
  const qc = useQueryClient();
  const [inviteEmail, setInviteEmail] = useState("");
  const [inviteRole, setInviteRole] = useState<"admin" | "member" | "viewer">(
    "member",
  );
  const [teamName, setTeamName] = useState("");
  const [feedback, setFeedback] = useState<string | null>(null);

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
      setFeedback("Convite enviado com sucesso.");
      void qc.invalidateQueries({ queryKey: ["invitations", orgId] });
    },
    onError: (err) => {
      setFeedback(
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
      void qc.invalidateQueries({ queryKey: ["invitations", orgId] });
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
      setFeedback("Equipa criada.");
      void qc.invalidateQueries({ queryKey: ["teams", orgId] });
    },
    onError: (err) => {
      setFeedback(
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
      void qc.invalidateQueries({ queryKey: ["teams", orgId] });
    },
  });

  return (
    <div className="space-y-6">
      {feedback && (
        <div
          role="status"
          className="rounded-lg border border-indigo-700 bg-indigo-950/50 p-3 text-sm text-indigo-200"
        >
          {feedback}
        </div>
      )}

      <section className="rounded-xl border border-slate-800 bg-slate-900 p-6 space-y-4">
        <h2 className="text-base font-semibold text-white">
          Membros da Organização
        </h2>
        <div className="space-y-2">
          {(membersQ.data?.items ?? []).map((m) => (
            <div
              key={m.id}
              className="flex items-center justify-between rounded-lg bg-slate-950 px-4 py-3 text-sm"
            >
              <div>
                <div className="font-medium text-white">{m.name}</div>
                <div className="text-xs text-slate-400">{m.email}</div>
              </div>
              <span className="rounded bg-slate-800 px-2.5 py-1 text-xs font-medium text-slate-200">
                {m.role}
              </span>
            </div>
          ))}
          {!membersQ.isLoading && (membersQ.data?.items ?? []).length === 0 && (
            <p className="text-sm text-slate-400">Sem membros registados.</p>
          )}
        </div>
      </section>

      <section className="rounded-xl border border-slate-800 bg-slate-900 p-6 space-y-4">
        <h2 className="text-base font-semibold text-white">Convidar Membro</h2>
        <div className="flex flex-wrap gap-3">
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
            <option value="admin">Admin</option>
            <option value="member">Membro</option>
            <option value="viewer">Leitura</option>
          </select>
          <button
            type="button"
            disabled={!inviteEmail.trim() || inviteMut.isPending}
            onClick={() => inviteMut.mutate()}
            className="rounded-lg bg-indigo-600 px-4 py-2 text-sm font-semibold text-white hover:bg-indigo-500 disabled:opacity-50"
          >
            Enviar convite
          </button>
        </div>
        <div className="space-y-2">
          {(invitesQ.data?.items ?? []).map((inv) => (
            <div
              key={inv.id}
              className="flex items-center justify-between rounded-lg bg-slate-950 px-4 py-2.5 text-xs text-slate-300"
            >
              <span>
                {inv.email} · {inv.role}
              </span>
              <button
                type="button"
                onClick={() => revokeInviteMut.mutate(inv.id)}
                className="rounded border border-rose-800 px-2.5 py-1 text-rose-300 hover:bg-rose-950"
              >
                Revogar
              </button>
            </div>
          ))}
        </div>
      </section>

      <section className="rounded-xl border border-slate-800 bg-slate-900 p-6 space-y-4">
        <h2 className="text-base font-semibold text-white">Equipas</h2>
        <div className="flex flex-wrap gap-3">
          <input
            type="text"
            aria-label="Nome da equipa"
            placeholder="Ex.: Backend Core"
            value={teamName}
            onChange={(e) => setTeamName(e.target.value)}
            className="flex-1 min-w-48 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
          />
          <button
            type="button"
            disabled={!teamName.trim() || createTeamMut.isPending}
            onClick={() => createTeamMut.mutate()}
            className="rounded-lg bg-indigo-600 px-4 py-2 text-sm font-semibold text-white hover:bg-indigo-500 disabled:opacity-50"
          >
            Criar equipa
          </button>
        </div>
        <div className="space-y-2">
          {(teamsQ.data?.items ?? []).map((team) => (
            <div
              key={team.id}
              className="flex items-center justify-between rounded-lg bg-slate-950 px-4 py-2.5 text-sm"
            >
              <div>
                <span className="font-medium text-white">{team.name}</span>
                <span className="ml-2 text-xs text-slate-400">
                  ({team.slug})
                </span>
              </div>
              <button
                type="button"
                onClick={() => deleteTeamMut.mutate(team.id)}
                className="rounded border border-rose-800 px-2.5 py-1 text-xs text-rose-300 hover:bg-rose-950"
              >
                Eliminar
              </button>
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}
