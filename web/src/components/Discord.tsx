import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { apiFetch } from "../api/client";
import { useMembers } from "../lib/queries";
import { formatDestinationStatus } from "../utils/format";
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
import { LocalDateTime } from "./ViewState";

type Destination = Schemas["DiscordDestination"];

const KINDS: Record<Destination["kind"], string> = {
  person: "Conta",
  channel: "Canal",
  colleague: "Colega",
};

// Why a destination gets nothing. Other reasons are codes of Discord.
const REASONS: Record<string, string> = {
  refused: "recusou o convite",
  opt_out: "pediu para parar",
  cannot_message:
    "o bot não lhe consegue escrever: tem de estar num servidor com o bot e aceitar mensagens privadas",
  provider_unavailable: "o Discord não respondeu; reenvia o convite",
};

const reasonText = (reason: string) =>
  REASONS[reason] ?? "o bot foi removido ou não pode escrever lá";

// invitationText tells whether the invitation arrived.
function invitationText(r: Schemas["DiscordInvitation"]): string {
  return r.delivered
    ? "Convite enviado. Só recebe alertas depois de aceitar no Discord."
    : `O convite ficou guardado, mas não chegou: ${reasonText(r.reason ?? "")}.`;
}

export function Discord({ orgId }: { orgId: string }) {
  const qc = useQueryClient();
  const feedback = useFeedback();
  const base = `/api/v1/organizations/${orgId}/notifications/discord`;
  const overviewQ = useQuery({
    queryKey: ["discord", orgId],
    queryFn: () => apiFetch<Schemas["DiscordOverview"]>(base),
    enabled: Boolean(orgId),
  });
  const refresh = () => {
    void qc.invalidateQueries({ queryKey: ["discord", orgId] });
    void qc.invalidateQueries({
      queryKey: ["notification-destinations", orgId],
    });
  };
  return (
    <section aria-label="Discord" className={`space-y-4 ${cardClass}`}>
      <h2 className="text-base font-semibold text-white">Discord</h2>
      <FeedbackBanner feedback={feedback} />
      <Loaded query={overviewQ} error="Não foi possível carregar o Discord.">
        {(d) =>
          !d.available ? (
            <p className="text-sm text-slate-300">
              O Discord não está disponível nesta instalação.
            </p>
          ) : (
            <>
              <LinkForm
                base={base}
                orgId={orgId}
                installUrl={d.installUrl ?? ""}
                canManage={d.canManage}
                feedback={feedback}
              />
              {d.canManage && (
                <ColleagueForm
                  base={base}
                  orgId={orgId}
                  feedback={feedback}
                  onDone={refresh}
                />
              )}
              <div className="flex items-center justify-between gap-2">
                <h3 className="text-sm font-semibold text-white">
                  Ligações e colegas
                </h3>
                <button type="button" onClick={refresh} className={smallButton}>
                  Actualizar lista
                </button>
              </div>
              {d.destinations.length === 0 && (
                <p className="text-sm text-slate-300">
                  Ainda não há nada ligado ao Discord.
                </p>
              )}
              <ul className="space-y-2">
                {d.destinations.map((x) => (
                  <DestinationRow
                    key={x.id}
                    base={base}
                    orgId={orgId}
                    destination={x}
                    canManage={d.canManage}
                    feedback={feedback}
                    onDone={refresh}
                  />
                ))}
              </ul>
            </>
          )
        }
      </Loaded>
    </section>
  );
}

function LinkForm({
  base,
  orgId,
  installUrl,
  canManage,
  feedback,
}: {
  base: string;
  orgId: string;
  installUrl: string;
  canManage: boolean;
  feedback: Feedback;
}) {
  const [projectId, setProjectId] = useState("");
  const projectsQ = useQuery({
    queryKey: ["projects", orgId],
    queryFn: () =>
      apiFetch<Schemas["ProjectListResponse"]>(
        `/api/v1/organizations/${orgId}/projects`,
      ),
    enabled: canManage,
  });
  const linkMut = useMutation({
    mutationFn: (body: Schemas["CreateDiscordLinkRequest"]) =>
      apiFetch<Schemas["DiscordLink"]>(`${base}/link`, {
        method: "POST",
        body: JSON.stringify(body),
      }),
    onSuccess: () => feedback.done(null),
    onError: feedback.failed("Não foi possível criar o código."),
  });
  const forChannel = linkMut.variables?.purpose === "channel";
  return (
    <div className="space-y-3">
      <div className="grid gap-4 md:grid-cols-2">
        <div className="space-y-2 rounded-lg bg-slate-950 p-4">
          <h3 className="text-sm font-semibold text-white">A minha conta</h3>
          <p className="text-xs text-slate-300">
            Recebes os alertas por mensagem privada do bot.
          </p>
          <button
            type="button"
            disabled={linkMut.isPending}
            onClick={() => linkMut.mutate({ purpose: "person" })}
            className={primaryButton}
          >
            Ligar a minha conta
          </button>
        </div>
        {canManage && (
          <form
            aria-label="Ligar um servidor"
            onSubmit={(e) => {
              e.preventDefault();
              if (!linkMut.isPending) {
                linkMut.mutate({
                  purpose: "channel",
                  ...(projectId ? { projectId } : {}),
                });
              }
            }}
            className="space-y-2 rounded-lg bg-slate-950 p-4"
          >
            <h3 className="text-sm font-semibold text-white">Um servidor</h3>
            <p className="text-xs text-slate-300">
              Primeiro{" "}
              <a
                href={installUrl}
                target="_blank"
                rel="noopener noreferrer"
                className="text-indigo-300 underline"
              >
                adiciona o bot ao servidor
              </a>
              . Depois cria o código do canal. Precisas da permissão Gerir
              servidor no Discord.
            </p>
            <Field label="Alertas que o canal recebe">
              <select
                value={projectId}
                onChange={(e) => setProjectId(e.target.value)}
                className={inputClass}
              >
                <option value="">Toda a organização</option>
                {(projectsQ.data?.items ?? []).map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name}
                  </option>
                ))}
              </select>
            </Field>
            <button
              type="submit"
              disabled={linkMut.isPending}
              className={primaryButton}
            >
              Ligar um canal
            </button>
          </form>
        )}
      </div>
      {linkMut.data && (
        <div
          role="status"
          className="space-y-2 rounded-lg border border-indigo-700 bg-slate-950 p-3 text-sm text-slate-200"
        >
          <p>
            {forChannel
              ? "Escreve este comando no canal que vai receber os alertas:"
              : "Escreve este comando numa conversa privada com o bot, ou num servidor onde ele esteja:"}
          </p>
          <code className="block break-all rounded bg-slate-900 p-2 text-xs text-white">
            {linkMut.data.command}
          </code>
          <p className="text-xs text-slate-300">
            Serve uma só vez, até <LocalDateTime iso={linkMut.data.expiresAt} />
            . Não o partilhes.
          </p>
        </div>
      )}
    </div>
  );
}

function ColleagueForm({
  base,
  orgId,
  feedback,
  onDone,
}: {
  base: string;
  orgId: string;
  feedback: Feedback;
  onDone: () => void;
}) {
  const [name, setName] = useState("");
  const [discordUserId, setDiscordUserId] = useState("");
  const [userId, setUserId] = useState("");
  const members = (useMembers(orgId).data?.items ?? []).filter(
    (m) => m.status === "active",
  );
  const addMut = useMutation({
    mutationFn: () =>
      apiFetch<Schemas["DiscordInvitation"]>(`${base}/colleagues`, {
        method: "POST",
        body: JSON.stringify({
          name: name.trim(),
          discordUserId: discordUserId.trim(),
          ...(userId ? { userId } : {}),
        } satisfies Schemas["AddDiscordColleagueRequest"]),
      }),
    onSuccess: (r) => {
      setName("");
      setDiscordUserId("");
      setUserId("");
      feedback.done(invitationText(r));
      onDone();
    },
    onError: feedback.failed("Não foi possível adicionar o colega."),
  });
  const validId = /^[1-9][0-9]{14,19}$/.test(discordUserId.trim());
  const ready = Boolean(name.trim()) && validId && !addMut.isPending;
  return (
    <form
      aria-label="Adicionar colega"
      onSubmit={(e) => {
        e.preventDefault();
        if (ready) addMut.mutate();
      }}
      className="space-y-2 rounded-lg bg-slate-950 p-4"
    >
      <h3 className="text-sm font-semibold text-white">Adicionar um colega</h3>
      <p className="text-xs text-slate-300">
        O bot pergunta-lhe se aceita. Sem conta no Vigia, recebe só os alertas
        da organização.
      </p>
      <div className="flex flex-wrap items-end gap-3">
        <Field label="Nome">
          <input
            type="text"
            maxLength={60}
            value={name}
            onChange={(e) => setName(e.target.value)}
            className={inputClass}
          />
        </Field>
        <Field label="ID do Discord (só números)">
          <input
            type="text"
            inputMode="numeric"
            autoComplete="off"
            maxLength={20}
            value={discordUserId}
            aria-invalid={Boolean(discordUserId) && !validId}
            onChange={(e) => setDiscordUserId(e.target.value)}
            className={inputClass}
          />
        </Field>
        <Field label="Membro do Vigia">
          <select
            value={userId}
            onChange={(e) => setUserId(e.target.value)}
            className={inputClass}
          >
            <option value="">Não tem conta</option>
            {members.map((m) => (
              <option key={m.userId} value={m.userId}>
                {m.name || m.email}
              </option>
            ))}
          </select>
        </Field>
        <button type="submit" disabled={!ready} className={primaryButton}>
          Enviar convite
        </button>
      </div>
    </form>
  );
}

function DestinationRow({
  base,
  orgId,
  destination: d,
  canManage,
  feedback,
  onDone,
}: {
  base: string;
  orgId: string;
  destination: Destination;
  canManage: boolean;
  feedback: Feedback;
  onDone: () => void;
}) {
  const testMut = useMutation({
    mutationFn: () =>
      apiFetch<unknown>(`${base}/destinations/${d.id}/test`, {
        method: "POST",
      }),
    onSuccess: () => feedback.done("Mensagem de teste enviada."),
    onError: feedback.failed("O Discord não aceitou a mensagem de teste."),
  });
  const inviteMut = useMutation({
    mutationFn: () =>
      apiFetch<Schemas["DiscordInvitation"]>(
        `${base}/colleagues/${d.id}/invite`,
        { method: "POST" },
      ),
    onSuccess: (r) => {
      feedback.done(invitationText(r));
      onDone();
    },
    onError: feedback.failed("Não foi possível reenviar o convite."),
  });
  const removeMut = useMutation({
    mutationFn: () =>
      apiFetch<unknown>(
        `/api/v1/organizations/${orgId}/notification-destinations/${d.id}`,
        { method: "DELETE" },
      ),
    onSuccess: () => {
      feedback.done("Ligação removida.");
      onDone();
    },
    onError: feedback.failed("Não foi possível remover."),
  });
  const canInvite =
    canManage &&
    d.kind === "colleague" &&
    d.status !== "active" &&
    d.reason !== "refused";
  return (
    <li
      aria-label={d.name}
      className="flex flex-wrap items-center justify-between gap-2 rounded-lg bg-slate-950 px-4 py-3 text-sm"
    >
      <div className="min-w-0">
        <div className="flex flex-wrap items-center gap-2 text-white">
          <span className="font-medium">{d.name}</span>
          <Badge tone="neutral">
            {d.mine ? "A minha conta" : KINDS[d.kind]}
          </Badge>
          <Badge
            tone={
              d.status === "active"
                ? "good"
                : d.status === "disabled"
                  ? "bad"
                  : "warning"
            }
          >
            {d.status === "pending_verification"
              ? "À espera de resposta"
              : formatDestinationStatus(d.status)}
          </Badge>
        </div>
        <div className="text-xs text-slate-300">
          ID {d.maskedId}
          {d.projectId ? " · só um projecto" : ""}
          {d.reason ? ` · ${reasonText(d.reason)}` : ""}
        </div>
      </div>
      <div className="flex flex-wrap gap-2">
        {canInvite && (
          <button
            type="button"
            disabled={inviteMut.isPending}
            onClick={() => inviteMut.mutate()}
            className={smallButton}
          >
            Reenviar convite
          </button>
        )}
        {d.status === "active" && (
          <button
            type="button"
            disabled={testMut.isPending}
            onClick={() => testMut.mutate()}
            className={smallButton}
          >
            Enviar teste
          </button>
        )}
        <ConfirmButton
          label="Remover"
          confirm="Confirmar: remover"
          disabled={removeMut.isPending}
          onConfirm={() => removeMut.mutate()}
        />
      </div>
    </li>
  );
}
