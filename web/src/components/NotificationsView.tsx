import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { apiFetch, APIError } from "../api/client";
import type { components } from "../api/schema";
import { ErrorState } from "./ViewState";
import {
  formatChannel,
  formatDateTime,
  formatDestinationStatus,
  formatTriggerType,
  getUserTimeZone,
} from "../utils/format";

type Destination = components["schemas"]["NotificationDestinationResponse"];
type DestinationList =
  components["schemas"]["NotificationDestinationListResponse"];
type TelegramLinkResp = components["schemas"]["CreateTelegramLinkResponse"];
type WhatsAppOptInResp = components["schemas"]["StartWhatsAppOptInResponse"];
type WhatsAppOptInStatus = components["schemas"]["WhatsAppOptInStatusResponse"];
type SubscriptionList =
  components["schemas"]["NotificationSubscriptionListResponse"];
type HistoryPage = components["schemas"]["NotificationHistoryPageResponse"];

export type DeliveryStatus = "pending" | "sent" | "failed" | "suppressed";

// ADR-018 §3.3 & README §7.7: "sent" means accepted by the external provider
// (SMTP/Telegram/WhatsApp), NEVER guaranteed receipt on the user's device.
// The UI displays "Enviado" unless the provider explicitly supports DeliveryReceipts.
export function formatDeliveryStatusLabel(
  status: DeliveryStatus,
  deliveryReceiptsSupported = false,
): string {
  switch (status) {
    case "pending":
      return "Pendente";
    case "sent":
      return deliveryReceiptsSupported ? "Entregue" : "Enviado";
    case "failed":
      return "Falhado";
    case "suppressed":
      return "Suprimido";
  }
}

export function maskPhoneDisplay(e164: string): string {
  const clean = e164.replace(/\s+/g, "");
  if (clean.length < 7) {
    return "***";
  }
  return `${clean.slice(0, 5)} ••• ••• ${clean.slice(-3)}`;
}

export function NotificationsView({ orgId }: { orgId: string }) {
  const qc = useQueryClient();
  const [emailInput, setEmailInput] = useState("");
  const [phoneInput, setPhoneInput] = useState("+244");
  const [telegramLink, setTelegramLink] = useState<TelegramLinkResp | null>(
    null,
  );
  const [waChallenge, setWaChallenge] = useState<WhatsAppOptInResp | null>(
    null,
  );
  const [selectedDestId, setSelectedDestId] = useState("");
  const [quietStart, setQuietStart] = useState("22");
  const [quietEnd, setQuietEnd] = useState("07");
  const [historyCursor, setHistoryCursor] = useState<string | undefined>(
    undefined,
  );
  const [feedback, setFeedback] = useState<string | null>(null);
  const [errMsg, setErrMsg] = useState<string | null>(null);

  const destsQ = useQuery({
    queryKey: ["notification-destinations", orgId],
    queryFn: () =>
      apiFetch<DestinationList>(
        `/api/v1/organizations/${orgId}/notification-destinations`,
      ),
    enabled: Boolean(orgId),
  });

  const subsQ = useQuery({
    queryKey: ["notification-subscriptions", orgId],
    queryFn: () =>
      apiFetch<SubscriptionList>(
        `/api/v1/organizations/${orgId}/notification-subscriptions`,
      ),
    enabled: Boolean(orgId),
  });

  const waStatusQ = useQuery({
    queryKey: ["whatsapp-optin-status", orgId],
    queryFn: () =>
      apiFetch<WhatsAppOptInStatus>(
        `/api/v1/organizations/${orgId}/notifications/whatsapp/opt-in`,
      ),
    enabled: Boolean(orgId),
  });

  const historyQ = useQuery({
    queryKey: ["notification-history", orgId, historyCursor],
    queryFn: () => {
      const qs = new URLSearchParams({ limit: "25" });
      if (historyCursor) qs.set("cursor", historyCursor);
      return apiFetch<HistoryPage>(
        `/api/v1/organizations/${orgId}/notifications?${qs.toString()}`,
      );
    },
    enabled: Boolean(orgId),
  });

  const createEmailMut = useMutation({
    mutationFn: () =>
      apiFetch<Destination>(
        `/api/v1/organizations/${orgId}/notification-destinations/email`,
        {
          method: "POST",
          body: JSON.stringify({ email: emailInput }),
        },
      ),
    onSuccess: () => {
      setEmailInput("");
      setErrMsg(null);
      setFeedback("Destino de email criado.");
      void qc.invalidateQueries({
        queryKey: ["notification-destinations", orgId],
      });
    },
    onError: (err) => {
      setFeedback(null);
      setErrMsg(
        err instanceof APIError ? err.message : "Erro ao criar destino email.",
      );
    },
  });

  const deleteDestMut = useMutation({
    mutationFn: (destId: string) =>
      apiFetch(
        `/api/v1/organizations/${orgId}/notification-destinations/${destId}`,
        { method: "DELETE" },
      ),
    onSuccess: () => {
      setErrMsg(null);
      setFeedback("Destino eliminado.");
      void qc.invalidateQueries({
        queryKey: ["notification-destinations", orgId],
      });
    },
    onError: (err) => {
      setFeedback(null);
      setErrMsg(
        err instanceof APIError ? err.message : "Erro ao eliminar destino.",
      );
    },
  });

  const telegramLinkMut = useMutation({
    mutationFn: () =>
      apiFetch<TelegramLinkResp>(
        `/api/v1/organizations/${orgId}/notifications/telegram/link`,
        {
          method: "POST",
          body: JSON.stringify({ purpose: "user_chat" }),
        },
      ),
    onSuccess: (res) => {
      setTelegramLink(res);
      setErrMsg(null);
      setFeedback("Ligação Telegram gerada (válida por 10 minutos).");
    },
    onError: (err) => {
      setFeedback(null);
      setErrMsg(
        err instanceof APIError
          ? err.message
          : "Erro ao gerar ligação Telegram.",
      );
    },
  });

  const waOptInMut = useMutation({
    mutationFn: () =>
      apiFetch<WhatsAppOptInResp>(
        `/api/v1/organizations/${orgId}/notifications/whatsapp/opt-in`,
        {
          method: "POST",
          body: JSON.stringify({ phone: phoneInput }),
        },
      ),
    onSuccess: (res) => {
      setWaChallenge(res);
      setErrMsg(null);
      setFeedback(
        `Código gerado para ${res.maskedPhone}. Envia VIGIA ${res.code} pelo WhatsApp.`,
      );
      void qc.invalidateQueries({ queryKey: ["whatsapp-optin-status", orgId] });
      void qc.invalidateQueries({
        queryKey: ["notification-destinations", orgId],
      });
    },
    onError: (err) => {
      setFeedback(null);
      setErrMsg(
        err instanceof APIError ? err.message : "Erro ao iniciar verificação.",
      );
    },
  });

  const upsertSubMut = useMutation({
    mutationFn: (destId: string) =>
      apiFetch(
        `/api/v1/organizations/${orgId}/notification-subscriptions/${destId}`,
        {
          method: "PUT",
          body: JSON.stringify({
            severityFilter: ["warning", "critical"],
            projectFilter: [],
            quietHoursStart: Number(quietStart),
            quietHoursEnd: Number(quietEnd),
            quietHoursTz: getUserTimeZone(),
            enabled: true,
          }),
        },
      ),
    onSuccess: () => {
      setErrMsg(null);
      setFeedback("Preferências de notificação guardadas.");
      void qc.invalidateQueries({
        queryKey: ["notification-subscriptions", orgId],
      });
    },
    onError: (err) => {
      setFeedback(null);
      setErrMsg(
        err instanceof APIError ? err.message : "Erro ao guardar preferências.",
      );
    },
  });

  const destinations = destsQ.data?.items ?? [];
  const activeDestId = selectedDestId || destinations[0]?.id || "";
  const historyItems = historyQ.data?.items ?? [];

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
          Canais de Notificação
        </h2>
        <p className="text-xs text-slate-300">
          Nota: o estado &ldquo;Enviado&rdquo; indica que o alerta foi aceite
          pelo fornecedor externo, sem garantia de recepção no dispositivo.
        </p>

        <div className="grid gap-4 md:grid-cols-3">
          <form
            onSubmit={(e) => {
              e.preventDefault();
              if (emailInput.trim() && !createEmailMut.isPending) {
                createEmailMut.mutate();
              }
            }}
            className="rounded-lg border border-slate-800 bg-slate-950 p-4 space-y-2"
          >
            <div className="text-sm font-semibold text-white">Email</div>
            <p className="text-xs text-slate-300">
              Canal principal e de recurso automático (Brevo SMTP com STARTTLS).
            </p>
            <div className="flex gap-2">
              <input
                type="email"
                aria-label="Email de destino"
                placeholder="alertas@empresa.ao"
                value={emailInput}
                onChange={(e) => setEmailInput(e.target.value)}
                className="w-full rounded border border-slate-700 bg-slate-900 px-2.5 py-1 text-xs text-white"
              />
              <button
                type="submit"
                disabled={!emailInput.trim() || createEmailMut.isPending}
                className="rounded bg-indigo-600 px-3 py-1 text-xs font-semibold text-white hover:bg-indigo-500 disabled:opacity-50"
              >
                Adicionar
              </button>
            </div>
          </form>

          <div className="rounded-lg border border-slate-800 bg-slate-950 p-4 space-y-2">
            <div className="text-sm font-semibold text-white">Telegram</div>
            <p className="text-xs text-slate-300">
              Token CSPRNG de uso único (10 min). Envia /stop no Telegram para
              desactivar.
            </p>
            <button
              type="button"
              disabled={telegramLinkMut.isPending}
              onClick={() => telegramLinkMut.mutate()}
              className="rounded-lg bg-indigo-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-indigo-500 disabled:opacity-50"
            >
              {telegramLinkMut.isPending ? "A gerar…" : "Ligar Telegram"}
            </button>
            {telegramLink && (
              <div className="rounded bg-slate-900 p-2 text-xs text-indigo-300 break-all">
                <a
                  href={telegramLink.linkUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="underline"
                >
                  {telegramLink.linkUrl}
                </a>
              </div>
            )}
          </div>

          <form
            onSubmit={(e) => {
              e.preventDefault();
              if (!waOptInMut.isPending) {
                waOptInMut.mutate();
              }
            }}
            className="rounded-lg border border-slate-800 bg-slate-950 p-4 space-y-2"
          >
            <div className="flex items-center gap-2">
              <span className="text-sm font-semibold text-white">WhatsApp</span>
              <span className="rounded bg-amber-950 px-1.5 py-0.5 text-[10px] font-medium text-amber-200">
                Beta
              </span>
            </div>
            <p className="text-xs text-slate-300">
              Verificação iniciada por ti: envia{" "}
              <code>VIGIA &lt;código&gt;</code>. Responde PARAR ou STOP para
              cancelar.
            </p>
            {waStatusQ.data && waStatusQ.data.status !== "none" && (
              <div className="text-xs text-slate-200">
                Estado actual:{" "}
                <strong>
                  {formatDestinationStatus(waStatusQ.data.status)}
                </strong>
              </div>
            )}
            <div className="flex gap-2">
              <input
                type="tel"
                aria-label="Número WhatsApp E.164"
                value={phoneInput}
                onChange={(e) => setPhoneInput(e.target.value)}
                className="w-full rounded border border-slate-700 bg-slate-900 px-2.5 py-1 text-xs text-white"
              />
              <button
                type="submit"
                disabled={waOptInMut.isPending}
                className="rounded bg-slate-800 px-3 py-1 text-xs font-medium text-white hover:bg-slate-700 disabled:opacity-50"
              >
                Verificar
              </button>
            </div>
            {waChallenge && (
              <div className="rounded bg-slate-900 p-2 text-xs text-amber-200 space-y-1">
                <div>
                  Código: <code>VIGIA {waChallenge.code}</code>
                </div>
                <a
                  href={waChallenge.waLink}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="underline text-indigo-300 break-all"
                >
                  Abrir no WhatsApp
                </a>
              </div>
            )}
          </form>
        </div>
      </section>

      <section className="rounded-xl border border-slate-800 bg-slate-900 p-6 space-y-3">
        <h2 className="text-base font-semibold text-white">Os Meus Destinos</h2>
        {destsQ.isLoading ? (
          <p role="status" className="text-sm text-slate-300">
            A carregar destinos…
          </p>
        ) : destsQ.isError ? (
          <ErrorState
            message={
              destsQ.error instanceof APIError
                ? destsQ.error.message
                : "Não foi possível carregar os destinos."
            }
            onRetry={() => void destsQ.refetch()}
          />
        ) : (
          <div className="space-y-2">
            {destinations.map((d) => (
              <div
                key={d.id}
                className="flex flex-wrap items-center justify-between gap-2 rounded-lg bg-slate-950 px-4 py-3 text-sm"
              >
                <div>
                  <div className="font-medium text-white">
                    {d.name}{" "}
                    <span className="ml-1 rounded bg-slate-800 px-2 py-0.5 text-xs text-slate-200">
                      {formatChannel(d.channel)}
                    </span>
                  </div>
                  <div className="text-xs text-slate-300">
                    Estado: {formatDestinationStatus(d.status)}
                    {d.disabledReason ? ` (${d.disabledReason})` : ""}
                  </div>
                </div>
                <button
                  type="button"
                  disabled={deleteDestMut.isPending}
                  onClick={() => deleteDestMut.mutate(d.id)}
                  className="rounded border border-rose-800 px-2.5 py-1 text-xs text-rose-200 hover:bg-rose-950 disabled:opacity-50"
                >
                  Apagar
                </button>
              </div>
            ))}
            {destinations.length === 0 && (
              <p className="text-sm text-slate-300">
                Ainda não tens destinos configurados.
              </p>
            )}
          </div>
        )}
      </section>

      <section className="rounded-xl border border-slate-800 bg-slate-900 p-6 space-y-4">
        <h2 className="text-base font-semibold text-white">
          Preferências e Horário de Silêncio
        </h2>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            if (activeDestId && !upsertSubMut.isPending) {
              upsertSubMut.mutate(activeDestId);
            }
          }}
          className="flex flex-wrap items-center gap-3 text-sm"
        >
          <select
            aria-label="Destino para preferências"
            value={activeDestId}
            onChange={(e) => setSelectedDestId(e.target.value)}
            className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-white"
          >
            {destinations.length === 0 && (
              <option value="">Sem destinos disponíveis</option>
            )}
            {destinations.map((d) => (
              <option key={d.id} value={d.id}>
                {d.name} ({formatChannel(d.channel)})
              </option>
            ))}
          </select>
          <label className="flex items-center gap-2 text-slate-200">
            Início (hora):
            <input
              type="number"
              min={0}
              max={23}
              value={quietStart}
              onChange={(e) => setQuietStart(e.target.value)}
              className="w-16 rounded border border-slate-700 bg-slate-950 px-2 py-1 text-white"
            />
          </label>
          <label className="flex items-center gap-2 text-slate-200">
            Fim (hora):
            <input
              type="number"
              min={0}
              max={23}
              value={quietEnd}
              onChange={(e) => setQuietEnd(e.target.value)}
              className="w-16 rounded border border-slate-700 bg-slate-950 px-2 py-1 text-white"
            />
          </label>
          <button
            type="submit"
            disabled={!activeDestId || upsertSubMut.isPending}
            className="rounded-lg bg-indigo-600 px-4 py-1.5 text-xs font-semibold text-white hover:bg-indigo-500 disabled:opacity-50"
          >
            {upsertSubMut.isPending ? "A guardar…" : "Guardar preferências"}
          </button>
        </form>
        {(subsQ.data?.items ?? []).length > 0 && (
          <div className="text-xs text-slate-300">
            {subsQ.data?.items.length} preferência(s) activa(s) sincronizada(s)
            com o servidor.
          </div>
        )}
      </section>

      <section className="rounded-xl border border-slate-800 bg-slate-900 p-6 space-y-3">
        <div className="flex items-center justify-between">
          <h2 className="text-base font-semibold text-white">
            Histórico de Envios
          </h2>
          {historyQ.data?.nextCursor && (
            <button
              type="button"
              onClick={() => setHistoryCursor(historyQ.data?.nextCursor)}
              className="rounded border border-slate-700 px-3 py-1 text-xs text-slate-200 hover:bg-slate-800"
            >
              Página seguinte
            </button>
          )}
        </div>
        {historyQ.isLoading ? (
          <p role="status" className="text-sm text-slate-300">
            A carregar histórico de envios…
          </p>
        ) : historyQ.isError ? (
          <ErrorState
            message={
              historyQ.error instanceof APIError
                ? historyQ.error.message
                : "Não foi possível carregar o histórico de envios."
            }
            onRetry={() => void historyQ.refetch()}
          />
        ) : (
          <div className="space-y-2 text-xs">
            {historyItems.map((item) => (
              <div
                key={item.id}
                className="flex flex-wrap items-center justify-between gap-2 rounded bg-slate-950 px-3 py-2 text-slate-200"
              >
                <span>
                  <strong>{formatChannel(item.channel)}</strong> ·{" "}
                  {item.destinationLabel} ·{" "}
                  {formatTriggerType(item.triggerType)}
                </span>
                <span className="text-slate-300">
                  {formatDeliveryStatusLabel(
                    item.status,
                    item.deliveryReceiptsSupported,
                  )}{" "}
                  ·{" "}
                  <time dateTime={item.createdAt} title={item.createdAt}>
                    {formatDateTime(item.createdAt)}
                  </time>
                </span>
              </div>
            ))}
            {historyItems.length === 0 && (
              <p className="text-sm text-slate-300">
                Sem notificações registadas.
              </p>
            )}
          </div>
        )}
      </section>
    </div>
  );
}
