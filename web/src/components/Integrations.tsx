import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { APIError, apiFetch } from "../api/client";
import { isWebPushSupported, subscribeBrowserWebPush } from "../lib/webpush";
import { formatChannel } from "../utils/format";
import {
  cardClass,
  ConfirmButton,
  FeedbackBanner,
  Field,
  inputClass,
  primaryButton,
  smallButton,
  useFeedback,
  type Schemas,
} from "./ui";

type Destination = Schemas["NotificationDestinationResponse"];

function useRefreshDestinations(orgId: string) {
  const qc = useQueryClient();
  return () =>
    void qc.invalidateQueries({
      queryKey: ["notification-destinations", orgId],
    });
}

// SecretOnce shows a signing secret that the API will not give again.
function SecretOnce({
  secret,
  onSaved,
}: {
  secret: string;
  onSaved: () => void;
}) {
  return (
    <div
      role="status"
      className="w-full space-y-2 rounded-lg border border-amber-700 bg-amber-950/40 p-3 text-sm text-amber-100"
    >
      <p>Guarda agora o segredo de assinatura. Não volta a ser mostrado.</p>
      <code className="block break-all rounded bg-slate-950 p-2 text-xs text-white">
        {secret}
      </code>
      <button type="button" onClick={onSaved} className={smallButton}>
        Já guardei
      </button>
    </div>
  );
}

// IntegrationForms adds the destinations that belong to the organization.
export function IntegrationForms({ orgId }: { orgId: string }) {
  const feedback = useFeedback();
  const refresh = useRefreshDestinations(orgId);
  const [channel, setChannel] = useState<"webhook" | "slack" | "teams">(
    "webhook",
  );
  const [name, setName] = useState("");
  const [url, setUrl] = useState("");
  const [secret, setSecret] = useState("");

  const createMut = useMutation({
    mutationFn: async () => {
      const path = `/api/v1/organizations/${orgId}/notification-destinations/${channel}`;
      if (channel === "webhook") {
        const res = await apiFetch<Schemas["WebhookDestinationCreated"]>(path, {
          method: "POST",
          body: JSON.stringify({
            name: name.trim(),
            url: url.trim(),
          } satisfies Schemas["CreateWebhookDestinationRequest"]),
        });
        return res.signing_secret;
      }
      await apiFetch<Schemas["ChatIntegrationCreated"]>(path, {
        method: "POST",
        body: JSON.stringify({
          name: name.trim(),
          webhook_url: url.trim(),
        } satisfies Schemas["CreateChatIntegrationRequest"]),
      });
      return "";
    },
    onSuccess: (created) => {
      setSecret(created);
      setName("");
      setUrl("");
      feedback.done(
        created
          ? "Webhook criado. Guarda o segredo e depois verifica o destino."
          : "Integração criada.",
      );
      refresh();
    },
    onError: feedback.failed("Não foi possível criar a integração."),
  });
  const ready = Boolean(name.trim() && url.trim()) && !createMut.isPending;

  return (
    <section aria-label="Integrações" className={`space-y-4 ${cardClass}`}>
      <h2 className="text-base font-semibold text-white">
        Integrações da Organização
      </h2>
      <p className="text-xs text-slate-300">
        Recebem os alertas de toda a organização. Só proprietários e
        administradores as podem criar.
      </p>
      <FeedbackBanner feedback={feedback} />
      {secret && <SecretOnce secret={secret} onSaved={() => setSecret("")} />}
      <form
        aria-label="Nova integração"
        onSubmit={(e) => {
          e.preventDefault();
          if (ready) createMut.mutate();
        }}
        className="flex flex-wrap items-end gap-3"
      >
        <Field label="Serviço">
          <select
            value={channel}
            onChange={(e) => setChannel(e.target.value as typeof channel)}
            className={inputClass}
          >
            {(["webhook", "slack", "teams"] as const).map((c) => (
              <option key={c} value={c}>
                {formatChannel(c)}
              </option>
            ))}
          </select>
        </Field>
        <Field label="Nome da integração">
          <input
            type="text"
            maxLength={120}
            value={name}
            onChange={(e) => setName(e.target.value)}
            className={inputClass}
          />
        </Field>
        <Field
          label={
            channel === "webhook"
              ? "Endereço HTTPS"
              : "Endereço do incoming webhook"
          }
        >
          <input
            // An incoming webhook address is a secret in itself.
            type={channel === "webhook" ? "url" : "password"}
            autoComplete="off"
            value={url}
            onChange={(e) => setUrl(e.target.value)}
            className={`w-72 max-w-full ${inputClass}`}
          />
        </Field>
        <button type="submit" disabled={!ready} className={primaryButton}>
          Criar integração
        </button>
      </form>
    </section>
  );
}

export function DestinationActions({
  orgId,
  destination: d,
}: {
  orgId: string;
  destination: Destination;
}) {
  const feedback = useFeedback();
  const refresh = useRefreshDestinations(orgId);
  const [secret, setSecret] = useState("");
  const base = `/api/v1/organizations/${orgId}/notification-destinations/${d.id}`;
  const verifyMut = useMutation({
    mutationFn: () =>
      apiFetch<Schemas["WebhookVerifiedResponse"]>(`${base}/verify`, {
        method: "POST",
      }),
    onSuccess: () => {
      feedback.done("Destino verificado.");
      refresh();
    },
    onError: feedback.failed("O destino não confirmou a verificação."),
  });
  const testMut = useMutation({
    mutationFn: () =>
      apiFetch<unknown>(
        `${base}/${d.channel === "webhook" ? "test" : "test-integration"}`,
        { method: "POST" },
      ),
    onSuccess: () => feedback.done("Mensagem de teste enviada."),
    onError: feedback.failed("O destino não aceitou a mensagem de teste."),
  });
  const rotateMut = useMutation({
    mutationFn: () =>
      apiFetch<Schemas["RotateWebhookSecretResponse"]>(
        `${base}/rotate-secret`,
        { method: "POST" },
      ),
    onSuccess: (r) => {
      setSecret(r.signing_secret);
      feedback.done(
        "Segredo novo criado. O anterior ainda serve por 24 horas.",
      );
    },
    onError: feedback.failed("Não foi possível mudar o segredo."),
  });
  if (!["webhook", "slack", "teams"].includes(d.channel)) return null;
  return (
    <>
      <div className="flex flex-wrap gap-2">
        {d.channel === "webhook" && d.status === "pending_verification" && (
          <button
            type="button"
            disabled={verifyMut.isPending}
            onClick={() => verifyMut.mutate()}
            className={smallButton}
          >
            Verificar destino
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
        {d.channel === "webhook" && (
          <ConfirmButton
            label="Mudar segredo"
            confirm="Confirmar: criar segredo novo"
            disabled={rotateMut.isPending}
            onConfirm={() => rotateMut.mutate()}
          />
        )}
      </div>
      {secret && <SecretOnce secret={secret} onSaved={() => setSecret("")} />}
      <div className="w-full empty:hidden">
        <FeedbackBanner feedback={feedback} />
      </div>
    </>
  );
}

export function BrowserPush({ orgId }: { orgId: string }) {
  const feedback = useFeedback();
  const refresh = useRefreshDestinations(orgId);
  const supported = isWebPushSupported();
  const keyQ = useQuery({
    queryKey: ["vapid-key"],
    queryFn: () =>
      apiFetch<Schemas["WebPushPublicKeyResponse"]>(
        "/api/v1/webpush/vapid-public-key",
      ),
    enabled: supported,
    retry: false,
    staleTime: Infinity,
  });
  const subscribeMut = useMutation({
    mutationFn: async () => {
      const sub = await subscribeBrowserWebPush(
        keyQ.data?.public_key ?? "",
        "Este browser",
      );
      return apiFetch<Schemas["WebPushSubscriptionCreated"]>(
        `/api/v1/organizations/${orgId}/webpush/subscriptions`,
        { method: "POST", body: JSON.stringify(sub) },
      );
    },
    onSuccess: () => {
      feedback.done("Este browser passa a receber alertas.");
      refresh();
    },
    onError: (err) =>
      feedback.failed(
        err instanceof APIError
          ? "Não foi possível ligar este browser."
          : "O browser não autorizou as notificações.",
      )(err),
  });
  return (
    <section
      aria-label="Notificações no browser"
      className={`space-y-3 ${cardClass}`}
    >
      <h2 className="text-base font-semibold text-white">
        Notificações no Browser
      </h2>
      <FeedbackBanner feedback={feedback} />
      {!supported ? (
        <p className="text-sm text-slate-300">
          Este browser não suporta notificações.
        </p>
      ) : keyQ.isError ? (
        <p className="text-sm text-slate-300">
          As notificações no browser não estão disponíveis nesta instalação.
        </p>
      ) : (
        <button
          type="button"
          disabled={!keyQ.data || subscribeMut.isPending}
          onClick={() => subscribeMut.mutate()}
          className={primaryButton}
        >
          Receber alertas neste browser
        </button>
      )}
    </section>
  );
}
