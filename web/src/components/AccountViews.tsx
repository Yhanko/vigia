import { useState } from "react";
import { useMutation } from "@tanstack/react-query";
import { apiFetch } from "../api/client";
import type { EmailLink } from "../lib/emailLink";
import {
  cardClass,
  FeedbackBanner,
  Field,
  inputClass,
  primaryButton,
  smallButton,
  useFeedback,
  type Schemas,
} from "./ui";

// EmailLinkView confirms an email address or sets a new password.
export function EmailLinkView({
  link,
  onDone,
}: {
  link: EmailLink;
  onDone: () => void;
}) {
  const feedback = useFeedback();
  const [password, setPassword] = useState("");
  const reset = link.kind === "reset";
  const sendMut = useMutation({
    mutationFn: () =>
      reset
        ? apiFetch<unknown>("/api/v1/auth/password/reset", {
            method: "POST",
            body: JSON.stringify({
              token: link.token,
              password,
            } satisfies Schemas["PasswordResetRequest"]),
          })
        : apiFetch<unknown>("/api/v1/auth/verify-email", {
            method: "POST",
            body: JSON.stringify({
              token: link.token,
            } satisfies Schemas["VerifyEmailRequest"]),
          }),
    onSuccess: () =>
      feedback.done(
        reset
          ? "Palavra-passe alterada."
          : "Email confirmado. Já podes entrar.",
      ),
    onError: feedback.failed(
      "Esta ligação já foi usada ou expirou. Pede uma nova.",
    ),
  });
  return (
    <main className="flex min-h-screen items-center justify-center bg-slate-950 p-4">
      <form
        onSubmit={(e) => {
          e.preventDefault();
          if (!sendMut.isPending) sendMut.mutate();
        }}
        className={`w-full max-w-md space-y-4 ${cardClass}`}
      >
        <h1 className="text-xl font-bold text-white">
          {reset ? "Nova palavra-passe" : "Confirmar email"}
        </h1>
        <FeedbackBanner feedback={feedback} />
        {!sendMut.isSuccess && (
          <>
            {reset && (
              <Field label="Palavra-passe (mín. 12 caracteres)">
                <input
                  type="password"
                  autoComplete="new-password"
                  minLength={12}
                  maxLength={128}
                  required
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  className={inputClass}
                />
              </Field>
            )}
            <button
              type="submit"
              disabled={sendMut.isPending || (reset && password.length < 12)}
              className={primaryButton}
            >
              {reset ? "Guardar palavra-passe" : "Confirmar o meu email"}
            </button>
          </>
        )}
        <button type="button" onClick={onDone} className={smallButton}>
          Ir para a entrada
        </button>
      </form>
    </main>
  );
}

export function InvitationBanner({
  token,
  onAccepted,
  onDismiss,
}: {
  token: string;
  onAccepted: (orgId: string) => void;
  onDismiss: () => void;
}) {
  const feedback = useFeedback();
  const acceptMut = useMutation({
    mutationFn: () =>
      apiFetch<Schemas["AcceptInvitationResponse"]>(
        "/api/v1/invitations/accept",
        {
          method: "POST",
          body: JSON.stringify({
            token,
          } satisfies Schemas["AcceptInvitationRequest"]),
        },
      ),
    onSuccess: (r) => onAccepted(r.organizationId),
    onError: feedback.failed(
      "O convite já foi usado, expirou ou é para outro email.",
    ),
  });
  return (
    <section aria-label="Convite" className={`mb-4 space-y-3 ${cardClass}`}>
      <p className="text-sm text-white">
        Foste convidado para uma organização no Vigia.
      </p>
      <FeedbackBanner feedback={feedback} />
      <div className="flex gap-2">
        <button
          type="button"
          disabled={acceptMut.isPending}
          onClick={() => acceptMut.mutate()}
          className={primaryButton}
        >
          Aceitar convite
        </button>
        <button type="button" onClick={onDismiss} className={smallButton}>
          Agora não
        </button>
      </div>
    </section>
  );
}

export function CreateOrganization({
  onCreated,
}: {
  onCreated: (orgId: string) => void;
}) {
  const feedback = useFeedback();
  const [name, setName] = useState("");
  const slug = name
    .normalize("NFD")
    .toLowerCase()
    .replace(/[\u0300-\u036f]/g, "")
    .replace(/[^a-z0-9]+/g, "-")
    .slice(0, 63)
    .replace(/(^-|-$)/g, "");
  const createMut = useMutation({
    mutationFn: () =>
      apiFetch<Schemas["OrganizationResponse"]>("/api/v1/organizations", {
        method: "POST",
        body: JSON.stringify({
          name: name.trim(),
          slug,
        } satisfies Schemas["CreateOrganizationRequest"]),
      }),
    onSuccess: (o) => onCreated(o.id),
    onError: feedback.failed(
      "Não foi possível criar a organização. Experimenta outro nome.",
    ),
  });
  return (
    <form
      aria-label="Nova organização"
      onSubmit={(e) => {
        e.preventDefault();
        if (slug.length >= 3 && !createMut.isPending) createMut.mutate();
      }}
      className={`space-y-4 ${cardClass}`}
    >
      <FeedbackBanner feedback={feedback} />
      <div className="flex flex-wrap items-end gap-3">
        <Field label="Nome da organização">
          <input
            type="text"
            maxLength={120}
            value={name}
            onChange={(e) => setName(e.target.value)}
            className={inputClass}
          />
        </Field>
        <button
          type="submit"
          disabled={slug.length < 3 || createMut.isPending}
          className={primaryButton}
        >
          Criar organização
        </button>
      </div>
    </form>
  );
}

// AccountView turns on two-step sign-in, which owners and administrators need.
export function AccountView({ onChanged }: { onChanged: () => void }) {
  const feedback = useFeedback();
  const [code, setCode] = useState("");
  const setupMut = useMutation({
    mutationFn: () =>
      apiFetch<Schemas["MFASetupResponse"]>("/api/v1/auth/mfa/setup", {
        method: "POST",
      }),
    onSuccess: () => feedback.done(null),
    onError: feedback.failed(
      "Não foi possível começar. O MFA pode já estar activo.",
    ),
  });
  const verifyMut = useMutation({
    mutationFn: () =>
      apiFetch<Schemas["MFAVerifyResponse"]>("/api/v1/auth/mfa/verify", {
        method: "POST",
        body: JSON.stringify({
          code: code.trim(),
        } satisfies Schemas["MFAVerifyRequest"]),
      }),
    onSuccess: () => {
      setCode("");
      feedback.done("Autenticação em dois passos activa.");
      onChanged();
    },
    onError: feedback.failed("Código inválido."),
  });
  const codes = verifyMut.data?.recoveryCodes ?? [];
  return (
    <section
      aria-label="Autenticação em dois passos"
      className={`space-y-4 ${cardClass}`}
    >
      <h2 className="font-semibold text-white">Autenticação em dois passos</h2>
      <p className="text-sm text-slate-300">
        Obrigatória para proprietários e administradores. Usa uma aplicação de
        códigos no telemóvel.
      </p>
      <FeedbackBanner feedback={feedback} />
      {codes.length > 0 ? (
        <div className="space-y-2 text-sm text-amber-100">
          <p>
            Guarda estes códigos de recuperação. Cada um serve uma vez e não
            voltam a ser mostrados.
          </p>
          <ul
            aria-label="Códigos de recuperação"
            className="grid grid-cols-2 gap-1 rounded bg-slate-950 p-3 font-mono text-xs text-white"
          >
            {codes.map((c) => (
              <li key={c}>{c}</li>
            ))}
          </ul>
        </div>
      ) : setupMut.data ? (
        <form
          onSubmit={(e) => {
            e.preventDefault();
            if (code.trim() && !verifyMut.isPending) verifyMut.mutate();
          }}
          className="space-y-3 text-sm text-slate-200"
        >
          <p>Escreve esta chave na aplicação de códigos:</p>
          <code
            aria-label="Chave"
            className="block break-all rounded bg-slate-950 p-2 text-white"
          >
            {setupMut.data.secret}
          </code>
          <div className="flex flex-wrap items-end gap-3">
            <Field label="Código de 6 dígitos">
              <input
                type="text"
                inputMode="numeric"
                autoComplete="one-time-code"
                maxLength={6}
                value={code}
                onChange={(e) => setCode(e.target.value)}
                className={inputClass}
              />
            </Field>
            <button
              type="submit"
              disabled={code.trim().length !== 6 || verifyMut.isPending}
              className={primaryButton}
            >
              Activar
            </button>
          </div>
        </form>
      ) : (
        <button
          type="button"
          disabled={setupMut.isPending}
          onClick={() => setupMut.mutate()}
          className={primaryButton}
        >
          Configurar
        </button>
      )}
    </section>
  );
}
