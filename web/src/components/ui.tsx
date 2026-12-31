import { useState, type ReactNode } from "react";
import { useMutation, type UseQueryResult } from "@tanstack/react-query";
import { APIError, apiFetch, getErrorMessage } from "../api/client";
import type { components } from "../api/schema";
import { leaveTo } from "../lib/sso";
import { ErrorState, LoadingState, StatusBanner } from "./ViewState";

export type Schemas = components["schemas"];

export const inputClass =
  "rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white";
export const primaryButton =
  "rounded-lg bg-indigo-600 px-4 py-2 text-sm font-semibold text-white hover:bg-indigo-500 disabled:opacity-50";
export const smallButton =
  "rounded-lg bg-slate-800 px-3 py-1.5 text-xs font-medium text-white hover:bg-slate-700 disabled:opacity-50";
export const cardClass = "rounded-xl border border-slate-800 bg-slate-900 p-5";

export function Field({
  label,
  children,
}: {
  label: string;
  children: ReactNode;
}) {
  return (
    <label className="flex min-w-0 flex-col gap-1 text-xs text-slate-300">
      {label}
      {children}
    </label>
  );
}

// Loaded shows the loading and error states of a query, then its data.
export function Loaded<T>({
  query,
  error,
  children,
}: {
  query: UseQueryResult<T>;
  error: string;
  children: (data: T) => ReactNode;
}) {
  if (query.isError) {
    return (
      <ErrorState
        message={getErrorMessage(query.error, error)}
        onRetry={() => void query.refetch()}
      />
    );
  }
  return query.data === undefined ? (
    <LoadingState />
  ) : (
    <>{children(query.data)}</>
  );
}

export interface Feedback {
  error: string | null;
  message: string | null;
  reauth: boolean;
  done: (message: string | null) => void;
  failed: (fallback: string) => (err: unknown) => void;
}

export function useFeedback(): Feedback {
  const [state, setState] = useState<{
    error: string | null;
    message: string | null;
    reauth: boolean;
  }>({ error: null, message: null, reauth: false });
  return {
    ...state,
    done: (message) => setState({ error: null, message, reauth: false }),
    failed: (fallback) => (err) =>
      setState({
        error: getErrorMessage(err, fallback),
        message: null,
        reauth: err instanceof APIError && err.code === "REAUTH_REQUIRED",
      }),
  };
}

// SSOStartForm sends the browser to the identity provider of the company.
export function SSOStartForm({
  label,
  reauthenticate = false,
}: {
  label: string;
  reauthenticate?: boolean;
}) {
  const [email, setEmail] = useState("");
  const startMut = useMutation({
    mutationFn: () =>
      apiFetch<Schemas["SSORedirect"]>("/api/v1/auth/sso/start", {
        method: "POST",
        body: JSON.stringify({
          email: email.trim(),
          reauthenticate,
        } satisfies Schemas["SSOStartRequest"]),
      }),
    onSuccess: (r) => leaveTo(r.redirect_url),
  });
  return (
    <form
      aria-label={label}
      onSubmit={(e) => {
        e.preventDefault();
        if (email.trim() && !startMut.isPending) startMut.mutate();
      }}
      className="space-y-3"
    >
      {startMut.isError && (
        <ErrorState
          message={getErrorMessage(
            startMut.error,
            "Não foi possível começar a entrada por SSO.",
          )}
        />
      )}
      <div className="flex flex-wrap items-end gap-3">
        <Field label="Email da empresa">
          <input
            type="email"
            autoComplete="email"
            maxLength={254}
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            className={inputClass}
          />
        </Field>
        <button
          type="submit"
          disabled={!email.trim() || startMut.isPending}
          className={primaryButton}
        >
          {label}
        </button>
      </div>
    </form>
  );
}

// FeedbackBanner shows the result of the last action. When the API asks for a
// recent sign-in, it asks for the password on the spot.
export function FeedbackBanner({ feedback }: { feedback: Feedback }) {
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const reauthMut = useMutation({
    mutationFn: () =>
      apiFetch<unknown>("/api/v1/auth/reauth", {
        method: "POST",
        body: JSON.stringify({
          password,
          ...(code.trim() ? { code: code.trim() } : {}),
        } satisfies Schemas["ReauthRequest"]),
      }),
    onSuccess: () => {
      setPassword("");
      setCode("");
      feedback.done("Sessão confirmada. Repete agora a acção.");
    },
  });
  if (feedback.reauth) {
    return (
      <div className="space-y-3 rounded-xl border border-amber-700 bg-amber-950/40 p-4">
        <form
          aria-label="Confirmar sessão"
          onSubmit={(e) => {
            e.preventDefault();
            if (password && !reauthMut.isPending) reauthMut.mutate();
          }}
          className="space-y-3"
        >
          <p className="text-sm text-amber-100">
            Esta acção exige uma autenticação recente. Confirma a palavra-passe.
          </p>
          {reauthMut.isError && (
            <ErrorState
              message={getErrorMessage(
                reauthMut.error,
                "Não foi possível confirmar a sessão.",
              )}
            />
          )}
          <div className="flex flex-wrap items-end gap-3">
            <Field label="Palavra-passe">
              <input
                type="password"
                autoComplete="current-password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className={inputClass}
              />
            </Field>
            <Field label="Código MFA (se activo)">
              <input
                type="text"
                inputMode="numeric"
                autoComplete="one-time-code"
                maxLength={12}
                value={code}
                onChange={(e) => setCode(e.target.value)}
                className={inputClass}
              />
            </Field>
            <button
              type="submit"
              disabled={!password || reauthMut.isPending}
              className={primaryButton}
            >
              Confirmar
            </button>
          </div>
        </form>
        <details className="text-sm text-amber-100">
          <summary className="cursor-pointer">Entro por SSO</summary>
          <SSOStartForm label="Confirmar com SSO" reauthenticate />
        </details>
      </div>
    );
  }
  if (feedback.error) return <ErrorState message={feedback.error} />;
  return feedback.message ? <StatusBanner message={feedback.message} /> : null;
}

// ConfirmButton asks for a second click before an action that cannot be undone.
export function ConfirmButton({
  label,
  confirm,
  disabled,
  onConfirm,
}: {
  label: string;
  confirm: string;
  disabled?: boolean;
  onConfirm: () => void;
}) {
  const [asking, setAsking] = useState(false);
  return (
    <button
      type="button"
      disabled={disabled}
      onBlur={() => setAsking(false)}
      onClick={() => {
        if (asking) onConfirm();
        setAsking(!asking);
      }}
      className={smallButton}
    >
      {asking ? confirm : label}
    </button>
  );
}

const TONES = {
  good: "border-emerald-600 text-emerald-200",
  warning: "border-amber-600 text-amber-200",
  bad: "border-rose-600 text-rose-200",
  neutral: "border-slate-600 text-slate-300",
};

export function Badge({
  tone,
  children,
}: {
  tone: keyof typeof TONES;
  children: ReactNode;
}) {
  return (
    <span
      className={`rounded-full border px-2 py-0.5 text-xs font-medium ${TONES[tone]}`}
    >
      {children}
    </span>
  );
}

export function severityTone(severity: string): keyof typeof TONES {
  return severity === "critical"
    ? "bad"
    : severity === "warning"
      ? "warning"
      : "neutral";
}
