import { useState } from "react";
import { useForm } from "react-hook-form";
import { z } from "zod";
import { zodResolver } from "@hookform/resolvers/zod";
import { apiFetch, getErrorMessage } from "../api/client";
import { SSOStartForm } from "./ui";

const loginSchema = z.object({
  email: z.string().email("Email inválido"),
  password: z
    .string()
    .min(12, "A palavra-passe deve ter pelo menos 12 caracteres"),
});

const registerSchema = z.object({
  name: z.string().min(2, "Nome obrigatório (mín. 2 caracteres)"),
  email: z.string().email("Email inválido"),
  password: z.string().min(12, "Mínimo de 12 caracteres"),
});

const forgotSchema = z.object({
  email: z.string().email("Email inválido"),
});

const mfaSchema = z.object({
  code: z
    .string()
    .trim()
    .regex(
      /^(\d{6}|\S{16,32})$/,
      "Introduz o código de 6 dígitos ou um código de recuperação",
    ),
});

type Mode = "login" | "register" | "forgot" | "mfa" | "sso";

export function AuthView({
  onAuthenticated,
  initialMode = "login",
}: {
  onAuthenticated: () => void;
  initialMode?: Mode;
}) {
  const [mode, setMode] = useState<Mode>(initialMode);
  const [feedback, setFeedback] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const loginForm = useForm<z.infer<typeof loginSchema>>({
    resolver: zodResolver(loginSchema),
  });
  const regForm = useForm<z.infer<typeof registerSchema>>({
    resolver: zodResolver(registerSchema),
  });
  const forgotForm = useForm<z.infer<typeof forgotSchema>>({
    resolver: zodResolver(forgotSchema),
  });
  const mfaForm = useForm<z.infer<typeof mfaSchema>>({
    resolver: zodResolver(mfaSchema),
  });

  const switchMode = (next: Mode) => {
    setErrorMsg(null);
    setFeedback(null);
    setMode(next);
  };

  const handleLogin = loginForm.handleSubmit(async (data) => {
    setErrorMsg(null);
    setFeedback(null);
    try {
      const res = await apiFetch<{ mfaRequired?: boolean }>(
        "/api/v1/auth/login",
        {
          method: "POST",
          body: JSON.stringify(data),
        },
      );
      if (res?.mfaRequired) {
        setMode("mfa");
        return;
      }
      onAuthenticated();
    } catch (err) {
      setErrorMsg(getErrorMessage(err, "Falha ao iniciar sessão."));
    }
  });

  const handleRegister = regForm.handleSubmit(async (data) => {
    setErrorMsg(null);
    setFeedback(null);
    try {
      await apiFetch("/api/v1/auth/register", {
        method: "POST",
        body: JSON.stringify(data),
      });
      setFeedback(
        "Conta criada. Verifica o teu email para activar a conta antes de entrar.",
      );
      setMode("login");
    } catch (err) {
      setErrorMsg(getErrorMessage(err, "Falha no registo."));
    }
  });

  const handleForgot = forgotForm.handleSubmit(async (data) => {
    setErrorMsg(null);
    setFeedback(null);
    try {
      await apiFetch("/api/v1/auth/password/forgot", {
        method: "POST",
        body: JSON.stringify(data),
      });
      setFeedback("Se o email existir, enviámos instruções de recuperação.");
    } catch (err) {
      setErrorMsg(getErrorMessage(err, "Erro ao pedir recuperação."));
    }
  });

  const handleMFA = mfaForm.handleSubmit(async (data) => {
    setErrorMsg(null);
    try {
      await apiFetch("/api/v1/auth/mfa/verify", {
        method: "POST",
        body: JSON.stringify(
          data.code.length === 6 ? data : { recoveryCode: data.code },
        ),
      });
      onAuthenticated();
    } catch (err) {
      setErrorMsg(getErrorMessage(err, "Código MFA inválido."));
    }
  });

  return (
    <main className="min-h-screen flex items-center justify-center bg-slate-950 p-4">
      <div className="w-full max-w-md rounded-2xl border border-slate-800 bg-slate-900 p-8 shadow-2xl">
        <div className="mb-6">
          <h1 className="text-2xl font-bold tracking-tight text-white">
            Vigia
          </h1>
          <p className="text-sm text-slate-300">
            Monitorização de erros e alertas em tempo real
          </p>
        </div>

        {feedback && (
          <div
            role="status"
            className="mb-4 rounded-lg border border-emerald-700 bg-emerald-950/60 p-3 text-sm text-emerald-100"
          >
            {feedback}
          </div>
        )}
        {errorMsg && (
          <div
            role="alert"
            className="mb-4 rounded-lg border border-rose-700 bg-rose-950/60 p-3 text-sm text-rose-100"
          >
            {errorMsg}
          </div>
        )}

        {mode === "login" && (
          <form onSubmit={handleLogin} className="space-y-4" noValidate>
            <div>
              <label
                htmlFor="login-email"
                className="block text-sm font-medium text-slate-200"
              >
                Email
              </label>
              <input
                id="login-email"
                type="email"
                autoComplete="email"
                aria-invalid={Boolean(loginForm.formState.errors.email)}
                {...loginForm.register("email")}
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
              />
              {loginForm.formState.errors.email && (
                <p role="alert" className="mt-1 text-xs text-rose-300">
                  {loginForm.formState.errors.email.message}
                </p>
              )}
            </div>
            <div>
              <label
                htmlFor="login-password"
                className="block text-sm font-medium text-slate-200"
              >
                Palavra-passe
              </label>
              <input
                id="login-password"
                type="password"
                autoComplete="current-password"
                aria-invalid={Boolean(loginForm.formState.errors.password)}
                {...loginForm.register("password")}
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
              />
              {loginForm.formState.errors.password && (
                <p role="alert" className="mt-1 text-xs text-rose-300">
                  {loginForm.formState.errors.password.message}
                </p>
              )}
            </div>
            <button
              type="submit"
              disabled={loginForm.formState.isSubmitting}
              className="w-full rounded-lg bg-indigo-600 px-4 py-2 text-sm font-semibold text-white hover:bg-indigo-500 disabled:opacity-50"
            >
              {loginForm.formState.isSubmitting ? "A entrar…" : "Entrar"}
            </button>
            <div className="flex justify-between text-xs text-slate-300">
              <button
                type="button"
                onClick={() => switchMode("register")}
                className="hover:text-white underline-offset-2 hover:underline"
              >
                Criar conta
              </button>
              <button
                type="button"
                onClick={() => switchMode("forgot")}
                className="hover:text-white underline-offset-2 hover:underline"
              >
                Esqueci-me da palavra-passe
              </button>
            </div>
          </form>
        )}

        {mode === "login" && (
          <button
            type="button"
            onClick={() => switchMode("sso")}
            className="mt-4 w-full rounded-lg border border-slate-700 px-4 py-2 text-sm font-medium text-slate-200 hover:bg-slate-800"
          >
            Entrar com a conta da empresa (SSO)
          </button>
        )}

        {mode === "sso" && (
          <div className="space-y-4">
            <p className="text-sm text-slate-300">
              Escreve o teu email. Vais entrar na página da tua empresa.
            </p>
            <SSOStartForm label="Continuar com SSO" />
            <button
              type="button"
              onClick={() => switchMode("login")}
              className="text-xs text-slate-300 hover:text-white underline-offset-2 hover:underline"
            >
              Voltar ao início de sessão
            </button>
          </div>
        )}

        {mode === "register" && (
          <form onSubmit={handleRegister} className="space-y-4" noValidate>
            <div>
              <label
                htmlFor="register-name"
                className="block text-sm font-medium text-slate-200"
              >
                Nome
              </label>
              <input
                id="register-name"
                type="text"
                autoComplete="name"
                aria-invalid={Boolean(regForm.formState.errors.name)}
                {...regForm.register("name")}
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
              />
              {regForm.formState.errors.name && (
                <p role="alert" className="mt-1 text-xs text-rose-300">
                  {regForm.formState.errors.name.message}
                </p>
              )}
            </div>
            <div>
              <label
                htmlFor="register-email"
                className="block text-sm font-medium text-slate-200"
              >
                Email
              </label>
              <input
                id="register-email"
                type="email"
                autoComplete="email"
                aria-invalid={Boolean(regForm.formState.errors.email)}
                {...regForm.register("email")}
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
              />
              {regForm.formState.errors.email && (
                <p role="alert" className="mt-1 text-xs text-rose-300">
                  {regForm.formState.errors.email.message}
                </p>
              )}
            </div>
            <div>
              <label
                htmlFor="register-password"
                className="block text-sm font-medium text-slate-200"
              >
                Palavra-passe (mín. 12 caracteres)
              </label>
              <input
                id="register-password"
                type="password"
                autoComplete="new-password"
                aria-invalid={Boolean(regForm.formState.errors.password)}
                {...regForm.register("password")}
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
              />
              {regForm.formState.errors.password && (
                <p role="alert" className="mt-1 text-xs text-rose-300">
                  {regForm.formState.errors.password.message}
                </p>
              )}
            </div>
            <button
              type="submit"
              disabled={regForm.formState.isSubmitting}
              className="w-full rounded-lg bg-indigo-600 px-4 py-2 text-sm font-semibold text-white hover:bg-indigo-500 disabled:opacity-50"
            >
              {regForm.formState.isSubmitting
                ? "A criar conta…"
                : "Criar conta"}
            </button>
            <button
              type="button"
              onClick={() => switchMode("login")}
              className="text-xs text-slate-300 hover:text-white underline-offset-2 hover:underline"
            >
              Já tenho conta
            </button>
          </form>
        )}

        {mode === "forgot" && (
          <form onSubmit={handleForgot} className="space-y-4" noValidate>
            <div>
              <label
                htmlFor="forgot-email"
                className="block text-sm font-medium text-slate-200"
              >
                Email da conta
              </label>
              <input
                id="forgot-email"
                type="email"
                autoComplete="email"
                aria-invalid={Boolean(forgotForm.formState.errors.email)}
                {...forgotForm.register("email")}
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
              />
              {forgotForm.formState.errors.email && (
                <p role="alert" className="mt-1 text-xs text-rose-300">
                  {forgotForm.formState.errors.email.message}
                </p>
              )}
            </div>
            <button
              type="submit"
              disabled={forgotForm.formState.isSubmitting}
              className="w-full rounded-lg bg-indigo-600 px-4 py-2 text-sm font-semibold text-white hover:bg-indigo-500 disabled:opacity-50"
            >
              {forgotForm.formState.isSubmitting
                ? "A enviar…"
                : "Enviar ligação de recuperação"}
            </button>
            <button
              type="button"
              onClick={() => switchMode("login")}
              className="text-xs text-slate-300 hover:text-white underline-offset-2 hover:underline"
            >
              Voltar ao início de sessão
            </button>
          </form>
        )}

        {mode === "mfa" && (
          <form onSubmit={handleMFA} className="space-y-4" noValidate>
            <div>
              <label
                htmlFor="mfa-code"
                className="block text-sm font-medium text-slate-200"
              >
                Código de 6 dígitos ou de recuperação
              </label>
              <input
                id="mfa-code"
                type="text"
                autoComplete="one-time-code"
                maxLength={32}
                aria-invalid={Boolean(mfaForm.formState.errors.code)}
                {...mfaForm.register("code")}
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white tracking-widest"
              />
              {mfaForm.formState.errors.code && (
                <p role="alert" className="mt-1 text-xs text-rose-300">
                  {mfaForm.formState.errors.code.message}
                </p>
              )}
            </div>
            <button
              type="submit"
              disabled={mfaForm.formState.isSubmitting}
              className="w-full rounded-lg bg-indigo-600 px-4 py-2 text-sm font-semibold text-white hover:bg-indigo-500 disabled:opacity-50"
            >
              {mfaForm.formState.isSubmitting
                ? "A confirmar…"
                : "Confirmar MFA"}
            </button>
            <button
              type="button"
              onClick={() => switchMode("login")}
              className="text-xs text-slate-300 hover:text-white underline-offset-2 hover:underline"
            >
              Voltar ao início de sessão
            </button>
          </form>
        )}
      </div>
    </main>
  );
}
