import { useState } from "react";
import { useForm } from "react-hook-form";
import { z } from "zod";
import { zodResolver } from "@hookform/resolvers/zod";
import { apiFetch, APIError } from "../api/client";

const loginSchema = z.object({
  email: z.string().email("Email inválido"),
  password: z.string().min(12, "A password deve ter pelo menos 12 caracteres"),
});

const registerSchema = z.object({
  name: z.string().min(2, "Nome obrigatório"),
  email: z.string().email("Email inválido"),
  password: z.string().min(12, "Mínimo de 12 caracteres"),
});

const forgotSchema = z.object({
  email: z.string().email("Email inválido"),
});

const mfaSchema = z.object({
  code: z.string().regex(/^\d{6}$/, "Introduz o código de 6 dígitos"),
});

type Mode = "login" | "register" | "forgot" | "mfa";

export function AuthView({ onAuthenticated }: { onAuthenticated: () => void }) {
  const [mode, setMode] = useState<Mode>("login");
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
      setErrorMsg(
        err instanceof APIError ? err.message : "Falha ao iniciar sessão.",
      );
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
      setErrorMsg(err instanceof APIError ? err.message : "Falha no registo.");
    }
  });

  const handleForgot = forgotForm.handleSubmit(async (data) => {
    setErrorMsg(null);
    try {
      await apiFetch("/api/v1/auth/password/forgot", {
        method: "POST",
        body: JSON.stringify(data),
      });
      setFeedback("Se o email existir, enviámos instruções de recuperação.");
    } catch (err) {
      setErrorMsg(
        err instanceof APIError ? err.message : "Erro ao pedir recuperação.",
      );
    }
  });

  const handleMFA = mfaForm.handleSubmit(async (data) => {
    setErrorMsg(null);
    try {
      await apiFetch("/api/v1/auth/mfa/verify", {
        method: "POST",
        body: JSON.stringify(data),
      });
      onAuthenticated();
    } catch (err) {
      setErrorMsg(
        err instanceof APIError ? err.message : "Código MFA inválido.",
      );
    }
  });

  return (
    <div className="min-h-screen flex items-center justify-center bg-slate-950 p-4">
      <div className="w-full max-w-md rounded-2xl border border-slate-800 bg-slate-900 p-8 shadow-2xl">
        <div className="mb-6">
          <h1 className="text-2xl font-bold tracking-tight text-white">
            Vigia
          </h1>
          <p className="text-sm text-slate-400">
            Monitorização de erros e alertas em tempo real
          </p>
        </div>

        {feedback && (
          <div className="mb-4 rounded-lg border border-emerald-700 bg-emerald-950/60 p-3 text-sm text-emerald-200">
            {feedback}
          </div>
        )}
        {errorMsg && (
          <div className="mb-4 rounded-lg border border-rose-700 bg-rose-950/60 p-3 text-sm text-rose-200">
            {errorMsg}
          </div>
        )}

        {mode === "login" && (
          <form onSubmit={handleLogin} className="space-y-4">
            <div>
              <label className="block text-sm font-medium text-slate-300">
                Email
              </label>
              <input
                type="email"
                {...loginForm.register("email")}
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
              />
              {loginForm.formState.errors.email && (
                <p className="mt-1 text-xs text-rose-400">
                  {loginForm.formState.errors.email.message}
                </p>
              )}
            </div>
            <div>
              <label className="block text-sm font-medium text-slate-300">
                Password
              </label>
              <input
                type="password"
                {...loginForm.register("password")}
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
              />
              {loginForm.formState.errors.password && (
                <p className="mt-1 text-xs text-rose-400">
                  {loginForm.formState.errors.password.message}
                </p>
              )}
            </div>
            <button
              type="submit"
              className="w-full rounded-lg bg-indigo-600 px-4 py-2 text-sm font-semibold text-white hover:bg-indigo-500"
            >
              Entrar
            </button>
            <div className="flex justify-between text-xs text-slate-400">
              <button
                type="button"
                onClick={() => setMode("register")}
                className="hover:text-white"
              >
                Criar conta
              </button>
              <button
                type="button"
                onClick={() => setMode("forgot")}
                className="hover:text-white"
              >
                Esqueci-me da password
              </button>
            </div>
          </form>
        )}

        {mode === "register" && (
          <form onSubmit={handleRegister} className="space-y-4">
            <div>
              <label className="block text-sm font-medium text-slate-300">
                Nome
              </label>
              <input
                type="text"
                {...regForm.register("name")}
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
              />
            </div>
            <div>
              <label className="block text-sm font-medium text-slate-300">
                Email
              </label>
              <input
                type="email"
                {...regForm.register("email")}
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
              />
            </div>
            <div>
              <label className="block text-sm font-medium text-slate-300">
                Password (mín. 12 caracteres)
              </label>
              <input
                type="password"
                {...regForm.register("password")}
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
              />
            </div>
            <button
              type="submit"
              className="w-full rounded-lg bg-indigo-600 px-4 py-2 text-sm font-semibold text-white hover:bg-indigo-500"
            >
              Criar conta
            </button>
            <button
              type="button"
              onClick={() => setMode("login")}
              className="text-xs text-slate-400 hover:text-white"
            >
              Já tenho conta
            </button>
          </form>
        )}

        {mode === "forgot" && (
          <form onSubmit={handleForgot} className="space-y-4">
            <div>
              <label className="block text-sm font-medium text-slate-300">
                Email da conta
              </label>
              <input
                type="email"
                {...forgotForm.register("email")}
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
              />
            </div>
            <button
              type="submit"
              className="w-full rounded-lg bg-indigo-600 px-4 py-2 text-sm font-semibold text-white hover:bg-indigo-500"
            >
              Enviar link de recuperação
            </button>
            <button
              type="button"
              onClick={() => setMode("login")}
              className="text-xs text-slate-400 hover:text-white"
            >
              Voltar ao login
            </button>
          </form>
        )}

        {mode === "mfa" && (
          <form onSubmit={handleMFA} className="space-y-4">
            <div>
              <label className="block text-sm font-medium text-slate-300">
                Código TOTP (6 dígitos)
              </label>
              <input
                type="text"
                inputMode="numeric"
                maxLength={6}
                {...mfaForm.register("code")}
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white tracking-widest"
              />
            </div>
            <button
              type="submit"
              className="w-full rounded-lg bg-indigo-600 px-4 py-2 text-sm font-semibold text-white hover:bg-indigo-500"
            >
              Confirmar MFA
            </button>
          </form>
        )}
      </div>
    </div>
  );
}
