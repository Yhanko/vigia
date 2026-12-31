import { useEffect, useRef, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { apiFetch, getErrorMessage } from "../api/client";
import { isWebAddress, type SSOResult } from "../lib/sso";
import { formatDateTime } from "../utils/format";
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
  type Schemas,
} from "./ui";
import { ErrorState, LoadingState, StatusBanner } from "./ViewState";

const REASONS: Readonly<Record<string, string>> = {
  expired: "O pedido expirou ou já foi usado. Começa outra vez.",
  domain_not_allowed:
    "O email que o fornecedor indicou não é de um domínio verificado desta organização.",
  rejected:
    "A resposta do fornecedor de identidade não foi aceite. Confirma a configuração dos dois lados.",
  rate_limited: "Demasiadas tentativas. Aguarda alguns minutos.",
};
const reasonText = (reason: string) =>
  REASONS[reason] ??
  "O fornecedor de identidade não respondeu. Tenta novamente dentro de instantes.";

// SSOCompleteView is where the identity provider leaves the browser.
export function SSOCompleteView({
  result,
  onAuthenticated,
  onMFA,
  onDone,
}: {
  result: SSOResult;
  onAuthenticated: () => void;
  onMFA: () => void;
  onDone: () => void;
}) {
  const sent = useRef(false);
  const exchangeMut = useMutation({
    mutationFn: (code: string) =>
      apiFetch<{ mfaRequired?: boolean }>("/api/v1/auth/sso/exchange", {
        method: "POST",
        body: JSON.stringify({
          code,
        } satisfies Schemas["SSOExchangeRequest"]),
      }),
    onSuccess: (r) => (r?.mfaRequired ? onMFA() : onAuthenticated()),
  });
  const { mutate } = exchangeMut;
  useEffect(() => {
    if (result.kind !== "code" || sent.current) return;
    sent.current = true; // the code works once
    mutate(result.code);
  }, [result, mutate]);

  const tested = result.kind === "test" && result.reason === "ok";
  const error =
    result.kind === "code"
      ? exchangeMut.isError &&
        getErrorMessage(exchangeMut.error, "Não foi possível entrar por SSO.")
      : !tested && reasonText(result.reason);
  return (
    <main className="flex min-h-screen items-center justify-center bg-slate-950 p-4">
      <div className={`w-full max-w-md space-y-4 ${cardClass}`}>
        <h1 className="text-xl font-bold text-white">
          {result.kind === "test" ? "Teste do SSO" : "Entrar com SSO"}
        </h1>
        {error ? (
          <ErrorState message={error} />
        ) : tested ? (
          <StatusBanner message="O teste passou. Fecha este separador e activa o SSO no Vigia." />
        ) : (
          <LoadingState message="A entrar…" />
        )}
        {(error || tested) && (
          <button type="button" onClick={onDone} className={smallButton}>
            Ir para a entrada
          </button>
        )}
      </div>
    </main>
  );
}

const emptyForm = {
  protocol: "oidc" as "oidc" | "saml",
  default_role: "viewer" as "viewer" | "member",
  oidc_issuer: "",
  oidc_client_id: "",
  oidc_client_secret: "",
  saml_idp_entity_id: "",
  saml_sso_url: "",
  saml_certificates: "",
};

// SSOSettings lets owners connect the identity provider of the company.
export function SSOSettings({ orgId }: { orgId: string }) {
  const base = `/api/v1/organizations/${orgId}/sso`;
  const settingsQ = useQuery({
    queryKey: ["sso", orgId],
    queryFn: () => apiFetch<Schemas["SSOSettings"]>(base),
  });
  return (
    <section
      aria-label="Entrada por SSO"
      className={`mt-6 space-y-6 ${cardClass}`}
    >
      <div>
        <h2 className="font-semibold text-white">Entrada por SSO</h2>
        <p className="mt-1 text-sm text-slate-300">
          Os membros entram com a conta da empresa. A palavra-passe continua a
          funcionar, também se o fornecedor falhar.
        </p>
      </div>
      <Loaded
        query={settingsQ}
        error="Não foi possível carregar a configuração do SSO."
      >
        {(s) => (
          <>
            <Domains base={base} orgId={orgId} domains={s.domains} />
            <Connection
              key={s.connection?.updated_at ?? "new"}
              base={base}
              orgId={orgId}
              settings={s}
            />
          </>
        )}
      </Loaded>
    </section>
  );
}

function Domains({
  base,
  orgId,
  domains,
}: {
  base: string;
  orgId: string;
  domains: Array<Schemas["SSODomain"]>;
}) {
  const feedback = useFeedback();
  const qc = useQueryClient();
  const [name, setName] = useState("");
  const changed = (message: string) => {
    feedback.done(message);
    void qc.invalidateQueries({ queryKey: ["sso", orgId] });
  };
  const addMut = useMutation({
    mutationFn: () =>
      apiFetch<Schemas["SSODomain"]>(`${base}/domains`, {
        method: "POST",
        body: JSON.stringify({
          domain: name.trim(),
        } satisfies Schemas["SSODomainRequest"]),
      }),
    onSuccess: () => {
      setName("");
      changed("Domínio adicionado. Cria agora o registo DNS.");
    },
    onError: feedback.failed(
      "Domínio inválido. Os de email público não servem.",
    ),
  });
  const verifyMut = useMutation({
    mutationFn: (id: string) =>
      apiFetch<Schemas["SSODomain"]>(`${base}/domains/${id}/verify`, {
        method: "POST",
      }),
    onSuccess: () => changed("Domínio verificado."),
    onError: feedback.failed("Não foi possível verificar o domínio."),
  });
  const removeMut = useMutation({
    mutationFn: (id: string) =>
      apiFetch<void>(`${base}/domains/${id}`, { method: "DELETE" }),
    onSuccess: () => changed("Domínio removido."),
    onError: feedback.failed("Não foi possível remover o domínio."),
  });
  return (
    <div className="space-y-3">
      <h3 className="text-sm font-semibold text-white">1. Domínios de email</h3>
      <FeedbackBanner feedback={feedback} />
      <ul className="space-y-3">
        {domains.map((d) => (
          <li
            key={d.id}
            className="space-y-2 rounded-lg bg-slate-950 p-3 text-sm text-slate-200"
          >
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-medium text-white">{d.domain}</span>
              <Badge
                tone={
                  d.failing_since ? "bad" : d.verified_at ? "good" : "warning"
                }
              >
                {d.failing_since
                  ? "Registo DNS em falta"
                  : d.verified_at
                    ? "Verificado"
                    : "Por verificar"}
              </Badge>
              <button
                type="button"
                disabled={verifyMut.isPending}
                onClick={() => verifyMut.mutate(d.id)}
                className={smallButton}
              >
                Verificar {d.domain}
              </button>
              <ConfirmButton
                label="Remover"
                confirm="Remover mesmo?"
                disabled={removeMut.isPending}
                onConfirm={() => removeMut.mutate(d.id)}
              />
            </div>
            {d.failing_since && (
              <p className="text-xs text-rose-200">
                Em falta desde {formatDateTime(d.failing_since)}. Ao fim de 7
                dias, o domínio deixa de contar.
              </p>
            )}
            {(!d.verified_at || d.failing_since) && (
              <CopyList
                items={[
                  ["Registo TXT, nome", d.record_name],
                  ["Registo TXT, valor", d.record_value],
                ]}
              />
            )}
          </li>
        ))}
      </ul>
      <form
        aria-label="Novo domínio"
        onSubmit={(e) => {
          e.preventDefault();
          if (name.trim() && !addMut.isPending) addMut.mutate();
        }}
        className="flex flex-wrap items-end gap-3"
      >
        <Field label="Domínio (exemplo.co.ao)">
          <input
            type="text"
            maxLength={253}
            value={name}
            onChange={(e) => setName(e.target.value)}
            className={inputClass}
          />
        </Field>
        <button
          type="submit"
          disabled={!name.trim() || addMut.isPending}
          className={primaryButton}
        >
          Adicionar domínio
        </button>
      </form>
    </div>
  );
}

function CopyList({ items }: { items: Array<[string, string]> }) {
  return (
    <dl className="space-y-1 text-xs">
      {items.map(([label, value]) => (
        <div key={label}>
          <dt className="text-slate-400">{label}</dt>
          <dd className="break-all font-mono text-white">{value}</dd>
        </div>
      ))}
    </dl>
  );
}

function Connection({
  base,
  orgId,
  settings,
}: {
  base: string;
  orgId: string;
  settings: Schemas["SSOSettings"];
}) {
  const { connection: current, service_provider: sp } = settings;
  const feedback = useFeedback();
  const qc = useQueryClient();
  const [form, setForm] = useState({
    ...emptyForm,
    ...(current && {
      protocol: current.protocol,
      default_role: current.default_role,
      oidc_issuer: current.oidc_issuer ?? "",
      oidc_client_id: current.oidc_client_id ?? "",
      saml_idp_entity_id: current.saml_idp_entity_id ?? "",
      saml_sso_url: current.saml_sso_url ?? "",
      saml_certificates: (current.saml_certificates ?? [])
        .map((c) => c.pem)
        .join(""),
    }),
  });
  const set =
    (field: keyof typeof emptyForm) =>
    (e: { target: { value: string } }): void =>
      setForm((f) => ({ ...f, [field]: e.target.value }));
  const reload = () => void qc.invalidateQueries({ queryKey: ["sso", orgId] });

  const saveMut = useMutation({
    mutationFn: () => {
      const { protocol, default_role } = form;
      const body: Schemas["SSOConnectionRequest"] =
        protocol === "oidc"
          ? {
              protocol,
              default_role,
              oidc_issuer: form.oidc_issuer.trim(),
              oidc_client_id: form.oidc_client_id.trim(),
              ...(form.oidc_client_secret && {
                oidc_client_secret: form.oidc_client_secret,
              }),
            }
          : {
              protocol,
              default_role,
              saml_idp_entity_id: form.saml_idp_entity_id.trim(),
              saml_sso_url: form.saml_sso_url.trim(),
              saml_certificates: form.saml_certificates,
            };
      return apiFetch<Schemas["SSOConnection"]>(base, {
        method: "PUT",
        body: JSON.stringify(body),
      });
    },
    onSuccess: reload,
    onError: feedback.failed(
      "Confirma os campos. Ao mudar de fornecedor, o segredo é obrigatório.",
    ),
  });
  const testMut = useMutation({
    mutationFn: () =>
      apiFetch<Schemas["SSORedirect"]>(`${base}/test`, { method: "POST" }),
    onSuccess: () => feedback.done(null),
    onError: feedback.failed("Não foi possível começar o teste."),
  });
  const actionMut = useMutation({
    mutationFn: (action: "activate" | "deactivate" | "delete") =>
      action === "delete"
        ? apiFetch<unknown>(base, { method: "DELETE" })
        : apiFetch<unknown>(`${base}/${action}`, { method: "POST" }),
    onSuccess: reload,
    onError: feedback.failed(
      "Para activar, verifica um domínio e faz um teste com sucesso.",
    ),
  });
  const testAddress = testMut.data?.redirect_url ?? "";
  const oidc = form.protocol === "oidc";
  const text = (label: string, field: keyof typeof emptyForm, max: number) => (
    <Field label={label}>
      <input
        type="text"
        maxLength={max}
        value={form[field]}
        onChange={set(field)}
        className={inputClass}
      />
    </Field>
  );
  return (
    <>
      <div className="space-y-3">
        <h3 className="text-sm font-semibold text-white">
          2. Fornecedor de identidade
        </h3>
        <FeedbackBanner feedback={feedback} />
        <form
          aria-label="Fornecedor de identidade"
          onSubmit={(e) => {
            e.preventDefault();
            if (!saveMut.isPending) saveMut.mutate();
          }}
          className="space-y-3"
        >
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="Protocolo">
              <select
                value={form.protocol}
                onChange={set("protocol")}
                className={inputClass}
              >
                <option value="oidc">OpenID Connect</option>
                <option value="saml">SAML 2.0</option>
              </select>
            </Field>
            <Field label="Papel de quem entra pela primeira vez">
              <select
                value={form.default_role}
                onChange={set("default_role")}
                className={inputClass}
              >
                <option value="viewer">Leitor</option>
                <option value="member">Membro</option>
              </select>
            </Field>
            {oidc ? (
              <>
                {text("Issuer (https://…)", "oidc_issuer", 512)}
                {text("Client ID", "oidc_client_id", 255)}
                <Field
                  label={
                    current?.protocol === "oidc"
                      ? "Client secret (vazio mantém o actual)"
                      : "Client secret"
                  }
                >
                  <input
                    type="password"
                    autoComplete="off"
                    maxLength={1024}
                    value={form.oidc_client_secret}
                    onChange={set("oidc_client_secret")}
                    className={inputClass}
                  />
                </Field>
              </>
            ) : (
              <>
                {text("Entity ID do fornecedor", "saml_idp_entity_id", 1024)}
                {text("URL de SSO (https://…)", "saml_sso_url", 2048)}
                <Field label="Certificados de assinatura (PEM)">
                  <textarea
                    rows={5}
                    value={form.saml_certificates}
                    onChange={set("saml_certificates")}
                    className={`font-mono ${inputClass}`}
                  />
                </Field>
              </>
            )}
          </div>
          <CopyList
            items={
              oidc
                ? [
                    [
                      "Endereço de regresso (redirect URI)",
                      sp.oidc_redirect_uri,
                    ],
                  ]
                : [
                    ["Entity ID do Vigia", sp.saml_entity_id],
                    ["Endereço ACS", sp.saml_acs_url],
                  ]
            }
          />
          <button
            type="submit"
            disabled={saveMut.isPending}
            className={primaryButton}
          >
            Guardar fornecedor
          </button>
        </form>
      </div>
      {current && (
        <div className="space-y-3">
          <h3 className="text-sm font-semibold text-white">
            3. Testar e activar
          </h3>
          <div className="flex flex-wrap items-center gap-2">
            <Badge tone={current.status === "active" ? "good" : "neutral"}>
              {current.status === "active" ? "Activo" : "Desligado"}
            </Badge>
            <Badge tone={current.tested ? "good" : "warning"}>
              {current.tested ? "Testado" : "Por testar"}
            </Badge>
            <button
              type="button"
              disabled={testMut.isPending}
              onClick={() => testMut.mutate()}
              className={smallButton}
            >
              Preparar teste
            </button>
            <button type="button" onClick={reload} className={smallButton}>
              Actualizar estado
            </button>
            {current.status === "active" ? (
              <ConfirmButton
                label="Desactivar SSO"
                confirm="Desactivar mesmo?"
                disabled={actionMut.isPending}
                onConfirm={() => actionMut.mutate("deactivate")}
              />
            ) : (
              <button
                type="button"
                disabled={actionMut.isPending || !current.tested}
                onClick={() => actionMut.mutate("activate")}
                className={primaryButton}
              >
                Activar SSO
              </button>
            )}
            <ConfirmButton
              label="Apagar configuração"
              confirm="Apagar mesmo?"
              disabled={actionMut.isPending}
              onConfirm={() => actionMut.mutate("delete")}
            />
          </div>
          {isWebAddress(testAddress) && (
            <p className="text-sm text-slate-200">
              <a
                href={testAddress}
                target="_blank"
                rel="noopener noreferrer"
                className="text-indigo-300 underline"
              >
                Abrir o teste noutro separador
              </a>{" "}
              (válido 10 minutos). No fim, volta aqui e actualiza o estado.
            </p>
          )}
        </div>
      )}
    </>
  );
}
