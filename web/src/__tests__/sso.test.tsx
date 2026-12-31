import { afterEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { App } from "../App";
import { SSOSettings } from "../components/SSOViews";
import * as sso from "../lib/sso";

const wrap = (ui: React.ReactElement) =>
  render(
    <QueryClientProvider
      client={
        new QueryClient({ defaultOptions: { queries: { retry: false } } })
      }
    >
      {ui}
    </QueryClientProvider>,
  );

function serve(
  answer: (path: string, method: string) => { status?: number; body: unknown },
) {
  const calls: Array<{ path: string; method: string; body: unknown }> = [];
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    const [path, method] = [String(input), init?.method ?? "GET"];
    if (method !== "GET") {
      const body = init?.body ? JSON.parse(String(init.body)) : undefined;
      calls.push({ path, method, body });
    }
    const { status = 200, body } = answer(path, method);
    return new Response(JSON.stringify(body), { status });
  });
  return calls;
}

const signedOut = {
  status: 401,
  body: { error: { code: "UNAUTHENTICATED" } },
};

afterEach(() => {
  vi.restoreAllMocks();
  window.history.replaceState(null, "", "/");
  document.cookie = "vigia_csrf=; max-age=0";
});

describe("return from the identity provider", () => {
  it("reads the result only on its own page", () => {
    const at = (path: string) =>
      sso.parseSSOResult(
        new URL(path, "http://localhost") as unknown as Location,
      );
    expect(at("/#code=a")).toBeNull();
    expect(at("/sso/complete#code=a")).toEqual({ kind: "code", code: "a" });
    expect(at("/sso/complete#test=ok")).toEqual({ kind: "test", reason: "ok" });
    expect(at("/sso/complete")).toEqual({ kind: "error", reason: "expired" });
  });

  it("refuses to leave for anything that is not https", () => {
    expect(sso.isWebAddress("https://idp.example/x")).toBe(true);
    expect(sso.isWebAddress("javascript:alert(1)")).toBe(false);
    expect(sso.isWebAddress("")).toBe(false);
  });

  it("sends the code once, hides it, and asks for the second factor", async () => {
    window.history.replaceState(null, "", "/sso/complete#code=secret");
    const calls = serve((path) =>
      path.endsWith("/exchange")
        ? { status: 202, body: { mfaRequired: true, csrfToken: "x" } }
        : signedOut,
    );
    wrap(<App />);
    expect(window.location.href).not.toContain("secret");
    await screen.findByLabelText(/Código de 6 dígitos/);
    expect(calls).toEqual([
      {
        path: "/api/v1/auth/sso/exchange",
        method: "POST",
        body: { code: "secret" },
      },
    ]);
  });

  it("explains a refusal without what the provider said", async () => {
    window.history.replaceState(null, "", "/sso/complete#error=rejected");
    serve(() => signedOut);
    wrap(<App />);
    await screen.findByText(/não foi aceite/);
    fireEvent.click(screen.getByText("Ir para a entrada"));
    await screen.findByText("Entrar");
  });
});

describe("start of a login", () => {
  it("sends the browser to the provider of the email", async () => {
    const leave = vi.spyOn(window.URL, "canParse").mockReturnValue(false);
    const calls = serve((path) =>
      path.endsWith("/start")
        ? { body: { redirect_url: "https://idp.example/x" } }
        : signedOut,
    );
    wrap(<App />);
    fireEvent.click(await screen.findByText(/conta da empresa/));
    fireEvent.change(screen.getByLabelText("Email da empresa"), {
      target: { value: "ana@acme.example" },
    });
    fireEvent.click(screen.getByText("Continuar com SSO"));
    await waitFor(() =>
      expect(leave).toHaveBeenCalledWith("https://idp.example/x"),
    );
    expect(calls[0].body).toEqual({
      email: "ana@acme.example",
      reauthenticate: false,
    });
  });
});

describe("configuration by the owner", () => {
  const settings = {
    service_provider: {
      oidc_redirect_uri: "https://vigia.example/callback",
      saml_entity_id: "https://vigia.example/saml/o1",
      saml_acs_url: "https://vigia.example/acs",
    },
    domains: [
      {
        id: "d1",
        domain: "acme.example",
        record_name: "_vigia-sso.acme.example",
        record_value: "vigia-sso=token",
      },
    ],
    connection: {
      id: "c1",
      protocol: "oidc",
      status: "disabled",
      default_role: "viewer",
      oidc_issuer: "https://idp.example",
      oidc_client_id: "vigia",
      tested: false,
      updated_at: "2026-12-31T00:00:00Z",
    },
  };

  it("shows the DNS record and only activates after a test", async () => {
    const calls = serve((path) =>
      path.endsWith("/test")
        ? { body: { redirect_url: "https://idp.example/authorize" } }
        : { body: settings },
    );
    wrap(<SSOSettings orgId="o1" />);
    await screen.findByText("_vigia-sso.acme.example");
    expect(screen.getByText("Activar SSO").closest("button")?.disabled).toBe(
      true,
    );
    fireEvent.click(screen.getByText("Preparar teste"));
    const link = await screen.findByText(/Abrir o teste/);
    expect(link.getAttribute("href")).toBe("https://idp.example/authorize");
    fireEvent.click(screen.getByText("Guardar fornecedor"));
    await waitFor(() => expect(calls).toHaveLength(2));
    expect(calls[1]).toEqual({
      path: "/api/v1/organizations/o1/sso",
      method: "PUT",
      body: {
        protocol: "oidc",
        default_role: "viewer",
        oidc_issuer: "https://idp.example",
        oidc_client_id: "vigia",
      },
    });
  });

  it("offers SSO to who must confirm the session without a password", async () => {
    serve((_, method) =>
      method === "GET"
        ? { body: settings }
        : { status: 401, body: { error: { code: "REAUTH_REQUIRED" } } },
    );
    wrap(<SSOSettings orgId="o1" />);
    fireEvent.click(await screen.findByText("Guardar fornecedor"));
    await screen.findByText("Confirmar com SSO");
  });
});
