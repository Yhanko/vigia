import { afterEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { App } from "../App";
import { AccountView } from "../components/AccountViews";
import { parseEmailLink } from "../lib/emailLink";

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
  const calls: Array<{ path: string; body: unknown }> = [];
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    const path = String(input);
    if (init?.body) calls.push({ path, body: JSON.parse(String(init.body)) });
    const { status = 200, body } = answer(path, init?.method ?? "GET");
    return new Response(JSON.stringify(body), { status });
  });
  return calls;
}

afterEach(() => {
  vi.restoreAllMocks();
  window.history.replaceState(null, "", "/");
  document.cookie = "vigia_csrf=; max-age=0";
});

describe("links sent by email", () => {
  it("reads only the three known addresses", () => {
    const at = (path: string) =>
      parseEmailLink(new URL(path, "http://localhost") as unknown as Location);
    expect(at("/verify-email?token=a")).toEqual({ kind: "verify", token: "a" });
    expect(at("/reset-password?token=b")).toEqual({
      kind: "reset",
      token: "b",
    });
    expect(at("/invitations/c")).toEqual({ kind: "invitation", token: "c" });
    expect(at("/verify-email")).toBeNull();
    expect(at("/?token=a")).toBeNull();
  });

  it("removes the token from the address and sends it on a click", async () => {
    window.history.replaceState(null, "", "/reset-password?token=secret");
    const calls = serve((path) =>
      path.endsWith("/reset")
        ? { body: {} }
        : { status: 401, body: { error: { code: "UNAUTHENTICATED" } } },
    );
    wrap(<App />);
    expect(window.location.href).not.toContain("secret");
    expect(calls).toHaveLength(0);
    fireEvent.change(screen.getByLabelText(/Palavra-passe/), {
      target: { value: "a-new-password" },
    });
    fireEvent.click(screen.getByText("Guardar palavra-passe"));
    await screen.findByText("Palavra-passe alterada.");
    expect(calls).toEqual([
      {
        path: "/api/v1/auth/password/reset",
        body: { token: "secret", password: "a-new-password" },
      },
    ]);
    fireEvent.click(screen.getByText("Ir para a entrada"));
    expect(await screen.findByText("Entrar")).toBeTruthy();
  });
});

describe("first steps of an account", () => {
  it("creates the first organization", async () => {
    document.cookie = "vigia_csrf=x";
    const calls = serve((_, method) =>
      method === "POST" ? { body: { id: "o1" } } : { body: { items: [] } },
    );
    wrap(<App />);
    fireEvent.change(await screen.findByLabelText("Nome da organização"), {
      target: { value: "Padaria São João" },
    });
    fireEvent.click(screen.getByText("Criar organização"));
    await waitFor(() => expect(calls).toHaveLength(1));
    expect(calls[0].body).toEqual({
      name: "Padaria São João",
      slug: "padaria-sao-joao",
    });
  });

  it("turns on two-step sign-in and shows the recovery codes", async () => {
    serve((path) =>
      path.endsWith("/setup")
        ? { body: { secret: "ABCDEF", otpauthUri: "otpauth://x" } }
        : { body: { recoveryCodes: ["code-one", "code-two"] } },
    );
    const changed = vi.fn();
    wrap(<AccountView onChanged={changed} />);
    fireEvent.click(screen.getByText("Configurar"));
    await screen.findByText("ABCDEF");
    fireEvent.change(screen.getByLabelText("Código de 6 dígitos"), {
      target: { value: "123456" },
    });
    fireEvent.click(screen.getByText("Activar"));
    await screen.findByText("code-two");
    expect(changed).toHaveBeenCalled();
  });
});
