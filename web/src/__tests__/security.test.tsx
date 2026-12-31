import { describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { App } from "../App";
import { IssueDetailCard } from "../components/IssuesView";
import {
  formatDeliveryStatusLabel,
  maskPhoneDisplay,
  NotificationsView,
} from "../components/NotificationsView";
import {
  APIError,
  apiFetch,
  getErrorMessage,
  hasCSRFToken,
  readCSRFCookie,
} from "../api/client";

describe("TASKS 2.8 Frontend Security Gates", () => {
  it("renders untrusted event payloads strictly as plain text (no XSS execution)", () => {
    const xssPayload =
      '<img src=x onerror="window.__xss=1"><script>alert(1)</script>';
    const { container } = render(
      <IssueDetailCard
        issue={{
          id: "iss-1",
          projectId: "proj-1",
          title: xssPayload,
          culprit: "<b>evil</b>",
          level: "error",
          status: "unresolved",
          firstSeen: "2026-11-28T12:00:00Z",
          lastSeen: "2026-11-28T12:00:00Z",
          eventCount: 1,
          affectedUsersEstimate: 1,
          lastEnvironment: "production",
          lastRelease: "1.0.0",
        }}
        events={[
          {
            id: "ev-1",
            eventId: "a".repeat(32),
            environment: "production",
            release: "1.0.0",
            level: "error",
            platform: "javascript",
            payloadSize: 512,
            receivedAt: "2026-11-28T12:00:00Z",
            tags: { payload: xssPayload },
            payload: {
              exception: {
                values: [
                  {
                    type: "Error",
                    value: xssPayload,
                    stacktrace: {
                      frames: [
                        {
                          filename: "/app/main.ts",
                          function: "render",
                          lineno: 10,
                          in_app: true,
                          context_line: xssPayload,
                        },
                      ],
                    },
                  },
                ],
              },
            },
          },
        ]}
        onAction={() => undefined}
      />,
    );

    expect(container.querySelector("img")).toBeNull();
    expect(container.querySelector("script")).toBeNull();
    expect(screen.getAllByText(xssPayload).length).toBeGreaterThanOrEqual(2);
  });

  it("extracts CSRF token from cookie and sends credentials: include on mutations", async () => {
    expect(readCSRFCookie("other=1; vigia_csrf=tok-abc-123; path=/")).toBe(
      "tok-abc-123",
    );

    document.cookie = "vigia_csrf=csrf-live-token";
    const fetchSpy = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ ok: true }), { status: 200 }),
      );

    await apiFetch("/api/v1/organizations/org-1/issues/iss-1/resolve", {
      method: "POST",
    });

    expect(fetchSpy).toHaveBeenCalledTimes(1);
    const [, init] = fetchSpy.mock.calls[0];
    expect(init?.credentials).toBe("include");
    const headers = new Headers(init?.headers);
    expect(headers.get("X-CSRF-Token")).toBe("csrf-live-token");
    fetchSpy.mockRestore();
  });

  it("enforces ADR-018 UI wording ('Enviado', never 'Entregue') and fetches real notification API endpoints", async () => {
    expect(formatDeliveryStatusLabel("sent", false)).toBe("Enviado");
    expect(maskPhoneDisplay("+244923456123")).toBe("+2449 ••• ••• 123");

    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation((url) => {
      const s = String(url);
      if (s.includes("/notifications/whatsapp/opt-in")) {
        return Promise.resolve(
          new Response(JSON.stringify({ status: "none" }), { status: 200 }),
        );
      }
      return Promise.resolve(
        new Response(JSON.stringify({ items: [] }), { status: 200 }),
      );
    });

    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    const { container } = render(
      <QueryClientProvider client={qc}>
        <NotificationsView orgId="org-1" onOpen={() => {}} />
      </QueryClientProvider>,
    );

    const text = container.textContent ?? "";
    expect(text).toContain("Enviado");
    expect(text.toLowerCase()).not.toContain("entregue");
    expect(fetchSpy).toHaveBeenCalled();
    fetchSpy.mockRestore();
  });

  it("maps API errors to standardized Portuguese messages and never leaks raw 5xx/internal details", () => {
    const rawLeak = new APIError(
      500,
      "UNEXPECTED_DB_CRASH",
      "pq: relation users_secret does not exist at /app/internal/db.go:42",
    );
    const msg500 = getErrorMessage(rawLeak, "Fallback genérico.");
    expect(msg500).not.toContain("pq:");
    expect(msg500).not.toContain("users_secret");
    expect(msg500).not.toContain("/app/internal");
    expect(msg500).toBe(
      "Ocorreu um erro temporário. Tenta novamente dentro de instantes.",
    );

    const authErr = new APIError(
      401,
      "INVALID_CREDENTIALS",
      "User alice@example.com wrong password",
    );
    expect(getErrorMessage(authErr, "Fallback")).toBe("Credenciais inválidas.");

    const unknown4xx = new APIError(
      400,
      "UNKNOWN_CLIENT_ERR",
      "internal SQL constraint detail",
    );
    expect(getErrorMessage(unknown4xx, "Operação inválida.")).toBe(
      "Operação inválida.",
    );
  });
});

describe("CSRF token from the API (ADR-005 §3.1)", () => {
  const json = (body: unknown) =>
    new Response(JSON.stringify(body), { status: 200 });
  const sent = (call: unknown[]) =>
    new Headers((call[1] as RequestInit).headers).get("X-CSRF-Token");

  it("uses the token of the last sign-in and forgets it on logout", async () => {
    document.cookie = "vigia_csrf=; max-age=0";
    const spy = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(json({ csrfToken: "first" }))
      .mockResolvedValueOnce(json({ csrfToken: "not-from-auth" }))
      .mockResolvedValueOnce(json({ csrfToken: "rotated" }))
      .mockResolvedValueOnce(new Response(null, { status: 204 }));
    expect(hasCSRFToken()).toBe(false);
    await apiFetch("/api/v1/auth/login", { method: "POST" });
    await apiFetch("/api/v1/organizations", { method: "POST" });
    await apiFetch("/api/v1/auth/reauth", { method: "POST" });
    await apiFetch("/api/v1/auth/logout", { method: "POST" });
    expect(spy.mock.calls.map(sent)).toEqual([
      null,
      "first",
      "first",
      "rotated",
    ]);
    expect(hasCSRFToken()).toBe(false);
    spy.mockRestore();
  });

  const refused = (status: number, code: string) =>
    new Response(JSON.stringify({ error: { code } }), { status });
  const open = () =>
    render(
      <QueryClientProvider client={new QueryClient()}>
        <App />
      </QueryClientProvider>,
    );

  it("keeps the session of a reloaded page", async () => {
    const spy = vi
      .spyOn(globalThis, "fetch")
      .mockImplementation(async (url) =>
        String(url).endsWith("/auth/csrf")
          ? json({ csrfToken: "renewed", mfaRequired: false })
          : String(url).endsWith("/logout")
            ? new Response(null, { status: 204 })
            : json({ items: [] }),
      );
    open();
    fireEvent.click(await screen.findByRole("button", { name: "Sair" }));
    await screen.findByLabelText(/email/i);
    const calls = spy.mock.calls.filter(([url]) =>
      String(url).includes("/auth/"),
    );
    expect(calls.map(([url]) => url)).toEqual([
      "/api/v1/auth/csrf",
      "/api/v1/auth/logout",
    ]);
    expect(sent(calls[1])).toBe("renewed");
    spy.mockRestore();
  });

  it("returns to the MFA step of a reloaded page", async () => {
    const spy = vi
      .spyOn(globalThis, "fetch")
      .mockImplementation(async () =>
        json({ csrfToken: "pending", mfaRequired: true }),
      );
    open();
    await screen.findByRole("button", { name: "Confirmar MFA" });
    expect(spy).toHaveBeenCalledTimes(1);
    spy.mockResolvedValue(new Response(null, { status: 204 }));
    await apiFetch("/api/v1/auth/logout", { method: "POST" });
    spy.mockRestore();
  });

  it("does not take a failure for a sign-out", async () => {
    const spy = vi
      .spyOn(globalThis, "fetch")
      .mockImplementation(async () => refused(503, "SERVICE_UNAVAILABLE"));
    open();
    const retry = await screen.findByRole("button", {
      name: "Tentar novamente",
    });
    expect(screen.queryByLabelText(/email/i)).toBeNull();
    spy.mockImplementation(async () => refused(401, "SESSION_EXPIRED"));
    fireEvent.click(retry);
    await screen.findByLabelText(/email/i);
    spy.mockRestore();
  });

  it("sends a request again, once, when another tab took a new token", async () => {
    let valid = "mine";
    const spy = vi
      .spyOn(globalThis, "fetch")
      .mockImplementation(async (url, init) => {
        if (String(url).endsWith("/login")) return json({ csrfToken: "mine" });
        if (String(url).endsWith("/auth/csrf"))
          return json({ csrfToken: "newer" });
        if (String(url).endsWith("/logout"))
          return new Response(null, { status: 204 });
        return sent([url, init]) === valid
          ? json({ id: "1" })
          : refused(403, "CSRF_INVALID");
      });
    await apiFetch("/api/v1/auth/login", { method: "POST" });
    valid = "newer";
    spy.mockClear();
    await Promise.all([
      apiFetch("/api/v1/a", { method: "POST" }),
      apiFetch("/api/v1/b", { method: "POST" }),
    ]);
    expect(spy).toHaveBeenCalledTimes(5); // both refused, one new token, both sent
    valid = "never";
    spy.mockClear();
    await expect(
      apiFetch("/api/v1/a", { method: "POST" }),
    ).rejects.toMatchObject({ code: "CSRF_INVALID" });
    expect(spy).toHaveBeenCalledTimes(3);
    await apiFetch("/api/v1/auth/logout", { method: "POST" });
    spy.mockRestore();
  });

  it("asks for a sign-in when there is no session", async () => {
    const spy = vi
      .spyOn(globalThis, "fetch")
      .mockImplementation(async () => refused(401, "UNAUTHENTICATED"));
    open();
    fireEvent.change(await screen.findByLabelText(/email/i), {
      target: { value: "a@example.test" },
    });
    fireEvent.change(screen.getByLabelText(/palavra-passe/i), {
      target: { value: "a-long-password" },
    });
    spy.mockImplementation(async (url) =>
      json(
        String(url).endsWith("/login") ? { csrfToken: "new" } : { items: [] },
      ),
    );
    fireEvent.click(screen.getByRole("button", { name: "Entrar" }));
    expect(await screen.findByRole("button", { name: "Sair" })).toBeEnabled();
    spy.mockRestore();
  });
});
