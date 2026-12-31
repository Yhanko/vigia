import { describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { App } from "../App";
import { AuthView } from "../components/AuthView";
import { AlertsView } from "../components/AlertsAndSettingsView";
import { IssuesView } from "../components/IssuesView";
import {
  formatDateTime,
  formatIssueStatus,
  formatMemberRole,
  formatRuleType,
} from "../utils/format";

function makeClient() {
  return new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
}

document.cookie = "vigia_csrf=signed-in";

describe("TASKS 2.8 UX, accessibility, timezone and Portuguese standards (§18.4)", () => {
  it("formats UTC timestamps in the requested user timezone in Portuguese", () => {
    const luanda = formatDateTime("2026-11-28T23:30:00Z", "Africa/Luanda");
    const utc = formatDateTime("2026-11-28T23:30:00Z", "UTC");
    expect(luanda).not.toBe("2026-11-28T23:30:00Z");
    expect(luanda).toContain("00:30");
    expect(utc).toContain("23:30");
  });

  it("localizes domain statuses, roles and rule types into Portuguese", () => {
    expect(formatIssueStatus("unresolved")).toBe("Por resolver");
    expect(formatIssueStatus("regressed")).toBe("Regredido");
    expect(formatMemberRole("owner")).toBe("Proprietário");
    expect(formatRuleType("new_issue")).toBe("Novo issue");
  });

  it("shows accessible loading and error states with retry when organizations fail", async () => {
    const fetchSpy = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            error: {
              code: "SERVICE_UNAVAILABLE",
              message: "raw backend detail",
            },
          }),
          { status: 503 },
        ),
      )
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            items: [
              { organizationId: "org-1", name: "Yhanko", slug: "yhanko" },
            ],
          }),
          { status: 200 },
        ),
      );

    render(
      <QueryClientProvider client={makeClient()}>
        <App />
      </QueryClientProvider>,
    );

    expect(screen.getByRole("status")).toHaveTextContent(
      "A carregar organizações",
    );

    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("Serviço temporariamente indisponível");
    expect(alert).not.toHaveTextContent("raw backend detail");

    fireEvent.click(screen.getByRole("button", { name: "Tentar novamente" }));
    await waitFor(() => {
      expect(screen.getByLabelText("Organização activa")).toBeInTheDocument();
    });

    expect(
      screen.getByRole("link", { name: "Saltar para o conteúdo principal" }),
    ).toHaveAttribute("href", "#main-content");
    expect(screen.getByRole("button", { name: "Issues" })).toHaveAttribute(
      "aria-current",
      "page",
    );

    fetchSpy.mockRestore();
  });

  it("associates form labels with inputs and announces validation errors in AuthView", async () => {
    render(<AuthView onAuthenticated={() => undefined} />);

    const emailInput = screen.getByLabelText("Email");
    const passwordInput = screen.getByLabelText("Palavra-passe");
    expect(emailInput).toHaveAttribute("type", "email");
    expect(passwordInput).toHaveAttribute("type", "password");

    fireEvent.click(screen.getByRole("button", { name: "Entrar" }));
    const alerts = await screen.findAllByRole("alert");
    expect(alerts.length).toBeGreaterThanOrEqual(2);
  });

  it("renders clear empty state when no project is selected in IssuesView and AlertsView", () => {
    render(
      <QueryClientProvider client={makeClient()}>
        <IssuesView orgId="org-1" projectId="" />
        <AlertsView orgId="org-1" projectId="" />
      </QueryClientProvider>,
    );

    expect(
      screen.getByText(/Selecciona um projecto em "Projectos e SDK" para ver/),
    ).toBeInTheDocument();
    expect(
      screen.getByText(
        /Selecciona um projecto em "Projectos e SDK" para gerir regras/,
      ),
    ).toBeInTheDocument();
  });
});
