import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import {
  apiFetch,
  APIError,
  getErrorMessage,
  hasCSRFToken,
} from "./api/client";
import { AuthView } from "./components/AuthView";
import { IssuesView } from "./components/IssuesView";
import { ProjectsAndOnboardingView } from "./components/ProjectsAndOnboardingView";
import {
  AlertsView,
  OrgGovernanceView,
} from "./components/AlertsAndSettingsView";
import { MembersAndTeamsView } from "./components/MembersAndTeamsView";
import { CredentialsView } from "./components/CredentialsView";
import { DashboardsView } from "./components/DashboardsView";
import { MonitorsView } from "./components/MonitorsView";
import { OverviewView } from "./components/OverviewView";
import { TelemetryView } from "./components/TelemetryView";
import { NotificationsView } from "./components/NotificationsView";
import { EmptyState, ErrorState, LoadingState } from "./components/ViewState";
import { getUserTimeZone } from "./utils/format";
import type { components } from "./api/schema";

type Schemas = components["schemas"];

type Tab =
  | "issues"
  | "projects"
  | "overview"
  | "telemetry"
  | "monitors"
  | "dashboards"
  | "alerts"
  | "notifications"
  | "credentials"
  | "members"
  | "governance";

const NAV_TABS: ReadonlyArray<readonly [Tab, string]> = [
  ["issues", "Issues"],
  ["projects", "Projectos e SDK"],
  ["overview", "Resumo"],
  ["telemetry", "Logs e traces"],
  ["monitors", "Monitores"],
  ["dashboards", "Dashboards"],
  ["alerts", "Alertas"],
  ["notifications", "Notificações"],
  ["credentials", "Credenciais"],
  ["members", "Membros e Equipas"],
  ["governance", "Quotas e Auditoria"],
];

export function App() {
  const [tab, setTab] = useState<Tab>("issues");
  const [selectedOrgId, setSelectedOrgId] = useState("");
  const [selectedProjectId, setSelectedProjectId] = useState("");
  const [traceId, setTraceId] = useState("");
  const [loggingOut, setLoggingOut] = useState(false);
  const [logoutError, setLogoutError] = useState<string | null>(null);
  const [, setSignIns] = useState(0);
  const timeZone = getUserTimeZone();

  const orgsQ = useQuery({
    queryKey: ["organizations"],
    queryFn: () =>
      apiFetch<Schemas["OrganizationSummaryListResponse"]>(
        "/api/v1/organizations",
      ),
    retry: false,
  });

  // A session without its CSRF token (after a page reload) could read but
  // neither change anything nor sign out, so it needs a new sign-in.
  if (
    (orgsQ.error instanceof APIError && orgsQ.error.status === 401) ||
    (orgsQ.isSuccess && !hasCSRFToken())
  ) {
    return (
      <AuthView
        onAuthenticated={() => {
          setSignIns((n) => n + 1); // the token is not state: render again
          void orgsQ.refetch();
        }}
      />
    );
  }

  const orgs = orgsQ.data?.items ?? [];
  const activeOrgId = selectedOrgId || orgs[0]?.organizationId || "";

  const handleLogout = async () => {
    setLogoutError(null);
    setLoggingOut(true);
    try {
      await apiFetch("/api/v1/auth/logout", { method: "POST" });
      void orgsQ.refetch();
    } catch (err) {
      setLogoutError(getErrorMessage(err, "Erro ao terminar sessão."));
    } finally {
      setLoggingOut(false);
    }
  };

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:left-4 focus:top-4 focus:z-50 focus:rounded-lg focus:bg-indigo-600 focus:px-4 focus:py-2 focus:text-sm focus:font-semibold focus:text-white"
      >
        Saltar para o conteúdo principal
      </a>

      <header className="border-b border-slate-800 bg-slate-900/90 px-6 py-3 flex flex-wrap items-center justify-between gap-4">
        <div className="flex flex-wrap items-center gap-4">
          <span className="text-lg font-bold tracking-tight text-white">
            Vigia
          </span>
          {orgs.length > 0 && (
            <select
              aria-label="Organização activa"
              value={activeOrgId}
              onChange={(e) => {
                setSelectedOrgId(e.target.value);
                setSelectedProjectId("");
                setTraceId("");
              }}
              className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1 text-sm text-white"
            >
              {orgs.map((o) => (
                <option key={o.organizationId} value={o.organizationId}>
                  {o.name}
                </option>
              ))}
            </select>
          )}
          <span
            className="text-xs text-slate-400"
            title="As datas são guardadas em UTC e apresentadas no teu fuso horário local"
          >
            Fuso horário: {timeZone}
          </span>
        </div>

        <nav
          aria-label="Navegação principal"
          className="flex flex-wrap items-center gap-2 text-sm"
        >
          {NAV_TABS.map(([id, label]) => (
            <button
              key={id}
              type="button"
              aria-current={tab === id ? "page" : undefined}
              onClick={() => setTab(id)}
              className={`rounded-lg px-3 py-1.5 font-medium ${
                tab === id
                  ? "bg-indigo-600 text-white"
                  : "text-slate-200 hover:bg-slate-800"
              }`}
            >
              {label}
            </button>
          ))}
          <button
            type="button"
            disabled={loggingOut}
            onClick={() => void handleLogout()}
            className="ml-2 rounded-lg border border-slate-700 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800 disabled:opacity-50"
          >
            {loggingOut ? "A sair…" : "Sair"}
          </button>
        </nav>
      </header>

      <main id="main-content" tabIndex={-1} className="mx-auto max-w-7xl p-6">
        {logoutError && (
          <div className="mb-4">
            <ErrorState message={logoutError} />
          </div>
        )}

        {orgsQ.isLoading ? (
          <LoadingState message="A carregar organizações…" />
        ) : orgsQ.isError ? (
          <ErrorState
            message={getErrorMessage(
              orgsQ.error,
              "Não foi possível carregar as organizações.",
            )}
            onRetry={() => void orgsQ.refetch()}
          />
        ) : orgs.length === 0 ? (
          <EmptyState message="Ainda não pertences a nenhuma organização." />
        ) : (
          <>
            {tab === "issues" && (
              <IssuesView
                orgId={activeOrgId}
                projectId={selectedProjectId}
                onOpenTrace={(id) => {
                  setTraceId(id);
                  setTab("telemetry");
                }}
              />
            )}
            {tab === "projects" && (
              <ProjectsAndOnboardingView
                orgId={activeOrgId}
                selectedProjectId={selectedProjectId}
                onSelectProject={setSelectedProjectId}
              />
            )}
            {tab === "overview" && (
              <OverviewView orgId={activeOrgId} projectId={selectedProjectId} />
            )}
            {tab === "telemetry" && (
              <TelemetryView
                orgId={activeOrgId}
                projectId={selectedProjectId}
                traceId={traceId}
                onOpenTrace={setTraceId}
              />
            )}
            {tab === "monitors" && (
              <MonitorsView orgId={activeOrgId} projectId={selectedProjectId} />
            )}
            {tab === "dashboards" && (
              <DashboardsView
                orgId={activeOrgId}
                projectId={selectedProjectId}
              />
            )}
            {tab === "alerts" && (
              <AlertsView orgId={activeOrgId} projectId={selectedProjectId} />
            )}
            {tab === "notifications" && (
              <NotificationsView orgId={activeOrgId} />
            )}
            {tab === "credentials" && (
              <CredentialsView
                orgId={activeOrgId}
                projectId={selectedProjectId}
              />
            )}
            {tab === "members" && <MembersAndTeamsView orgId={activeOrgId} />}
            {tab === "governance" && <OrgGovernanceView orgId={activeOrgId} />}
          </>
        )}
      </main>
    </div>
  );
}
