import { useEffect, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  apiFetch,
  APIError,
  getErrorMessage,
  hasCSRFToken,
  renewCSRFToken,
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
import { IncidentsView } from "./components/IncidentsView";
import { MetricsView } from "./components/MetricsView";
import { CollectorsView } from "./components/CollectorsView";
import {
  AccountView,
  CreateOrganization,
  EmailLinkView,
  InvitationBanner,
} from "./components/AccountViews";
import { SSOCompleteView, SSOSettings } from "./components/SSOViews";
import { takeEmailLink } from "./lib/emailLink";
import { takeSSOResult } from "./lib/sso";
import { useInbox } from "./components/Inbox";
import { parseRoute, routePath, type Route } from "./lib/route";
import { useLiveUpdates } from "./lib/stream";
import { EmptyState, ErrorState, LoadingState } from "./components/ViewState";
import { getUserTimeZone } from "./utils/format";
import type { components } from "./api/schema";

type Schemas = components["schemas"];

type Tab =
  | "issues"
  | "projects"
  | "overview"
  | "metrics"
  | "telemetry"
  | "incidents"
  | "collectors"
  | "monitors"
  | "dashboards"
  | "alerts"
  | "notifications"
  | "credentials"
  | "members"
  | "governance"
  | "account";

const NAV_TABS: ReadonlyArray<readonly [Tab, string]> = [
  ["issues", "Issues"],
  ["projects", "Projectos e SDK"],
  ["overview", "Resumo"],
  ["incidents", "Incidentes"],
  ["metrics", "Métricas"],
  ["telemetry", "Logs e traces"],
  ["monitors", "Monitores"],
  ["dashboards", "Dashboards"],
  ["alerts", "Alertas"],
  ["notifications", "Notificações"],
  ["collectors", "Coletores"],
  ["credentials", "Credenciais"],
  ["members", "Membros e Equipas"],
  ["governance", "Quotas e Auditoria"],
  ["account", "A minha conta"],
];

export function App() {
  const [route, setRoute] = useState<Route | null>(() =>
    parseRoute(window.location.pathname),
  );
  const [emailLink, setEmailLink] = useState(takeEmailLink);
  const [ssoResult, setSSOResult] = useState(takeSSOResult);
  const [mfaPending, setMFAPending] = useState(false);
  const [tab, setTab] = useState<Tab>(route?.kind ?? "issues");
  const [selectedOrgId, setSelectedOrgId] = useState(route?.orgId ?? "");
  const [selectedProjectId, setSelectedProjectId] = useState("");
  const [traceId, setTraceId] = useState("");
  const [loggingOut, setLoggingOut] = useState(false);
  const [logoutError, setLogoutError] = useState<string | null>(null);
  const [, setSignIns] = useState(0);
  const qc = useQueryClient();
  const timeZone = getUserTimeZone();

  // A reloaded page has the session cookie, but lost its CSRF token.
  const sessionQ = useQuery({
    queryKey: ["session"],
    queryFn: async () => {
      const session = await renewCSRFToken();
      if (session.mfaRequired) setMFAPending(true);
      return session;
    },
    enabled: !ssoResult && !hasCSRFToken(),
    retry: false,
    staleTime: Infinity,
    refetchOnWindowFocus: false,
    refetchOnReconnect: false,
  });

  const orgsQ = useQuery({
    queryKey: ["organizations"],
    queryFn: () =>
      apiFetch<Schemas["OrganizationSummaryListResponse"]>(
        "/api/v1/organizations",
      ),
    enabled: hasCSRFToken() && !mfaPending,
    retry: false,
  });

  const orgs = orgsQ.data?.items ?? [];
  // A link may name an organization that this user does not belong to.
  const linkRefused =
    route !== null &&
    orgsQ.isSuccess &&
    !orgs.some((o) => o.organizationId === route.orgId);
  const activeOrg =
    orgs.find((o) => o.organizationId === selectedOrgId) ?? orgs[0];
  const activeOrgId = activeOrg?.organizationId ?? "";
  const signedIn = orgsQ.isSuccess && hasCSRFToken();
  const linkedIssueId =
    route?.kind === "issues" && !linkRefused ? route.id : "";
  const linkedIssueQ = useQuery({
    queryKey: ["issue-link", activeOrgId, linkedIssueId],
    queryFn: () =>
      apiFetch<Schemas["IssueResponse"]>(
        `/api/v1/organizations/${activeOrgId}/issues/${linkedIssueId}`,
      ),
    enabled: signedIn && Boolean(linkedIssueId),
    retry: false,
  });
  const linkedProjectId = linkedIssueQ.data?.projectId;
  const unread = (
    useInbox(signedIn ? activeOrgId : "").data?.items ?? []
  ).filter((n) => !n.read_at).length;
  useLiveUpdates(signedIn ? activeOrgId : "");

  useEffect(() => {
    const onBack = () => {
      const next = parseRoute(window.location.pathname);
      setRoute(next);
      if (next) {
        setSelectedOrgId(next.orgId);
        setTab(next.kind);
      }
    };
    window.addEventListener("popstate", onBack);
    return () => window.removeEventListener("popstate", onBack);
  }, []);

  // An issue is shown inside its own project.
  useEffect(() => {
    if (linkedProjectId) setSelectedProjectId(linkedProjectId);
  }, [linkedProjectId, linkedIssueId]);

  const openRoute = (next: Route) => {
    window.history.pushState(null, "", routePath(next));
    setRoute(next);
    setTab(next.kind);
  };
  const leaveRoute = () => {
    if (route) window.history.pushState(null, "", "/");
    setRoute(null);
  };
  const openTab = (next: Tab) => {
    leaveRoute();
    setTab(next);
  };

  if (emailLink && emailLink.kind !== "invitation") {
    return <EmailLinkView link={emailLink} onDone={() => setEmailLink(null)} />;
  }

  const authenticated = () => {
    setSSOResult(null);
    setMFAPending(false);
    setSignIns((n) => n + 1); // the token is not state: render again
    void orgsQ.refetch();
  };

  if (ssoResult) {
    return (
      <SSOCompleteView
        result={ssoResult}
        onAuthenticated={authenticated}
        onMFA={() => {
          setMFAPending(true);
          setSSOResult(null);
        }}
        onDone={() => setSSOResult(null)}
      />
    );
  }
  if (mfaPending) {
    return (
      <AuthView key="mfa" initialMode="mfa" onAuthenticated={authenticated} />
    );
  }

  if (sessionQ.isFetching && !hasCSRFToken()) {
    return (
      <main className="min-h-screen bg-slate-950 p-6">
        <LoadingState message="A abrir a tua sessão…" />
      </main>
    );
  }
  // Only the API may say that there is no session: a network failure must not
  // look like a sign-out.
  if (
    sessionQ.isError &&
    !hasCSRFToken() &&
    !(sessionQ.error instanceof APIError && sessionQ.error.status === 401)
  ) {
    return (
      <main className="min-h-screen bg-slate-950 p-6">
        <ErrorState
          message={getErrorMessage(
            sessionQ.error,
            "Não foi possível abrir a tua sessão.",
          )}
          onRetry={() => void sessionQ.refetch()}
        />
      </main>
    );
  }
  if (
    !hasCSRFToken() ||
    (orgsQ.error instanceof APIError && orgsQ.error.status === 401)
  ) {
    return <AuthView onAuthenticated={authenticated} />;
  }

  const enterOrganization = (id: string) => {
    leaveRoute();
    setSelectedOrgId(id);
    setSelectedProjectId("");
    void orgsQ.refetch();
  };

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
                leaveRoute();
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
              onClick={() => openTab(id)}
              className={`rounded-lg px-3 py-1.5 font-medium ${
                tab === id
                  ? "bg-indigo-600 text-white"
                  : "text-slate-200 hover:bg-slate-800"
              }`}
            >
              {label}
              {id === "notifications" && unread > 0 && " "}
              {id === "notifications" && unread > 0 && (
                <span className="ml-1 rounded-full bg-rose-700 px-1.5 text-xs text-white">
                  {unread}
                  <span className="sr-only"> por ler</span>
                </span>
              )}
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

        {(linkRefused || linkedIssueQ.isError) && (
          <div className="mb-4">
            <ErrorState message="O endereço que abriste já não existe ou não tens acesso." />
          </div>
        )}

        {emailLink?.kind === "invitation" && (
          <InvitationBanner
            token={emailLink.token}
            onAccepted={(id) => {
              setEmailLink(null);
              enterOrganization(id);
            }}
            onDismiss={() => setEmailLink(null)}
          />
        )}

        {tab === "account" ? (
          <AccountView onChanged={() => void qc.invalidateQueries()} />
        ) : orgsQ.isLoading ? (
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
          <div className="space-y-4">
            <EmptyState message="Ainda não pertences a nenhuma organização. Cria a tua ou abre o convite que recebeste por email." />
            <CreateOrganization onCreated={enterOrganization} />
          </div>
        ) : (
          <>
            {tab === "issues" && (
              <IssuesView
                orgId={activeOrgId}
                key={linkedIssueId}
                projectId={selectedProjectId}
                issueId={linkedIssueId || undefined}
                onOpenTrace={(id) => {
                  setTraceId(id);
                  openTab("telemetry");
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
              <OverviewView
                key={selectedProjectId}
                orgId={activeOrgId}
                projectId={selectedProjectId}
                onOpenIncident={(id) =>
                  openRoute({ orgId: activeOrgId, kind: "incidents", id })
                }
              />
            )}
            {tab === "incidents" && (
              <IncidentsView
                orgId={activeOrgId}
                projectId={selectedProjectId}
                incidentId={
                  route?.kind === "incidents" && !linkRefused
                    ? route.id
                    : undefined
                }
                onSelect={(id) =>
                  openRoute({ orgId: activeOrgId, kind: "incidents", id })
                }
                onOpenIssue={(id) =>
                  openRoute({ orgId: activeOrgId, kind: "issues", id })
                }
              />
            )}
            {tab === "metrics" && (
              <MetricsView
                key={selectedProjectId}
                orgId={activeOrgId}
                projectId={selectedProjectId}
              />
            )}
            {tab === "collectors" && (
              <CollectorsView
                orgId={activeOrgId}
                projectId={selectedProjectId}
              />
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
              <NotificationsView orgId={activeOrgId} onOpen={openRoute} />
            )}
            {tab === "credentials" && (
              <CredentialsView
                orgId={activeOrgId}
                projectId={selectedProjectId}
              />
            )}
            {tab === "members" && <MembersAndTeamsView orgId={activeOrgId} />}
            {tab === "members" && activeOrg?.role === "owner" && (
              <SSOSettings key={activeOrgId} orgId={activeOrgId} />
            )}
            {tab === "governance" && <OrgGovernanceView orgId={activeOrgId} />}
          </>
        )}
      </main>
    </div>
  );
}
