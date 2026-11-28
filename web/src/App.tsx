import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { apiFetch, APIError } from "./api/client";
import { AuthView } from "./components/AuthView";
import { IssuesView } from "./components/IssuesView";
import { ProjectsAndOnboardingView } from "./components/ProjectsAndOnboardingView";
import {
  AlertsView,
  OrgGovernanceView,
} from "./components/AlertsAndSettingsView";
import { MembersAndTeamsView } from "./components/MembersAndTeamsView";
import { CredentialsView } from "./components/CredentialsView";
import { NotificationsView } from "./components/NotificationsView";

type Tab =
  | "issues"
  | "projects"
  | "alerts"
  | "notifications"
  | "credentials"
  | "members"
  | "governance";

export function App() {
  const [tab, setTab] = useState<Tab>("issues");
  const [selectedOrgId, setSelectedOrgId] = useState("");
  const [selectedProjectId, setSelectedProjectId] = useState("");

  const orgsQ = useQuery({
    queryKey: ["organizations"],
    queryFn: () =>
      apiFetch<{ items: Array<{ id: string; name: string; slug: string }> }>(
        "/api/v1/organizations",
      ),
    retry: false,
  });

  if (orgsQ.error instanceof APIError && orgsQ.error.status === 401) {
    return <AuthView onAuthenticated={() => void orgsQ.refetch()} />;
  }

  const orgs = orgsQ.data?.items ?? [];
  const activeOrgId = selectedOrgId || orgs[0]?.id || "";

  const handleLogout = async () => {
    await apiFetch("/api/v1/auth/logout", { method: "POST" });
    void orgsQ.refetch();
  };

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      <header className="border-b border-slate-800 bg-slate-900/80 px-6 py-3 flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-4">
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
              }}
              className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1 text-sm text-white"
            >
              {orgs.map((o) => (
                <option key={o.id} value={o.id}>
                  {o.name}
                </option>
              ))}
            </select>
          )}
        </div>

        <nav className="flex items-center gap-2 text-sm">
          {(
            [
              ["issues", "Issues"],
              ["projects", "Projectos & SDK"],
              ["alerts", "Alertas"],
              ["notifications", "Notificações"],
              ["credentials", "Credenciais"],
              ["members", "Membros & Equipas"],
              ["governance", "Quotas & Auditoria"],
            ] as const
          ).map(([id, label]) => (
            <button
              key={id}
              type="button"
              onClick={() => setTab(id)}
              className={`rounded-lg px-3 py-1.5 ${
                tab === id
                  ? "bg-indigo-600 text-white"
                  : "text-slate-300 hover:bg-slate-800"
              }`}
            >
              {label}
            </button>
          ))}
          <button
            type="button"
            onClick={() => void handleLogout()}
            className="ml-2 rounded-lg border border-slate-700 px-3 py-1.5 text-xs text-slate-300 hover:bg-slate-800"
          >
            Sair
          </button>
        </nav>
      </header>

      <main className="mx-auto max-w-7xl p-6">
        {tab === "issues" && (
          <IssuesView orgId={activeOrgId} projectId={selectedProjectId} />
        )}
        {tab === "projects" && (
          <ProjectsAndOnboardingView
            orgId={activeOrgId}
            selectedProjectId={selectedProjectId}
            onSelectProject={setSelectedProjectId}
          />
        )}
        {tab === "alerts" && (
          <AlertsView orgId={activeOrgId} projectId={selectedProjectId} />
        )}
        {tab === "notifications" && <NotificationsView orgId={activeOrgId} />}
        {tab === "credentials" && (
          <CredentialsView orgId={activeOrgId} projectId={selectedProjectId} />
        )}
        {tab === "members" && <MembersAndTeamsView orgId={activeOrgId} />}
        {tab === "governance" && <OrgGovernanceView orgId={activeOrgId} />}
      </main>
    </div>
  );
}
