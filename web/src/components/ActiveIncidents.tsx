import { useIncidents } from "../lib/queries";
import { IncidentBadges } from "./IncidentsView";
import { Loaded } from "./ui";
import { LocalDateTime } from "./ViewState";

// ActiveIncidents lists the incidents that are not resolved. Without a project
// it covers the whole organization.
export function ActiveIncidents({
  orgId,
  projectId,
  environmentId,
  onOpen,
}: {
  orgId: string;
  projectId?: string;
  environmentId?: string;
  onOpen?: (id: string) => void;
}) {
  const incidentsQ = useIncidents(orgId, { projectId, limit: 100 });
  return (
    <Loaded query={incidentsQ} error="Não foi possível carregar os incidentes.">
      {({ items }) => {
        const active = items.filter(
          (i) =>
            i.status !== "resolved" &&
            (!environmentId || i.environment_id === environmentId),
        );
        return active.length === 0 ? (
          <p className="text-sm text-slate-300">Sem incidentes activos.</p>
        ) : (
          <ul className="space-y-2 text-sm">
            {active.slice(0, 10).map((i) => (
              <li key={i.id} className="rounded bg-slate-950 px-3 py-2">
                {onOpen ? (
                  <button
                    type="button"
                    onClick={() => onOpen(i.id)}
                    className="break-words text-left text-white underline"
                  >
                    {i.title}
                  </button>
                ) : (
                  <span className="break-words text-white">{i.title}</span>
                )}
                <div className="mt-1 flex flex-wrap items-center gap-2 text-xs text-slate-300">
                  <IncidentBadges incident={i} />
                  <LocalDateTime iso={i.last_occurred_at} />
                </div>
              </li>
            ))}
            {active.length > 10 && (
              <li className="text-xs text-slate-300">
                e mais {active.length - 10}
              </li>
            )}
          </ul>
        );
      }}
    </Loaded>
  );
}
