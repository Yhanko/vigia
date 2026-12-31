import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { apiFetch } from "../api/client";
import { parseRoute, type Route } from "../lib/route";
import { formatSeverity } from "../utils/format";
import {
  Badge,
  cardClass,
  FeedbackBanner,
  Loaded,
  severityTone,
  smallButton,
  useFeedback,
  type Schemas,
} from "./ui";
import { LocalDateTime } from "./ViewState";

type Item = Schemas["InAppNotification"];

export function useInbox(orgId: string) {
  return useQuery({
    queryKey: ["inbox", orgId],
    queryFn: () =>
      apiFetch<Schemas["InAppNotificationListResponse"]>(
        `/api/v1/notifications?organization_id=${orgId}`,
      ),
    enabled: Boolean(orgId),
    refetchInterval: 60_000,
  });
}

// Inbox lists the notifications of the current user inside Vigia.
export function Inbox({
  orgId,
  onOpen,
}: {
  orgId: string;
  onOpen: (route: Route) => void;
}) {
  const qc = useQueryClient();
  const feedback = useFeedback();
  const inboxQ = useInbox(orgId);
  const refresh = () =>
    void qc.invalidateQueries({ queryKey: ["inbox", orgId] });
  const readMut = useMutation({
    mutationFn: (id: string) =>
      apiFetch<unknown>(
        `/api/v1/notifications/${id}/read?organization_id=${orgId}`,
        { method: "PATCH" },
      ),
    onSuccess: refresh,
    onError: feedback.failed("Não foi possível marcar como lida."),
  });
  const readAllMut = useMutation({
    mutationFn: () =>
      apiFetch<unknown>(
        `/api/v1/notifications/read-all?organization_id=${orgId}`,
        { method: "POST" },
      ),
    onSuccess: refresh,
    onError: feedback.failed("Não foi possível marcar como lidas."),
  });
  const target = (n: Item): Route | null =>
    parseRoute(n.resource_url) ??
    (n.incident_id ? { orgId, kind: "incidents", id: n.incident_id } : null);

  return (
    <section aria-label="Caixa de entrada" className={`space-y-3 ${cardClass}`}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="text-base font-semibold text-white">Caixa de Entrada</h2>
        <button
          type="button"
          disabled={
            readAllMut.isPending ||
            !(inboxQ.data?.items ?? []).some((n) => !n.read_at)
          }
          onClick={() => readAllMut.mutate()}
          className={smallButton}
        >
          Marcar todas como lidas
        </button>
      </div>
      <FeedbackBanner feedback={feedback} />
      <Loaded query={inboxQ} error="Não foi possível carregar os avisos.">
        {({ items }) =>
          items.length === 0 ? (
            <p className="text-sm text-slate-300">Sem avisos.</p>
          ) : (
            <ul className="max-h-96 space-y-2 overflow-auto">
              {items.map((n) => {
                const route = target(n);
                return (
                  <li
                    key={n.id}
                    className="flex flex-wrap items-center justify-between gap-2 rounded-lg bg-slate-950 px-3 py-2 text-sm"
                  >
                    <div className="min-w-0">
                      <div
                        className={`flex flex-wrap items-center gap-2 break-words ${n.read_at ? "text-slate-300" : "font-semibold text-white"}`}
                      >
                        <Badge tone={severityTone(n.severity)}>
                          {formatSeverity(n.severity)}
                        </Badge>
                        {n.title}
                        {!n.read_at && (
                          <span className="sr-only">(por ler)</span>
                        )}
                      </div>
                      <p className="break-words text-xs text-slate-300">
                        {n.body} <LocalDateTime iso={n.created_at} />
                      </p>
                    </div>
                    <div className="flex gap-2">
                      {route && (
                        <button
                          type="button"
                          onClick={() => {
                            if (!n.read_at) readMut.mutate(n.id);
                            onOpen(route);
                          }}
                          className={smallButton}
                        >
                          Abrir
                        </button>
                      )}
                      {!n.read_at && (
                        <button
                          type="button"
                          disabled={readMut.isPending}
                          onClick={() => readMut.mutate(n.id)}
                          className={smallButton}
                        >
                          Marcar como lida
                        </button>
                      )}
                    </div>
                  </li>
                );
              })}
            </ul>
          )
        }
      </Loaded>
    </section>
  );
}
