import { useEffect } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { apiFetch } from "../api/client";
import type { components } from "../api/schema";

type Ticket = components["schemas"]["StreamTicketResponse"];

const EVENTS: Readonly<Record<string, readonly string[]>> = {
  "incident.created": ["incidents", "incident"],
  "incident.updated": ["incidents", "incident"],
  "alert.state_changed": ["metric-rules"],
  "notification.created": ["inbox"],
};
const ALL_KEYS = [...new Set(Object.values(EVENTS).flat())];
const FIRST_RETRY_MS = 2_000;
const MAX_RETRY_MS = 60_000;

// useLiveUpdates refreshes what is on screen when the server says it changed
// (ADR-011). Every connection needs a new single-use ticket. Without the stream
// the views still refresh every minute.
export function useLiveUpdates(orgId: string) {
  const qc = useQueryClient();
  useEffect(() => {
    if (!orgId || typeof EventSource === "undefined") return;
    let source: EventSource | undefined;
    let timer: number | undefined;
    let closed = false;
    let retry = FIRST_RETRY_MS;
    let lastId = "";

    const again = () => {
      source?.close();
      if (closed) return;
      timer = window.setTimeout(() => void open(), retry * (1 + Math.random()));
      retry = Math.min(retry * 2, MAX_RETRY_MS);
    };
    const refresh = (keys: readonly string[]) => {
      for (const key of keys) {
        void qc.invalidateQueries({ queryKey: [key, orgId] });
      }
    };
    const open = async () => {
      try {
        const { ticket } = await apiFetch<Ticket>("/api/v1/stream/ticket", {
          method: "POST",
          body: JSON.stringify({ organizationId: orgId }),
        });
        if (closed) return;
        const q = new URLSearchParams({ ticket });
        if (lastId) q.set("lastEventId", lastId);
        source = new EventSource(`/api/v1/stream?${q}`);
      } catch {
        again();
        return;
      }
      source.onopen = () => {
        retry = FIRST_RETRY_MS;
        if (!lastId) refresh(ALL_KEYS); // what happened before connecting
      };
      source.onerror = again;
      for (const [type, keys] of Object.entries(EVENTS)) {
        source.addEventListener(type, (e) => {
          lastId = e.lastEventId || lastId;
          refresh(keys);
        });
      }
      // The server no longer has the events after lastId.
      source.addEventListener("reset", () => {
        lastId = "";
        refresh(ALL_KEYS);
      });
    };
    void open();
    return () => {
      closed = true;
      window.clearTimeout(timer);
      source?.close();
    };
  }, [orgId, qc]);
}
