import { afterEach, expect, it, vi } from "vitest";
import { fireEvent, render, screen, within } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { Escalation } from "../components/Escalation";
import { formatEscalation } from "../utils/format";

const members = {
  items: [
    { userId: "u1", name: "Ana", email: "ana@x.test", status: "active" },
    { userId: "u2", name: "", email: "rui@x.test", status: "active" },
    { userId: "u3", name: "Eva", email: "eva@x.test", status: "suspended" },
  ],
};
const schedule = {
  id: "s1",
  name: "Primário",
  timezone: "Africa/Luanda",
  rotation: "weekly",
  handover_time: "09:00",
  start_date: "2026-01-05",
  participants: ["u1", "gone"],
  on_call_user_id: "u1",
  next_handover_at: "2026-12-31T08:00:00Z",
  overrides: [],
};
const policy = {
  enabled: false,
  min_severity: "warning",
  repeat_count: 0,
  levels: [],
};

function show(replies: Record<string, unknown> = {}) {
  const calls: { method: string; url: string; body: unknown }[] = [];
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    const url = String(input);
    const method = init?.method ?? "GET";
    const body = init?.body ? JSON.parse(String(init.body)) : undefined;
    calls.push({ method, url, body });
    const end = url.split("/").pop() ?? "";
    const reply = replies[`${method} ${end}`];
    if (reply instanceof Response) return reply;
    const known: Record<string, unknown> = {
      members,
      "escalation-policy": method === "PUT" ? body : policy,
      "on-call-schedules": { items: [schedule] },
      "notification-destinations": {
        items: [
          {
            id: "d1",
            name: "Equipa",
            channel: "slack",
            status: "active",
            shared: true,
          },
          {
            id: "d4",
            name: "#loja",
            channel: "discord",
            status: "active",
            shared: true,
            projectId: "p1",
          },
          {
            id: "d2",
            name: "Meu",
            channel: "discord",
            status: "active",
            shared: false,
          },
          {
            id: "d3",
            name: "Velho",
            channel: "webhook",
            status: "disabled",
            shared: true,
          },
        ],
      },
    };
    return new Response(JSON.stringify(reply ?? known[end] ?? {}));
  });
  render(
    <QueryClientProvider client={new QueryClient()}>
      <Escalation orgId="o1" />
    </QueryClientProvider>,
  );
  return calls;
}

const change = (el: HTMLElement, value: string) =>
  fireEvent.change(el, { target: { value } });

afterEach(() => vi.restoreAllMocks());

it("saves a policy with a schedule, a person and an integration", async () => {
  const calls = show();
  const form = within(
    await screen.findByRole("form", { name: "Política de escalonamento" }),
  );
  const save = form.getByRole("button", { name: "Guardar escalonamento" });
  fireEvent.click(form.getByLabelText("Escalonamento ligado"));
  expect(save).toBeDisabled(); // on, with no levels
  fireEvent.click(form.getByRole("button", { name: "Acrescentar nível" }));
  expect(save).toBeDisabled(); // nobody to tell
  const add = form.getByLabelText("Acrescentar quem avisar");
  await within(add).findByRole("option", { name: "Equipa (Slack)" });
  // Only what the API accepts can be chosen.
  expect(
    within(add)
      .getAllByRole("option")
      .map((o) => o.textContent),
  ).toEqual([
    "Acrescentar…",
    "Primário",
    "Ana",
    "rui@x.test",
    "Equipa (Slack)",
  ]);
  change(add, "schedule:s1");
  change(add, "user:u2");
  change(add, "destination:d1");
  fireEvent.click(form.getByRole("button", { name: "Retirar rui@x.test" }));
  change(form.getByLabelText("Minutos à espera de resposta"), "15");
  change(form.getByLabelText("Repetições de toda a lista"), "2");
  fireEvent.click(save);
  await screen.findByText("Escalonamento guardado.");
  expect(calls.find((c) => c.method === "PUT")).toEqual({
    method: "PUT",
    url: "/api/v1/organizations/o1/escalation-policy",
    body: {
      enabled: true,
      min_severity: "warning",
      repeat_count: 2,
      levels: [
        {
          wait_minutes: 15,
          targets: [
            { type: "schedule", id: "s1" },
            { type: "destination", id: "d1" },
          ],
        },
      ],
    },
  });
});

it("shows who is on call and sends a replacement in UTC", async () => {
  const calls = show();
  const item = within(
    await screen.findByRole("listitem", { name: "Turno Primário" }),
  );
  expect(await item.findByText("De serviço: Ana")).toBeInTheDocument();
  expect(item.getByText(/Ordem: Ana, Utilizador removido/)).toBeInTheDocument();
  const send = item.getByRole("button", { name: "Substituir" });
  expect(send).toBeDisabled();
  change(item.getByLabelText("Quem substitui"), "u2");
  change(item.getByLabelText("De"), "2027-01-02T10:00");
  change(item.getByLabelText("Até"), "2027-01-02T09:00");
  expect(send).toBeDisabled(); // ends before it starts
  change(item.getByLabelText("Até"), "2027-01-02T18:00");
  fireEvent.click(send);
  await screen.findByText("Substituição criada.");
  expect(calls.find((c) => c.method === "POST")).toEqual({
    method: "POST",
    url: "/api/v1/organizations/o1/on-call-schedules/s1/overrides",
    body: {
      user_id: "u2",
      starts_at: new Date("2027-01-02T10:00").toISOString(),
      ends_at: new Date("2027-01-02T18:00").toISOString(),
    },
  });
});

it("creates a schedule and says when the person may not", async () => {
  const calls = show({
    "POST on-call-schedules": new Response(
      JSON.stringify({ error: { code: "FORBIDDEN" } }),
      { status: 403 },
    ),
  });
  await screen.findByRole("listitem", { name: "Turno Primário" });
  fireEvent.click(screen.getByRole("button", { name: "Novo turno" }));
  const form = within(screen.getByRole("form", { name: "Novo turno" }));
  change(form.getByLabelText("Nome do turno"), " Noite ");
  const add = form.getByLabelText("Acrescentar pessoa ao turno");
  await within(add).findByRole("option", { name: "Ana" });
  change(add, "u2");
  change(add, "u1");
  fireEvent.click(form.getByRole("button", { name: "Guardar turno" }));
  expect(await screen.findByRole("alert")).toHaveTextContent(
    "Não tens permissão",
  );
  expect(calls.find((c) => c.method === "POST")?.body).toMatchObject({
    name: "Noite",
    rotation: "weekly",
    handover_time: "09:00",
    participants: ["u2", "u1"],
  });
  expect(form.getByLabelText("Nome do turno")).toHaveValue(" Noite ");
});

it("describes each step of the escalation in the timeline", () => {
  const name = (id: string) => (id === "u1" ? "Ana" : "Utilizador removido");
  expect(
    formatEscalation(
      "escalated",
      { level: 2, round: 1, user_ids: ["u1"], missing: ["empty_shift"] },
      name,
    ),
  ).toBe("Nível 2, volta 1. Pessoas: Ana. Sem aviso: turno sem ninguém");
  expect(
    formatEscalation("escalation_ended", { reason: "exhausted" }, name),
  ).toMatch(/ninguém reconheceu/);
  expect(formatEscalation("note", {}, name)).toBe("");
});
