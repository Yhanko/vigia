import { afterEach, expect, it, vi } from "vitest";
import { fireEvent, render, screen, within } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { Discord } from "../components/Discord";

const row = {
  id: "d1",
  kind: "channel",
  name: "#alertas",
  maskedId: "•••• 0001",
  status: "active",
  mine: false,
  createdAt: "2026-12-31T08:00:00Z",
};
const overview = {
  available: true,
  canManage: true,
  installUrl: "https://discord.com/oauth2/authorize?client_id=1",
  destinations: [
    row,
    {
      ...row,
      id: "d2",
      kind: "colleague",
      name: "Rui",
      status: "pending_verification",
      reason: "cannot_message",
    },
    {
      ...row,
      id: "d3",
      kind: "colleague",
      name: "Eva",
      status: "disabled",
      reason: "refused",
    },
  ],
};

function show(replies: Record<string, unknown> = {}) {
  const calls: { method: string; url: string; body: unknown }[] = [];
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    const url = String(input);
    const method = init?.method ?? "GET";
    calls.push({
      method,
      url,
      body: init?.body ? JSON.parse(String(init.body)) : undefined,
    });
    const end = url.split("/").pop() ?? "";
    const reply = replies[`${method} ${end}`];
    if (reply instanceof Response) return reply;
    const known: Record<string, unknown> = {
      discord: overview,
      members: {
        items: [{ userId: "u1", name: "Ana", email: "a@x", status: "active" }],
      },
      projects: { items: [{ id: "p1", name: "Loja" }] },
    };
    return new Response(JSON.stringify(reply ?? known[end] ?? {}));
  });
  render(
    <QueryClientProvider client={new QueryClient()}>
      <Discord orgId="o1" />
    </QueryClientProvider>,
  );
  return calls;
}

const change = (el: HTMLElement, value: string) =>
  fireEvent.change(el, { target: { value } });

afterEach(() => vi.restoreAllMocks());

it("says when the installation has no bot", async () => {
  show({ "GET discord": { ...overview, available: false } });
  await screen.findByText(/não está disponível nesta instalação/);
  expect(screen.queryByRole("button")).toBeNull();
});

it("gives a command for the account and for a channel of one project", async () => {
  const calls = show({
    "POST link": {
      command: "/vigia ligar abc",
      expiresAt: "2026-12-31T08:10:00Z",
    },
  });
  fireEvent.click(
    await screen.findByRole("button", { name: "Ligar a minha conta" }),
  );
  await screen.findByText("/vigia ligar abc");
  expect(calls.at(-1)?.body).toEqual({ purpose: "person" });

  await screen.findByRole("option", { name: "Loja" });
  change(screen.getByLabelText("Alertas que o canal recebe"), "p1");
  fireEvent.click(screen.getByRole("button", { name: "Ligar um canal" }));
  await screen.findByText(/no canal que vai receber/);
  expect(calls.filter((c) => c.method === "POST").at(-1)?.body).toEqual({
    purpose: "channel",
    projectId: "p1",
  });
});

it("invites a colleague and says when the invitation did not arrive", async () => {
  const calls = show({
    "POST colleagues": { id: "d9", delivered: false, reason: "cannot_message" },
  });
  const form = within(
    await screen.findByRole("form", { name: "Adicionar colega" }),
  );
  const send = form.getByRole("button", { name: "Enviar convite" });
  change(form.getByLabelText("Nome"), "Zé");
  change(form.getByLabelText("ID do Discord (só números)"), "ze#1234");
  expect(send).toBeDisabled();
  change(
    form.getByLabelText("ID do Discord (só números)"),
    "100000000000000001",
  );
  fireEvent.click(send);
  await screen.findByText(/não chegou: o bot não lhe consegue escrever/);
  expect(calls.find((c) => c.method === "POST")?.body).toEqual({
    name: "Zé",
    discordUserId: "100000000000000001",
  });
});

it("offers for each row only what it allows", async () => {
  const calls = show({ "POST invite": { id: "d2", delivered: true } });
  const buttons = async (name: string) =>
    within(await screen.findByRole("listitem", { name }))
      .getAllByRole("button")
      .map((b) => b.textContent);
  expect(await buttons("#alertas")).toEqual(["Enviar teste", "Remover"]);
  expect(await buttons("Rui")).toEqual(["Reenviar convite", "Remover"]);
  // Who refused cannot be invited again.
  expect(await buttons("Eva")).toEqual(["Remover"]);
  screen.getByText(/recusou o convite/);

  fireEvent.click(screen.getByRole("button", { name: "Reenviar convite" }));
  await screen.findByText(/Convite enviado/);
  const eva = within(screen.getByRole("listitem", { name: "Eva" }));
  fireEvent.click(eva.getByRole("button", { name: "Remover" }));
  fireEvent.click(eva.getByRole("button", { name: "Confirmar: remover" }));
  await screen.findByText("Ligação removida.");
  expect(calls.find((c) => c.method === "DELETE")?.url).toBe(
    "/api/v1/organizations/o1/notification-destinations/d3",
  );
});

it("hides from who cannot manage what they cannot do", async () => {
  show({ "GET discord": { ...overview, canManage: false, destinations: [] } });
  await screen.findByRole("button", { name: "Ligar a minha conta" });
  expect(screen.queryByRole("form")).toBeNull();
});
