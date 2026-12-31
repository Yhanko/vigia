import { afterEach, expect, it, vi } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { ProjectPrivacy } from "../components/ProjectPrivacy";
import type { Schemas } from "../components/ui";

const project = {
  id: "p1",
  name: "API",
  privacy: {
    allowRequestBody: false,
    allowUserIp: false,
    inboundFilters: {
      browserExtensions: true,
      localhost: false,
      crawlers: true,
    },
  },
} as Schemas["ProjectResponse"];

afterEach(() => vi.restoreAllMocks());

const show = () =>
  render(
    <QueryClientProvider client={new QueryClient()}>
      <ProjectPrivacy orgId="o1" project={project} />
    </QueryClientProvider>,
  );

it("sends every setting, changing only what was changed", async () => {
  const spy = vi
    .spyOn(globalThis, "fetch")
    .mockResolvedValue(new Response(JSON.stringify(project)));
  show();
  const save = screen.getByRole("button", { name: "Guardar privacidade" });
  expect(save).toBeDisabled();
  fireEvent.click(screen.getByLabelText(/Ignorar erros de localhost/));
  fireEvent.click(save);
  await screen.findByText(/Já está em vigor/);
  const [url, init] = spy.mock.calls[0];
  expect(url).toBe("/api/v1/organizations/o1/projects/p1/privacy");
  expect(init?.method).toBe("PUT");
  expect(JSON.parse(String(init?.body))).toEqual({
    allowRequestBody: false,
    allowUserIp: false,
    inboundFilters: {
      browserExtensions: true,
      localhost: true,
      crawlers: true,
    },
  });
});

it("says when the person may not change it", async () => {
  vi.spyOn(globalThis, "fetch").mockResolvedValue(
    new Response(JSON.stringify({ error: { code: "FORBIDDEN" } }), {
      status: 403,
    }),
  );
  show();
  fireEvent.click(screen.getByLabelText(/endereço IP completo/));
  fireEvent.click(screen.getByRole("button", { name: "Guardar privacidade" }));
  expect(await screen.findByRole("alert")).toHaveTextContent(
    "Não tens permissão",
  );
  expect(screen.getByLabelText(/endereço IP completo/)).toBeChecked();
});
