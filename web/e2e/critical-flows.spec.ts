import { randomBytes } from "node:crypto";
import { expect, test } from "@playwright/test";
import {
  createOrganization,
  mailLink,
  newAccount,
  nextCode,
  openTab,
  register,
  signIn,
  watch,
} from "./helpers";

const EVIL = '<img src=x onerror="alert(1)">';
const run = randomBytes(4).toString("hex");

// One story, in the order a customer lives it (README §15.2).
test("from the first sign-up to a resolved incident", async ({
  browser,
  page,
  request,
}) => {
  test.setTimeout(240_000);
  const problems = await watch(page);
  const owner = newAccount("owner");
  let apiKey = "";
  let incidentPath = "";

  const sendCPU = async (value: number) => {
    const res = await request.post("/api/v1/ingest/metrics", {
      headers: { Authorization: `Bearer ${apiKey}` },
      data: {
        metrics: [
          { name: "app.cpu", type: "gauge", value, labels: { host: "web-1" } },
        ],
      },
    });
    expect(res.ok(), await res.text()).toBe(true);
  };

  await test.step("signs up, confirms the email and signs in", async () => {
    await register(page, request, owner);
    await signIn(page, owner);
    await createOrganization(page, `E2E ${run}`);
  });

  await test.step("turns on two-step sign-in", async () => {
    await openTab(page, "A minha conta");
    await page.getByRole("button", { name: "Configurar" }).click();
    owner.totpSecret =
      (await page.getByLabel("Chave", { exact: true }).textContent()) ?? "";
    await page.getByLabel("Código de 6 dígitos").fill(await nextCode(owner));
    await page.getByRole("button", { name: "Activar" }).click();
    await expect(page.getByLabel("Códigos de recuperação")).toBeVisible();
  });

  await test.step("creates a project and an ingest key", async () => {
    await openTab(page, "Projectos e SDK");
    await page.getByLabel("Nome do projecto").fill("API");
    await page.getByRole("button", { name: "Criar projecto" }).click();
    await expect(page.getByText(/A aguardar o primeiro evento/)).toBeVisible();
    await openTab(page, "Credenciais");
    await page.getByLabel("Nome da credencial").fill("Métricas");
    await page.getByLabel("Tipo de credencial").selectOption("ingest");
    await page.getByRole("button", { name: "Criar credencial" }).click();
    const secret = page.getByText(/^vg_ing_\S+$/);
    await expect(secret).toBeVisible();
    apiKey = (await secret.textContent())?.trim() ?? "";
  });

  await test.step("shows the metrics that arrive", async () => {
    await sendCPU(20);
    await expect(async () => {
      await openTab(page, "Resumo");
      await openTab(page, "Métricas");
      await expect(page.getByRole("img", { name: /app\.cpu/ })).toBeVisible({
        timeout: 5_000,
      });
    }).toPass({ timeout: 60_000 });
    await expect(page.getByText("host: web-1").first()).toBeVisible();
  });

  await test.step("receives alerts by email", async () => {
    await openTab(page, /Notificações/);
    await page.getByLabel("Email de destino").fill(owner.email);
    await page.getByRole("button", { name: "Adicionar" }).click();
    await expect(page.getByText("Destino de email criado.")).toBeVisible();
  });

  await test.step("puts somebody on call and turns on the escalation", async () => {
    await openTab(page, "Incidentes");
    const area = page.getByRole("region", { name: "Escalonamento e turnos" });
    await area.getByRole("button", { name: "Novo turno" }).click();
    const shift = area.getByRole("form", { name: "Novo turno" });
    await shift.getByLabel("Nome do turno").fill("Primário");
    await shift.getByLabel("Primeiro dia").fill("2026-01-05");
    await shift
      .getByLabel("Acrescentar pessoa ao turno")
      .selectOption({ label: "Pessoa de teste" });
    await shift.getByRole("button", { name: "Guardar turno" }).click();
    await expect(area.getByText("De serviço: Pessoa de teste")).toBeVisible();
    await area.getByLabel("Escalonamento ligado").check();
    await area.getByRole("button", { name: "Acrescentar nível" }).click();
    await area
      .getByLabel("Acrescentar quem avisar")
      .selectOption({ label: "Primário" });
    await area.getByRole("button", { name: "Guardar escalonamento" }).click();
    await expect(area.getByText("Escalonamento guardado.")).toBeVisible();
  });

  await test.step("a rule opens an incident, seen without reloading", async () => {
    await openTab(page, "Alertas");
    const form = page.getByRole("form", { name: "Nova regra de métrica" });
    await form.getByLabel("Nome").fill(`CPU alta ${EVIL}`);
    await form.getByLabel("Limite").fill("90");
    await form.getByLabel("Cálculo").selectOption("max");
    await form.getByRole("button", { name: /Experimentar/ }).click();
    await expect(page.getByLabel("Resultado da experiência")).toContainText(
      "não alertava",
    );
    await form.getByRole("button", { name: "Criar regra" }).click();
    await expect(page.getByRole("status")).toContainText("criada");
    await openTab(page, "Incidentes");
    await expect(page.getByText("Sem incidentes")).toBeVisible();
    await sendCPU(97);
    const incident = page
      .getByLabel("Lista de incidentes")
      .getByRole("button", { name: /CPU alta/ });
    await expect(incident).toBeVisible({ timeout: 55_000 });
    await expect(incident).toContainText("<img src=x");
    // The person is on call too: the first level of the escalation, which can
    // come at the same moment, is a second notification.
    await expect(
      page.getByRole("button", { name: /Notificações [12] por ler/ }),
    ).toBeVisible();
  });

  await test.step("the email leads to the incident", async () => {
    incidentPath = await mailLink(
      request,
      owner.email,
      /\/organizations\/[\w-]+\/incidents\/[\w-]+/,
    );
    await page.goto(incidentPath); // still signed in
    const incident = page.getByRole("article", { name: "Incidente" });
    await expect(incident).toContainText("CPU alta");
    await expect(
      incident.getByText(/Nível 1, volta 1. Pessoas: Pessoa de teste/),
    ).toBeVisible({ timeout: 70_000 });
    await incident.getByRole("button", { name: "Reconhecer" }).click();
    await expect(page.getByText("Incidente reconhecido.")).toBeVisible();
    await incident.getByLabel("Nova nota").fill(`A investigar ${EVIL}`);
    await incident.getByRole("button", { name: "Acrescentar nota" }).click();
    await expect(
      incident.getByText(`A investigar ${EVIL}`, { exact: true }).first(),
    ).toBeVisible();
    await incident.getByRole("button", { name: "Resolver" }).click();
    await expect(page.getByText("Incidente resolvido.")).toBeVisible();
    await expect(page.locator("main img")).toHaveCount(0);
  });

  await test.step("another customer cannot open it", async () => {
    const other = await browser.newContext();
    const stranger = await other.newPage();
    const account = newAccount("stranger");
    await register(stranger, request, account);
    await signIn(stranger, account);
    await createOrganization(stranger, `Outra ${run}`);
    await stranger.goto(incidentPath);
    await expect(stranger.getByRole("alert").first()).toContainText(
      "não tens acesso",
    );
    await expect(stranger.getByText("CPU alta")).toHaveCount(0);
    await other.close();
  });

  expect(problems).toEqual([]);
});
