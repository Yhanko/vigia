import { createHmac, randomBytes } from "node:crypto";
import { expect, type APIRequestContext, type Page } from "@playwright/test";

const MAILPIT = process.env.E2E_MAILPIT_URL ?? "http://127.0.0.1:8025";

export interface Account {
  email: string;
  password: string;
  totpSecret?: string;
  lastCode?: string;
}

export function newAccount(name: string): Account {
  const id = randomBytes(6).toString("hex");
  return {
    email: `${name}-${id}@example.com`,
    password: randomBytes(16).toString("base64url"),
  };
}

// totp is the six-digit code of RFC 6238.
function totp(secret: string, at = Date.now()): string {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const bits = [...secret.replace(/=+$/, "")]
    .map((c) => alphabet.indexOf(c).toString(2).padStart(5, "0"))
    .join("");
  const key = Buffer.from(
    (bits.match(/.{8}/g) ?? []).map((b) => parseInt(b, 2)),
  );
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(at / 30_000)));
  const mac = createHmac("sha1", key).update(counter).digest();
  const offset = mac[mac.length - 1] & 0xf;
  const code = (mac.readUInt32BE(offset) & 0x7fffffff) % 1_000_000;
  return String(code).padStart(6, "0");
}

// nextCode never repeats a code: each one is accepted once.
export async function nextCode(account: Account): Promise<string> {
  let code = totp(account.totpSecret ?? "");
  while (code === account.lastCode) {
    await new Promise((done) => setTimeout(done, 1_000));
    code = totp(account.totpSecret ?? "");
  }
  account.lastCode = code;
  return code;
}

// mailLink waits for a message and returns the path of the link in it.
export async function mailLink(
  request: APIRequestContext,
  to: string,
  pattern: RegExp,
): Promise<string> {
  let found = "";
  await expect(async () => {
    const list = await request.get(
      `${MAILPIT}/api/v1/search?query=${encodeURIComponent(`to:"${to}"`)}`,
    );
    const { messages } = (await list.json()) as { messages: { ID: string }[] };
    for (const { ID } of messages) {
      const mail = await request.get(`${MAILPIT}/api/v1/message/${ID}`);
      const { Text } = (await mail.json()) as { Text: string };
      const match = pattern.exec(Text);
      if (match) found = match[0];
    }
    expect(found).not.toBe("");
  }).toPass({ timeout: 40_000 });
  return found;
}

export async function register(
  page: Page,
  request: APIRequestContext,
  account: Account,
) {
  await page.goto("/");
  await page.getByRole("button", { name: "Criar conta" }).click();
  await page.getByLabel("Nome").fill("Pessoa de teste");
  await page.getByLabel("Email").fill(account.email);
  await page.getByLabel(/Palavra-passe/).fill(account.password);
  await page.getByRole("button", { name: "Criar conta" }).click();
  await expect(page.getByText(/Conta criada/)).toBeVisible();
  const link = await mailLink(
    request,
    account.email,
    /\/verify-email\?token=[\w-]+/,
  );
  await page.goto(link);
  await page.getByRole("button", { name: "Confirmar o meu email" }).click();
  await expect(page.getByText("Email confirmado")).toBeVisible();
  expect(page.url()).not.toContain("token");
  await page.getByRole("button", { name: "Ir para a entrada" }).click();
}

export async function signIn(page: Page, account: Account) {
  await page.getByLabel("Email").fill(account.email);
  await page.getByLabel("Palavra-passe").fill(account.password);
  await page.getByRole("button", { name: "Entrar", exact: true }).click();
  if (account.totpSecret) {
    await page.getByLabel(/Código de 6 dígitos/).fill(await nextCode(account));
    await page.getByRole("button", { name: "Confirmar MFA" }).click();
  }
  await expect(page.getByRole("navigation")).toBeVisible();
}

export async function openTab(page: Page, name: string | RegExp) {
  await page.getByRole("navigation").getByRole("button", { name }).click();
}

export async function createOrganization(page: Page, name: string) {
  await page.getByLabel("Nome da organização").fill(name);
  await page.getByRole("button", { name: "Criar organização" }).click();
  await expect(page.getByLabel("Organização activa")).toBeVisible();
}

// watch collects what a page must never do: script errors, blocked content
// and scripts that came from the data.
export async function watch(page: Page): Promise<string[]> {
  const problems: string[] = [];
  page.on("pageerror", (e) => problems.push(`script: ${e.message}`));
  page.on("console", (m) => {
    if (/Content Security Policy/i.test(m.text())) problems.push(m.text());
  });
  page.on("dialog", (d) => {
    problems.push(`dialog: ${d.message()}`);
    void d.dismiss();
  });
  return problems;
}
