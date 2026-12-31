// What the API leaves in the fragment of /sso/complete (ADR-040): a code that
// works once, the reason of a refusal, or the result of a test.
export type SSOResult =
  | { kind: "code"; code: string }
  | { kind: "error"; reason: string }
  | { kind: "test"; reason: string };

export function parseSSOResult(
  location: Pick<Location, "pathname" | "hash">,
): SSOResult | null {
  if (location.pathname !== "/sso/complete") return null;
  const params = new URLSearchParams(location.hash.replace(/^#/, ""));
  const code = params.get("code");
  if (code) return { kind: "code", code };
  const test = params.get("test");
  if (test) return { kind: "test", reason: test };
  return { kind: "error", reason: params.get("error") ?? "expired" };
}

// takeSSOResult reads the result and removes the code from the address bar and
// from the history of the browser.
export function takeSSOResult(): SSOResult | null {
  const result = parseSSOResult(window.location);
  if (result) window.history.replaceState(null, "", "/");
  return result;
}

// isWebAddress refuses "javascript:" and other schemes.
export function isWebAddress(address: string): boolean {
  return URL.canParse(address) && new URL(address).protocol === "https:";
}

// leaveTo sends the browser to the identity provider.
export function leaveTo(address: string): void {
  if (isWebAddress(address)) window.location.assign(address);
}
