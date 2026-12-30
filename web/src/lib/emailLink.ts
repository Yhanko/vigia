// Links that Vigia sends by email. Each carries a token that works once.
export interface EmailLink {
  kind: "verify" | "reset" | "invitation";
  token: string;
}

export function parseEmailLink(
  location: Pick<Location, "pathname" | "search">,
): EmailLink | null {
  const invitation = /^\/invitations\/([^/]{1,256})\/?$/.exec(
    location.pathname,
  );
  if (invitation) return { kind: "invitation", token: invitation[1] };
  const kind =
    location.pathname === "/verify-email"
      ? "verify"
      : location.pathname === "/reset-password"
        ? "reset"
        : null;
  const token = new URLSearchParams(location.search).get("token");
  return kind && token ? { kind, token } : null;
}

// takeEmailLink reads the link and removes the token from the address bar and
// from the history of the browser.
export function takeEmailLink(): EmailLink | null {
  const link = parseEmailLink(window.location);
  if (link) window.history.replaceState(null, "", "/");
  return link;
}
