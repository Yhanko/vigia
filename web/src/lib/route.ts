// Links in notifications open one incident or one issue. Everything else in the
// application is a tab without an address.

export interface Route {
  orgId: string;
  kind: "incidents" | "issues";
  id: string;
}

const UUID = "[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}";
const LINK = new RegExp(
  `^/organizations/(${UUID})/(incidents|issues)/(${UUID})/?$`,
);

export function parseRoute(path: string): Route | null {
  const m = LINK.exec(path);
  return m ? { orgId: m[1], kind: m[2] as Route["kind"], id: m[3] } : null;
}

export function routePath(r: Route): string {
  return `/organizations/${r.orgId}/${r.kind}/${r.id}`;
}
