import { describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";
import { IssueDetailCard, OccurrencesChart } from "../components/IssuesView";

const issue = {
  id: "iss-1",
  projectId: "proj-1",
  title: "TimeoutError",
  culprit: "checkout.ts",
  level: "error",
  status: "unresolved",
  firstSeen: "2026-11-28T12:00:00Z",
  lastSeen: "2026-11-28T12:00:00Z",
  eventCount: 3,
  affectedUsersEstimate: 1,
  lastEnvironment: "production",
  lastRelease: "1.4.0",
};

describe("CTO #74 issue detail: chart, assign and resolve in release", () => {
  it("summarises the occurrences for screen readers", () => {
    render(
      <OccurrencesChart
        range="24h"
        buckets={[
          { start: "2026-11-28T10:00:00Z", count: 0 },
          { start: "2026-11-28T11:00:00Z", count: 1 },
          { start: "2026-11-28T12:00:00Z", count: 2 },
        ]}
      />,
    );
    expect(
      screen.getByRole("img", { name: "3 ocorrências nas últimas 24 horas" }),
    ).toBeInTheDocument();
  });

  it("assigns the issue to the chosen member and resolves in the last release", () => {
    const onAssign = vi.fn();
    const onResolveInRelease = vi.fn();
    render(
      <IssueDetailCard
        issue={issue}
        events={[]}
        onAction={() => {}}
        occurrences={[]}
        members={[
          { userId: "u-1", name: "Ana", email: "ana@vigia.ao" },
          { userId: "u-2", name: "", email: "rui@vigia.ao" },
        ]}
        onAssign={onAssign}
        onResolveInRelease={onResolveInRelease}
      />,
    );

    fireEvent.change(screen.getByLabelText("Atribuído a"), {
      target: { value: "u-2" },
    });
    expect(onAssign).toHaveBeenCalledWith("u-2");
    expect(
      screen.getByRole("option", { name: "rui@vigia.ao" }),
    ).toBeInTheDocument();

    fireEvent.click(
      screen.getByRole("button", { name: "Resolver na release 1.4.0" }),
    );
    expect(onResolveInRelease).toHaveBeenCalledWith("1.4.0");
  });

  it("explains when an issue was resolved in a release", () => {
    render(
      <IssueDetailCard
        issue={{ ...issue, status: "resolved", resolvedInRelease: "1.4.0" }}
        events={[]}
        onAction={() => {}}
      />,
    );
    expect(
      screen.getByText(
        /só reabre se o erro aparecer numa release mais recente/,
      ),
    ).toBeInTheDocument();
  });
});
