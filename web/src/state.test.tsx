import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { StoreProvider, useStore } from "./state";
import type { Workspace } from "./types";

const workspace: Workspace = {
  id: "workspace-1",
  name: "DVWA",
  revision: 5,
  created_at: "2026-01-01T00:00:00Z",
  updated_at: "2026-01-01T00:01:00Z",
  openapi: { filename: "openapi.json", sha256: "abc", title: "DVWA", version: "1", operation_count: 69 },
  service_config: {},
  planner_config: {},
  bundles: [],
};

function StateProbe() {
  const store = useStore();
  return (
    <>
      <output data-testid="revision">{store.summaries[0]?.revision ?? 0}</output>
      <button onClick={() => store.updateWorkspace(workspace)}>Update workspace</button>
    </>
  );
}

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("workspace store", () => {
  it("propagates a workspace revision into its cached summary", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response(
        JSON.stringify([{
          id: workspace.id,
          name: workspace.name,
          revision: 4,
          updated_at: workspace.updated_at,
          genuine_operation_count: 69,
          proposed_decoy_count: 0,
          plan_state: "none",
        }]),
        { status: 200, headers: { "Content-Type": "application/json" } },
      ),
    );

    render(<StoreProvider><StateProbe /></StoreProvider>);
    expect(await screen.findByTestId("revision")).toHaveTextContent("4");

    fireEvent.click(screen.getByRole("button", { name: "Update workspace" }));
    expect(screen.getByTestId("revision")).toHaveTextContent("5");
  });
});
