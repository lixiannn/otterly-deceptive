import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import App from "./App";
import { ReviewEditor } from "./components/ReviewEditor";
import type { Workspace } from "./types";
import { defaultServiceConfig } from "./utils";

const sampleWorkspace: Workspace = {
  id: "workspace-1",
  name: "Orders",
  revision: 4,
  created_at: "2026-01-01T00:00:00Z",
  updated_at: "2026-01-01T00:00:00Z",
  openapi: { filename: "openapi.yaml", sha256: "abc", title: "Orders API", version: "1", operation_count: 1 },
  service_config: {},
  planner_config: {},
  plan: {
    version: "2",
    summary: "Orders plan",
    resources: [],
    operations: [
      { id: "orders_shadow", kind: "genuine_shadow", method: "GET", path: "/orders", action: "list" },
      { id: "decoy_export", kind: "decoy", method: "POST", path: "/orders/export", action: "fixed", public_summary: "Export orders", response: { body: "fixed", fixture: { status: "ready" } } },
    ],
  },
  validation: { input_hash: "hash", plan_sha256: "a".repeat(64), validated_at: "2026-01-01T00:00:00Z", report: { valid: true } },
  current_validation: { valid: true },
  spec: {
    title: "Orders API",
    version: "1",
    source_sha256: "abc",
    operations: [{ id: "listOrders", kind: "genuine", method: "GET", path: "/orders", action: "list" }],
  },
  bundles: [],
};

function jsonResponse(value: unknown) {
  return Promise.resolve(new Response(JSON.stringify(value), { status: 200, headers: { "Content-Type": "application/json" } }));
}

function responseFor(value: unknown): Response {
  return new Response(JSON.stringify(value), { status: 200, headers: { "Content-Type": "application/json" } });
}

function deferredResponse() {
  let resolve!: (response: Response) => void;
  const promise = new Promise<Response>((done) => { resolve = done; });
  return { promise, resolve };
}

function navigate(path: string) {
  act(() => {
    window.history.pushState(null, "", path);
    window.dispatchEvent(new PopStateEvent("popstate"));
  });
}

beforeEach(() => {
  window.history.replaceState(null, "", "/applications");
  window.localStorage.clear();
});

afterEach(() => { cleanup(); vi.restoreAllMocks(); });

describe("management dashboard", () => {
  it("opens the unified operation inventory and exposes the side inspector", async () => {
    window.history.replaceState(null, "", "/applications/workspace-1/plans");
    vi.spyOn(globalThis, "fetch").mockImplementation((input) => {
      const url = String(input);
      if (url === "/api/v1/workspaces") return jsonResponse([{ id: "workspace-1", name: "Orders", updated_at: "2026", genuine_operation_count: 1, proposed_decoy_count: 1, plan_state: "validated" }]);
      if (url === "/api/v1/workspaces/workspace-1") return jsonResponse(sampleWorkspace);
      if (url.endsWith("/plan-jobs")) return jsonResponse([]);
      return jsonResponse({});
    });
    render(<App />);
    expect(await screen.findByText("/orders/export")).toBeInTheDocument();
    expect(screen.getAllByText("Genuine with shadow").length).toBeGreaterThan(0);
    fireEvent.click(screen.getAllByRole("button", { name: "Inspect" })[0]);
    expect(await screen.findByRole("complementary", { name: "Operation details" })).toBeInTheDocument();
  });

  it("summarizes generated feature operations without anchor coverage", async () => {
    const coverageWorkspace: Workspace = {
      ...sampleWorkspace,
      service_config: { decoy_coverage_percent: 50 },
      spec: {
        ...sampleWorkspace.spec!,
        operations: [
          { id: "json1", kind: "genuine", method: "GET", path: "/json1", action: "get", response: { content_type: "application/json" } },
          { id: "json2", kind: "genuine", method: "GET", path: "/json2", action: "get", response: { content_type: "application/json" } },
          { id: "json3", kind: "genuine", method: "GET", path: "/json3", action: "get", response: { content_type: "application/json" } },
          { id: "html", kind: "genuine", method: "GET", path: "/html", action: "get", response: { content_type: "text/html" } },
        ],
      },
      plan: {
        ...sampleWorkspace.plan!,
        operations: [
          { id: "json1_decoy", kind: "decoy", method: "GET", path: "/json1/extra", action: "get", anchor_operation_id: "json1" },
          { id: "json2_decoy", kind: "decoy", method: "GET", path: "/json2/extra", action: "get", anchor_operation_id: "json2" },
        ],
      },
    };
    window.history.replaceState(null, "", "/applications/workspace-1/plans");
    vi.spyOn(globalThis, "fetch").mockImplementation((input) => {
      const url = String(input);
      if (url === "/api/v1/workspaces") return jsonResponse([{ id: "workspace-1", name: "Orders", updated_at: "2026", genuine_operation_count: 4, proposed_decoy_count: 2, plan_state: "validated" }]);
      if (url === "/api/v1/workspaces/workspace-1") return jsonResponse(coverageWorkspace);
      if (url.endsWith("/plan-jobs")) return jsonResponse([]);
      return jsonResponse({});
    });
    render(<App />);
    expect(await screen.findByText("/json1/extra")).toBeInTheDocument();
    const strip = screen.getByLabelText("Portfolio summary");
    expect(within(strip).getByLabelText("Feature operations")).toHaveTextContent("2 feature operations");
    expect(within(strip).getByLabelText("HTTP method count")).toHaveTextContent("1 HTTP methods");
  });

  it("loads a malformed stored plan without crashing the dashboard", async () => {
    window.history.replaceState(null, "", "/applications/workspace-1/plans");
    const malformedWorkspace: Workspace = {
      ...sampleWorkspace,
      plan: {
        ...sampleWorkspace.plan!,
        resources: null as unknown as [],
        operations: null as unknown as [],
      },
    };
    vi.spyOn(globalThis, "fetch").mockImplementation((input) => {
      const url = String(input);
      if (url === "/api/v1/workspaces") return jsonResponse([{ id: "workspace-1", name: "Orders", updated_at: "2026", genuine_operation_count: 1, proposed_decoy_count: 0, plan_state: "invalid" }]);
      if (url === "/api/v1/workspaces/workspace-1") return jsonResponse(malformedWorkspace);
      if (url.endsWith("/plan-jobs")) return jsonResponse([]);
      return jsonResponse({});
    });
    render(<App />);
    expect(await screen.findByText("/orders")).toBeInTheDocument();
    expect(screen.getByText("1 operations")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Save plan" })).toBeDisabled();
  });

  it("retains a dirty operation draft across navigation and invalid JSON never resets", async () => {
    window.history.replaceState(null, "", "/applications/workspace-1/plans");
    vi.spyOn(globalThis, "fetch").mockImplementation((input) => {
      const url = String(input);
      if (url === "/api/v1/workspaces") return jsonResponse([{ id: "workspace-1", name: "Orders", updated_at: "2026", genuine_operation_count: 1, proposed_decoy_count: 1, plan_state: "validated" }]);
      if (url === "/api/v1/workspaces/workspace-1") return jsonResponse(sampleWorkspace);
      if (url.endsWith("/plan-jobs")) return jsonResponse([]);
      return jsonResponse({});
    });
    render(<App />);
    await screen.findByText("/orders/export");
    fireEvent.click(screen.getAllByRole("button", { name: "Inspect" })[1]);
    const operationID = screen.getByLabelText("Operation ID") as HTMLInputElement;
    fireEvent.change(operationID, { target: { value: "renamed_decoy" } });
    expect(operationID.value).toBe("renamed_decoy");
    fireEvent.click(screen.getByRole("button", { name: "Applications" }));
    await screen.findByRole("heading", { name: "Applications" });
    fireEvent.click(screen.getByRole("button", { name: /Deception Plans/ }));
    await screen.findByText("/orders/export");
    fireEvent.click(screen.getAllByRole("button", { name: "Inspect" })[1]);
    expect((screen.getByLabelText("Operation ID") as HTMLInputElement).value).toBe("renamed_decoy");
    fireEvent.click(screen.getByText("Schemas and synthetic response"));
    const fixture = screen.getByLabelText("Response contract");
    fireEvent.change(fixture, { target: { value: "{" } });
    expect(fixture).toHaveValue("{");
    expect(screen.getByText("Invalid JSON. This text can be edited but cannot be saved yet.")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Save plan" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Validate" })).toBeDisabled();
    fireEvent.change(fixture, { target: { value: "{}" } });
    await waitFor(() => expect(screen.getByRole("button", { name: "Save plan" })).toBeEnabled());
  });

  it("blocks saving invalid resource JSON and recovers after correction", async () => {
    window.history.replaceState(null, "", "/applications/workspace-1/plans");
    vi.spyOn(globalThis, "fetch").mockImplementation((input) => {
      const url = String(input);
      if (url === "/api/v1/workspaces") return jsonResponse([{ id: "workspace-1", name: "Orders", updated_at: "2026", genuine_operation_count: 1, proposed_decoy_count: 1, plan_state: "validated" }]);
      if (url === "/api/v1/workspaces/workspace-1") return jsonResponse(sampleWorkspace);
      if (url.endsWith("/plan-jobs")) return jsonResponse([]);
      return jsonResponse({});
    });
    render(<App />);
    await screen.findByText("/orders/export");
    fireEvent.change(screen.getByLabelText("Summary"), { target: { value: "Updated plan summary" } });
    const resources = screen.getByLabelText("Resources") as HTMLTextAreaElement;
    fireEvent.change(resources, { target: { value: "{" } });
    expect(resources).toHaveValue("{");
    expect(screen.getByRole("button", { name: "Save plan" })).toBeDisabled();
    await waitFor(() => expect(screen.getByRole("button", { name: "Save plan" })).toBeDisabled());
    fireEvent.change(resources, { target: { value: "[]" } });
    await waitFor(() => expect(screen.getByRole("button", { name: "Save plan" })).toBeEnabled());
  });

  it("shows blocking validation findings next to the affected operation", async () => {
    window.history.replaceState(null, "", "/applications/workspace-1/plans");
    const report = { valid: false, findings: [{ path: "operations[1].id", message: "duplicate operation ID" }] };
    const invalidWorkspace: Workspace = {
      ...sampleWorkspace,
      validation: { ...sampleWorkspace.validation!, report },
      current_validation: report,
    };
    vi.spyOn(globalThis, "fetch").mockImplementation((input) => {
      const url = String(input);
      if (url === "/api/v1/workspaces") return jsonResponse([{ id: "workspace-1", name: "Orders", updated_at: "2026", genuine_operation_count: 1, proposed_decoy_count: 1, plan_state: "invalid" }]);
      if (url === "/api/v1/workspaces/workspace-1") return jsonResponse(invalidWorkspace);
      if (url.endsWith("/plan-jobs")) return jsonResponse([]);
      return jsonResponse({});
    });
    render(<App />);
    expect(await screen.findByText("1 finding")).toBeInTheDocument();
    expect(screen.getByText("duplicate operation ID")).toBeInTheDocument();
    expect(screen.getByRole("alert")).toHaveTextContent("Plan validation failed");
    expect(screen.getByRole("alert")).toHaveTextContent("operations[1].id: duplicate operation ID");
    fireEvent.click(screen.getAllByRole("button", { name: "Inspect" })[1]);
    expect(await screen.findByRole("heading", { name: "Validation findings" })).toBeInTheDocument();
  });

  it("shows readable validation findings for legacy succeeded jobs with invalid plans", async () => {
    window.history.replaceState(null, "", "/applications/workspace-1/plans");
    const invalidReport = { valid: false, findings: [{ path: "operations", message: "plan has no operations" }] };
    const legacyJob = {
      id: "job-invalid",
      workspace_id: "workspace-1",
      status: "succeeded",
      input_revision: 4,
      plan_sha256: "b".repeat(64),
      validation: invalidReport,
      created_at: "2026-01-01T00:00:00Z",
      finished_at: "2026-01-01T00:00:01Z",
    };
    vi.spyOn(globalThis, "fetch").mockImplementation((input) => {
      const url = String(input);
      if (url === "/api/v1/workspaces") return jsonResponse([{ id: "workspace-1", name: "Orders", updated_at: "2026", genuine_operation_count: 1, proposed_decoy_count: 0, plan_state: "invalid" }]);
      if (url === "/api/v1/workspaces/workspace-1") return jsonResponse({ ...sampleWorkspace, current_validation: invalidReport, validation: { ...sampleWorkspace.validation!, report: invalidReport } });
      if (url.endsWith("/plan-jobs")) return jsonResponse([legacyJob]);
      return jsonResponse({});
    });
    render(<App />);
    expect(await screen.findByText("Generated plan is invalid")).toBeInTheDocument();
    expect(screen.getByText("Plan validation failed: operations: plan has no operations.")).toBeInTheDocument();
  });

  it("exposes every failed generation finding", async () => {
    window.history.replaceState(null, "", "/applications/workspace-1/plans");
    const findings = Array.from({ length: 6 }, (_, index) => ({ path: `operations[${index}]`, message: `finding ${index + 1}` }));
    const failedJob = {
      id: "job-failed",
      workspace_id: "workspace-1",
      status: "failed",
      input_revision: 4,
      error: "Generated plan is invalid: operations[0]: finding 1. (5 more finding(s) not shown.)",
      validation: { valid: false, findings },
      created_at: "2026-01-01T00:00:00Z",
      finished_at: "2026-01-01T00:00:01Z",
    };
    vi.spyOn(globalThis, "fetch").mockImplementation((input) => {
      const url = String(input);
      if (url === "/api/v1/workspaces") return jsonResponse([{ id: "workspace-1", name: "Orders", updated_at: "2026", genuine_operation_count: 1, proposed_decoy_count: 0, plan_state: "invalid" }]);
      if (url === "/api/v1/workspaces/workspace-1") return jsonResponse(sampleWorkspace);
      if (url.endsWith("/plan-jobs")) return jsonResponse([failedJob]);
      return jsonResponse({});
    });
    render(<App />);
    expect(await screen.findByText("Generation failed")).toBeInTheDocument();
    fireEvent.click(screen.getByText("Review all 6 generation findings"));
    expect(screen.getByText("finding 6")).toBeInTheDocument();
  });

  it("tells the reviewer when a failed generation preserved an editable draft", async () => {
    window.history.replaceState(null, "", "/applications/workspace-1/plans");
    const report = { valid: false, findings: [{ path: "operations[1]", message: "decoy overlaps genuine operation GET /orders" }] };
    let repairRequest: { url: string; init?: RequestInit } | undefined;
    const failedJob = {
      id: "job-failed-draft",
      workspace_id: "workspace-1",
      status: "failed",
      input_revision: 4,
      plan_sha256: "b".repeat(64),
      error: "planner failed after 3 attempt(s): semantic_failure: route collision",
      validation: report,
      created_at: "2026-01-01T00:00:00Z",
      finished_at: "2026-01-01T00:00:01Z",
    };
    vi.spyOn(globalThis, "fetch").mockImplementation((input, init) => {
      const url = String(input);
      if (url === "/api/v1/workspaces") return jsonResponse([{ id: "workspace-1", name: "Orders", updated_at: "2026", genuine_operation_count: 1, proposed_decoy_count: 1, plan_state: "invalid" }]);
      if (url === "/api/v1/workspaces/workspace-1") return jsonResponse({ ...sampleWorkspace, current_validation: report, validation: { ...sampleWorkspace.validation!, plan_sha256: failedJob.plan_sha256, report } });
      if (url.endsWith("/plan-jobs")) return jsonResponse([failedJob]);
      if (url.endsWith("/plan-jobs/job-failed-draft/repair")) {
        repairRequest = { url, init };
        return jsonResponse({ ...failedJob, id: "job-repair", kind: "repair", source_job_id: failedJob.id });
      }
      return jsonResponse({});
    });
    render(<App />);
    expect(await screen.findByText("Generated draft needs fixes")).toBeInTheDocument();
    expect(screen.getByText(/Repair asks the configured model/)).toBeInTheDocument();
    expect(screen.getByText("1 finding")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Repair" }));
    await waitFor(() => expect(repairRequest?.url).toBe("/api/v1/workspaces/workspace-1/plan-jobs/job-failed-draft/repair"));
    expect(repairRequest?.init?.method).toBe("POST");
    expect(new Headers(repairRequest?.init?.headers).get("If-Match")).toBe("4");
  });

  it("clears a failed generation alert after its preserved draft is replaced by a validated plan", async () => {
    window.history.replaceState(null, "", "/applications/workspace-1/plans");
    const staleReport = { valid: false, findings: [{ path: "operations[1]", message: "stale overlap finding" }] };
    const failedJob = {
      id: "job-failed-now-valid",
      workspace_id: "workspace-1",
      status: "failed",
      input_revision: 4,
      plan_sha256: "b".repeat(64),
      error: "planner failed after 3 attempt(s): semantic_failure: stale overlap finding",
      validation: staleReport,
      created_at: "2026-01-01T00:00:00Z",
      finished_at: "2026-01-01T00:00:01Z",
    };
    let jobsRequested = false;
    vi.spyOn(globalThis, "fetch").mockImplementation((input) => {
      const url = String(input);
      if (url === "/api/v1/workspaces") return jsonResponse([{ id: "workspace-1", name: "Orders", updated_at: "2026", genuine_operation_count: 1, proposed_decoy_count: 1, plan_state: "validated" }]);
      if (url === "/api/v1/workspaces/workspace-1") return jsonResponse(sampleWorkspace);
      if (url.endsWith("/plan-jobs")) {
        jobsRequested = true;
        return jsonResponse([failedJob]);
      }
      return jsonResponse({});
    });
    render(<App />);
    await screen.findByText("/orders/export");
    await waitFor(() => expect(jobsRequested).toBe(true));
    await act(async () => { await new Promise((resolve) => window.setTimeout(resolve, 0)); });
    expect(screen.queryByText("Generated draft needs fixes")).not.toBeInTheDocument();
    expect(screen.queryByText("Generation failed")).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Repair" })).not.toBeInTheDocument();
  });

  it("labels an active repair distinctly from generation", async () => {
    window.history.replaceState(null, "", "/applications/workspace-1/plans");
    const repairJob = {
      id: "job-repair-running",
      workspace_id: "workspace-1",
      kind: "repair",
      source_job_id: "job-failed-draft",
      status: "running",
      input_revision: 4,
      created_at: "2026-01-01T00:00:00Z",
    };
    vi.spyOn(globalThis, "fetch").mockImplementation((input) => {
      const url = String(input);
      if (url === "/api/v1/workspaces") return jsonResponse([{ id: "workspace-1", name: "Orders", updated_at: "2026", genuine_operation_count: 1, proposed_decoy_count: 1, plan_state: "invalid" }]);
      if (url === "/api/v1/workspaces/workspace-1") return jsonResponse(sampleWorkspace);
      if (url.endsWith("/plan-jobs")) return jsonResponse([repairJob]);
      if (url.endsWith("/plan-jobs/job-repair-running")) return jsonResponse(repairJob);
      return jsonResponse({});
    });
    render(<App />);
    expect(await screen.findByText("Repair running")).toBeInTheDocument();
    expect(screen.getByText("Plan repair continues while you use other pages.")).toBeInTheDocument();
    expect(screen.queryByText("Generation running")).not.toBeInTheDocument();
  });

  it("approves with the validated digest, reviewer, and explicit acknowledgement", async () => {
    window.history.replaceState(null, "", "/applications/workspace-1/plans");
    let approvalRequest: { url: string; init?: RequestInit } | undefined;
    const approvedWorkspace: Workspace = {
      ...sampleWorkspace,
      revision: 5,
      bundles: [{ id: "bundle-1", plan_version: "2", plan_sha256: "a".repeat(64), config_sha256: "b", discovery_sha256: "c", openapi_sha256: "d", reviewed_by: "Ada Reviewer", approved_at: "2026-01-02T00:00:00Z" }],
    };
    vi.spyOn(globalThis, "fetch").mockImplementation((input, init) => {
      const url = String(input);
      if (url === "/api/v1/workspaces") return jsonResponse([{ id: "workspace-1", name: "Orders", updated_at: "2026", genuine_operation_count: 1, proposed_decoy_count: 1, plan_state: "validated" }]);
      if (url === "/api/v1/workspaces/workspace-1") return jsonResponse(sampleWorkspace);
      if (url.endsWith("/plan-jobs")) return jsonResponse([]);
      if (url.endsWith("/approvals")) {
        approvalRequest = { url, init };
        return jsonResponse({ bundle: approvedWorkspace.bundles[0], workspace: approvedWorkspace });
      }
      return jsonResponse({});
    });
    render(<App />);
    await screen.findByText("/orders/export");
    fireEvent.click(screen.getByRole("button", { name: "Approve…" }));
    const approve = screen.getByRole("button", { name: "Approve and create bundle" });
    expect(approve).toBeDisabled();
    fireEvent.change(screen.getByPlaceholderText("Accountable reviewer"), { target: { value: "Ada Reviewer" } });
    fireEvent.click(screen.getByRole("checkbox"));
    expect(approve).toBeEnabled();
    fireEvent.click(approve);
    await waitFor(() => expect(approvalRequest).toBeDefined());
    expect(approvalRequest?.init?.method).toBe("POST");
    expect((approvalRequest?.init?.headers as Record<string, string>)["If-Match"]).toBe("4");
    expect(JSON.parse(String(approvalRequest?.init?.body))).toEqual({ reviewer: "Ada Reviewer", reviewed_sha256: "a".repeat(64), acknowledge_quality_warnings: false });
    expect(await screen.findByText("Plan approved and immutable bundle created.")).toBeInTheDocument();
  });

  it("requires an explicit review acknowledgement before approval", () => {
    render(<ReviewEditor workspace={sampleWorkspace} onUpdated={vi.fn()} notify={vi.fn()} />);
    const approve = screen.getByRole("button", { name: "Approve and create bundle" });
    expect(approve).toBeDisabled();
    fireEvent.change(screen.getByPlaceholderText("Named accountable reviewer"), { target: { value: "Ada Reviewer" } });
    fireEvent.click(screen.getByRole("checkbox"));
    expect(approve).toBeEnabled();
  });

  it("keeps a 120-operation inventory searchable and compact", async () => {
    window.history.replaceState(null, "", "/applications/large/plans");
    const operations = Array.from({ length: 120 }, (_, index) => ({
      id: `list_orders_${index}`,
      kind: "genuine",
      method: "GET",
      path: `/orders/${index}`,
      action: "list",
    }));
    const workspace: Workspace = {
      ...sampleWorkspace,
      id: "large",
      name: "Large API",
      openapi: { filename: "large.yaml", sha256: "abc", title: "Large API", version: "1", operation_count: 120 },
      spec: { title: "Large API", version: "1", source_sha256: "abc", operations },
      plan: { ...sampleWorkspace.plan!, operations: [] },
    };
    vi.spyOn(globalThis, "fetch").mockImplementation((input) => {
      const url = String(input);
      if (url === "/api/v1/workspaces") return jsonResponse([{ id: "large", name: "Large API", updated_at: "2026", genuine_operation_count: 120, proposed_decoy_count: 0, plan_state: "draft" }]);
      if (url === "/api/v1/workspaces/large") return jsonResponse(workspace);
      if (url.endsWith("/plan-jobs")) return jsonResponse([]);
      return jsonResponse({});
    });
    render(<App />);
    expect(await screen.findByText("120 operations")).toBeInTheDocument();
    fireEvent.change(screen.getByPlaceholderText("Search method, path, or operation ID"), { target: { value: "/orders/119" } });
    expect(screen.getByText("/orders/119")).toBeInTheDocument();
    expect(screen.getByText("1 operations")).toBeInTheDocument();
  });

  it("preserves onboarding application details across navigation", async () => {
    window.history.replaceState(null, "", "/applications/new");
    vi.spyOn(globalThis, "fetch").mockImplementation((input) => {
      if (String(input) === "/api/v1/workspaces") return jsonResponse([]);
      return jsonResponse({});
    });
    render(<App />);
    fireEvent.change(await screen.findByLabelText("Application name"), { target: { value: "Payments API" } });
    fireEvent.change(screen.getByLabelText("Origin URL"), { target: { value: "https://payments.internal" } });
    fireEvent.click(screen.getByRole("button", { name: "Applications" }));
    await screen.findByRole("heading", { name: "Applications" });
    navigate("/applications/new");
    expect(await screen.findByLabelText("Application name")).toHaveValue("Payments API");
    expect(screen.getByLabelText("Origin URL")).toHaveValue("https://payments.internal");
  });

  it("toggles OpenAPI discovery from application settings", async () => {
    const settingsWorkspace: Workspace = {
      ...sampleWorkspace,
      service_config: { ...defaultServiceConfig(), origin: "https://orders.internal", discovery: { enabled: false, path: "" } },
    };
    let savedConfig: Record<string, unknown> | undefined;
    window.history.replaceState(null, "", "/applications/workspace-1/settings");
    vi.spyOn(globalThis, "fetch").mockImplementation((input, init) => {
      const url = String(input);
      if (url === "/api/v1/workspaces") return jsonResponse([{ id: "workspace-1", name: "Orders", updated_at: "2026", genuine_operation_count: 1, proposed_decoy_count: 1, plan_state: "approved" }]);
      if (url === "/api/v1/workspaces/workspace-1") return jsonResponse(settingsWorkspace);
      if (url.endsWith("/service-config") && init?.method === "PUT") {
        savedConfig = JSON.parse(String(init.body));
        return jsonResponse({ ...settingsWorkspace, revision: 5, service_config: savedConfig });
      }
      return jsonResponse({});
    });
    render(<App />);
    const discovery = await screen.findByRole("checkbox", { name: /Enable OpenAPI discovery/ });
    await waitFor(() => expect(discovery).not.toBeChecked());
    fireEvent.click(discovery);
    expect(discovery).toBeChecked();
    expect(screen.getByLabelText("Discovery path")).toHaveValue("/openapi.json");
    expect(screen.getByText(/Discovery is advertised on 2 approved OpenAPI operations/)).toBeInTheDocument();
    expect(screen.getByText("/orders")).toBeInTheDocument();
    expect(screen.getByText("/orders/export")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Validate and save" }));
    await waitFor(() => expect(savedConfig?.discovery).toEqual({ enabled: true, path: "/openapi.json" }));
  });

  it("configures dashboard telemetry from application settings", async () => {
    const defaults = defaultServiceConfig();
    const telemetryDefaults = defaults.telemetry as Record<string, unknown>;
    const settingsWorkspace: Workspace = {
      ...sampleWorkspace,
      service_config: {
        ...defaults,
        origin: "https://orders.internal",
        telemetry: { ...telemetryDefaults, audit_path: "/var/log/otterly/audit.jsonl", alert_path: "/var/log/otterly/alerts.jsonl", dashboard_source: "" },
      },
    };
    let savedConfig: Record<string, unknown> | undefined;
    window.history.replaceState(null, "", "/applications/workspace-1/settings");
    vi.spyOn(globalThis, "fetch").mockImplementation((input, init) => {
      const url = String(input);
      if (url === "/api/v1/workspaces") return jsonResponse([{ id: "workspace-1", name: "Orders", updated_at: "2026", genuine_operation_count: 1, proposed_decoy_count: 1, plan_state: "approved" }]);
      if (url === "/api/v1/workspaces/workspace-1") return jsonResponse(settingsWorkspace);
      if (url.endsWith("/service-config") && init?.method === "PUT") {
        savedConfig = JSON.parse(String(init.body));
        return jsonResponse({ ...settingsWorkspace, revision: 5, service_config: savedConfig });
      }
      return jsonResponse({});
    });
    render(<App />);
    fireEvent.click(await screen.findByRole("button", { name: "Dashboard telemetry" }));
    const dashboardTelemetry = await screen.findByRole("checkbox", { name: /Send runtime telemetry to dashboard/ });
    expect(dashboardTelemetry).not.toBeChecked();
    fireEvent.click(dashboardTelemetry);
    expect(screen.getByLabelText("Dashboard telemetry source")).toHaveValue("orders");
    fireEvent.change(screen.getByLabelText("Dashboard telemetry source"), { target: { value: "dvwa" } });
    expect(screen.getByLabelText("Audit log path")).toHaveValue("/var/log/otterly/dvwa/audit.jsonl");
    expect(screen.getByLabelText("Alert log path")).toHaveValue("/var/log/otterly/dvwa/alerts.jsonl");
    fireEvent.click(screen.getByRole("button", { name: "Validate and save" }));
    await waitFor(() => expect(savedConfig?.telemetry).toEqual({
      audit_path: "/var/log/otterly/dvwa/audit.jsonl",
      alert_path: "/var/log/otterly/dvwa/alerts.jsonl",
      dashboard_source: "dvwa",
    }));
  });

  it("preserves the onboarding planner draft across navigation", async () => {
    window.history.replaceState(null, "", "/applications/new?step=3&workspace=workspace-1");
    const plannerWorkspace: Workspace = {
      ...sampleWorkspace,
      planner_config: { provider: "openai-compatible", base_url: "https://models.internal/v1", model: "review-model", api_key_env: "OTTERLY_PLANNER_API_KEY", response_format: "json_object" },
    };
    vi.spyOn(globalThis, "fetch").mockImplementation((input) => {
      const url = String(input);
      if (url === "/api/v1/workspaces") return jsonResponse([{ id: "workspace-1", name: "Orders", updated_at: "2026", genuine_operation_count: 1, proposed_decoy_count: 1, plan_state: "validated" }]);
      if (url === "/api/v1/workspaces/workspace-1") return jsonResponse(plannerWorkspace);
      return jsonResponse([]);
    });
    render(<App />);
    const format = await screen.findByLabelText("Response format");
    await waitFor(() => expect(format).toHaveValue("json_object"));
    fireEvent.change(format, { target: { value: "none" } });
    fireEvent.click(screen.getByRole("button", { name: "Applications" }));
    await screen.findByRole("heading", { name: "Applications" });
    navigate("/applications/new?step=3&workspace=workspace-1");
    expect(await screen.findByLabelText("Response format")).toHaveValue("none");
  });

  it("defaults onboarding model configuration to OpenRouter and DeepSeek", async () => {
    window.history.replaceState(null, "", "/applications/new?step=3&workspace=workspace-1");
    const plannerWorkspace: Workspace = { ...sampleWorkspace, planner_config: undefined };
    vi.spyOn(globalThis, "fetch").mockImplementation((input) => {
      const url = String(input);
      if (url === "/api/v1/workspaces") return jsonResponse([{ id: "workspace-1", name: "Orders", updated_at: "2026", genuine_operation_count: 1, proposed_decoy_count: 1, plan_state: "validated" }]);
      if (url === "/api/v1/workspaces/workspace-1") return jsonResponse(plannerWorkspace);
      return jsonResponse([]);
    });
    render(<App />);
    expect(await screen.findByLabelText("API base URL")).toHaveValue("https://openrouter.ai/api/v1");
    expect(screen.getByLabelText("Model")).toHaveValue("deepseek/deepseek-v4.1-flash-1214");
  });

  it("reuses the uploaded contract and restores application details when navigating back", async () => {
    window.history.replaceState(null, "", "/applications/new?step=2&workspace=workspace-1");
    const savedWorkspace: Workspace = {
      ...sampleWorkspace,
      service_config: { origin: "http://host.docker.internal:8890" },
    };
    vi.spyOn(globalThis, "fetch").mockImplementation((input) => {
      const url = String(input);
      if (url === "/api/v1/workspaces") return jsonResponse([{ id: "workspace-1", name: "Orders", updated_at: "2026", genuine_operation_count: 1, proposed_decoy_count: 1, plan_state: "validated" }]);
      if (url === "/api/v1/workspaces/workspace-1") return jsonResponse(savedWorkspace);
      return jsonResponse([]);
    });
    render(<App />);
    const continueButton = await screen.findByRole("button", { name: "Continue with current contract" });
    expect(continueButton).toBeEnabled();
    fireEvent.click(screen.getByRole("button", { name: "Back" }));
    expect(await screen.findByLabelText("Application name")).toHaveValue("Orders");
    expect(screen.getByLabelText("Origin URL")).toHaveValue("http://host.docker.internal:8890");
    expect(screen.getByRole("button", { name: "Continue" })).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Continue" }));
    expect(await screen.findByRole("button", { name: "Continue with current contract" })).toBeInTheDocument();
  });

  it("keeps the selected workspace when older workspace responses resolve", async () => {
    const a1 = deferredResponse();
    const a2 = deferredResponse();
    const b = deferredResponse();
    let aCalls = 0;
    let bCalled = false;
    const workspaceFor = (id: string, name: string, path: string): Workspace => ({
      ...sampleWorkspace,
      id,
      name,
      spec: { ...sampleWorkspace.spec!, title: name, operations: [{ id: `${id}_list`, kind: "genuine", method: "GET", path, action: "list" }] },
      plan: { ...sampleWorkspace.plan!, operations: [] },
    });
    const workspaceAOld = workspaceFor("app-a", "Alpha", "/alpha-old");
    const workspaceANew = workspaceFor("app-a", "Alpha", "/alpha-new");
    const workspaceB = workspaceFor("app-b", "Beta", "/beta");
    vi.spyOn(globalThis, "fetch").mockImplementation((input) => {
      const url = String(input);
      if (url === "/api/v1/workspaces") return jsonResponse([
        { id: "app-a", name: "Alpha", updated_at: "2026", genuine_operation_count: 1, proposed_decoy_count: 0, plan_state: "draft" },
        { id: "app-b", name: "Beta", updated_at: "2026", genuine_operation_count: 1, proposed_decoy_count: 0, plan_state: "draft" },
      ]);
      if (url === "/api/v1/workspaces/app-a") {
        aCalls++;
        return aCalls === 1 ? a1.promise : a2.promise;
      }
      if (url === "/api/v1/workspaces/app-b") {
        bCalled = true;
        return b.promise;
      }
      return jsonResponse([]);
    });
    window.history.replaceState(null, "", "/applications/app-a/plans");
    render(<App />);
    const switcher = await screen.findByLabelText("Application workspace");
    await waitFor(() => expect(aCalls).toBe(1));
    fireEvent.change(switcher, { target: { value: "app-b" } });
    await waitFor(() => expect(bCalled).toBe(true));
    await act(async () => { b.resolve(responseFor(workspaceB)); await Promise.resolve(); });
    expect(await screen.findByText("/beta")).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Application workspace"), { target: { value: "app-a" } });
    await waitFor(() => expect(aCalls).toBe(2));
    await act(async () => { a1.resolve(responseFor(workspaceAOld)); await Promise.resolve(); });
    expect(screen.queryByText("/alpha-old")).not.toBeInTheDocument();
    await act(async () => { a2.resolve(responseFor(workspaceANew)); await Promise.resolve(); });
    expect(await screen.findByText("/alpha-new")).toBeInTheDocument();
  });

  it("keeps generation jobs polling independently of page navigation", async () => {
    window.history.replaceState(null, "", "/applications/workspace-1/plans");
    const queued = { id: "job-1", workspace_id: "workspace-1", status: "queued", input_revision: 4, created_at: "2026-01-01T00:00:00Z" };
    const failed = { ...queued, status: "failed", error: "provider unavailable", finished_at: "2026-01-01T00:00:01Z" };
    let created = false;
    let jobPolls = 0;
    vi.spyOn(globalThis, "fetch").mockImplementation((input, init) => {
      const url = String(input);
      if (url === "/api/v1/workspaces") return jsonResponse([{ id: "workspace-1", name: "Orders", updated_at: "2026", genuine_operation_count: 1, proposed_decoy_count: 1, plan_state: "validated" }]);
      if (url === "/api/v1/workspaces/workspace-1") return jsonResponse(sampleWorkspace);
      if (url.endsWith("/plan-jobs")) {
        if (init?.method === "POST") { created = true; return jsonResponse(queued); }
        return jsonResponse(created ? [jobPolls > 0 ? failed : queued] : []);
      }
      if (url.endsWith("/plan-jobs/job-1")) {
        jobPolls++;
        return jsonResponse(failed);
      }
      return jsonResponse({});
    });
    render(<App />);
    await screen.findByText("/orders/export");
    fireEvent.click(screen.getByRole("button", { name: "Generate" }));
    expect(await screen.findByText("Generation queued")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Applications" }));
    await screen.findByRole("heading", { name: "Applications" });
    await waitFor(() => expect(jobPolls).toBeGreaterThan(0), { timeout: 2500 });
    fireEvent.click(screen.getByRole("button", { name: "Deception Plans" }));
    expect(await screen.findByText("Generation failed")).toBeInTheDocument();
    expect(screen.getByText("provider unavailable")).toBeInTheDocument();
  });

  it("keeps activity tab and filters during automatic and manual refresh", async () => {
    window.history.replaceState(null, "", "/activity");
    const auditURLs: string[] = [];
    const intervalHandlers: Array<{ handler: () => void; delay?: number }> = [];
    vi.spyOn(window, "setInterval").mockImplementation(((handler: TimerHandler, delay?: number) => {
      if (typeof handler === "function") intervalHandlers.push({ handler: handler as () => void, delay });
      return 1;
    }) as typeof window.setInterval);
    const alert = { id: "alert-1", timestamp: "2026-01-01T00:00:00Z", severity: "high", severity_value: 3, operation_id: "listOrders", source: "orders-prod", reasons: ["ip evidence reached 3 distinct operations"], evidence: [{ source: "ip", exposures: 3, interactions: 0, confirmed: 0, distinct_operations: 3, distinct_related: 0 }], behavior_confidence: "observed", attribution_confidence: "ip_only" };
    const event = { timestamp: "2026-01-01T00:00:00Z", request_id: "req-1", method: "GET", route: "/orders", operation_id: "listOrders", decision: "shadow", mode: "deceive", source: "orders-prod" };
    vi.spyOn(globalThis, "fetch").mockImplementation((input) => {
      const url = String(input);
      if (url === "/api/v1/telemetry/sources") return jsonResponse(["orders-prod"]);
      if (url.startsWith("/api/v1/telemetry/alerts")) return jsonResponse({ items: [alert], skipped_lines: 0 });
      if (url.startsWith("/api/v1/telemetry/audit-events")) {
        auditURLs.push(url);
        return jsonResponse({ items: [event], skipped_lines: 0 });
      }
      if (url === "/api/v1/workspaces") return jsonResponse([]);
      return jsonResponse({});
    });
    render(<App />);
    await screen.findByText("listOrders");
    fireEvent.click(await screen.findByRole("tab", { name: "Request audit" }));
    await waitFor(() => expect(auditURLs.length).toBeGreaterThan(0));
    await screen.findByText("/orders");
    await screen.findByRole("cell", { name: "orders-prod" });
    fireEvent.change(screen.getByLabelText("Deployment source"), { target: { value: "orders-prod" } });
    fireEvent.change(screen.getByLabelText("Decision"), { target: { value: "shadow" } });
    fireEvent.change(screen.getByPlaceholderText("Search request audit"), { target: { value: "/orders" } });
    fireEvent.click(screen.getByRole("button", { name: "Search" }));
    await waitFor(() => {
      const latest = auditURLs.at(-1) || "";
      expect(latest).toContain("source=orders-prod");
      expect(latest).toContain("decision=shadow");
      expect(latest).toContain("q=%2Forders");
    });
    await screen.findByText(/^Updated /);
    const beforeAuto = auditURLs.length;
    const tick = intervalHandlers.filter((entry) => entry.delay === 15000).at(-1)?.handler;
    expect(tick).toBeDefined();
    await act(async () => { tick?.(); await Promise.resolve(); });
    await waitFor(() => expect(auditURLs.length).toBeGreaterThan(beforeAuto));
    expect(auditURLs.at(-1)).toContain("decision=shadow");
    const beforeManual = auditURLs.length;
    fireEvent.click(screen.getByRole("button", { name: /Refresh/ }));
    await waitFor(() => expect(auditURLs.length).toBeGreaterThan(beforeManual));
    const beforeFocus = auditURLs.length;
    act(() => { window.dispatchEvent(new Event("focus")); });
    await waitFor(() => expect(auditURLs.length).toBeGreaterThan(beforeFocus));
    expect(screen.getByRole("tab", { name: "Request audit" })).toHaveAttribute("aria-selected", "true");
    expect(screen.getByLabelText("Deployment source")).toHaveValue("orders-prod");
    expect(screen.getByLabelText("Decision")).toHaveValue("shadow");
  });

  it("ignores an alert response that finishes while switching to request audit", async () => {
    window.history.replaceState(null, "", "/activity");
    const alerts = deferredResponse();
    const audits = deferredResponse();
    const alert = { id: "alert-1", timestamp: "2026-01-01T00:00:00Z", severity: "high", severity_value: 3, operation_id: "listOrders", source: "orders-prod", reasons: ["ip evidence reached 3 distinct operations"], evidence: [{ source: "ip", exposures: 3, interactions: 0, confirmed: 0, distinct_operations: 3, distinct_related: 0 }], behavior_confidence: "observed", attribution_confidence: "ip_only" };
    const event = { timestamp: "2026-01-01T00:00:00Z", request_id: "req-1", method: "GET", route: "/orders", operation_id: "listOrders", decision: "shadow", mode: "deceive", source: "orders-prod" };
    vi.spyOn(globalThis, "fetch").mockImplementation((input) => {
      const url = String(input);
      if (url === "/api/v1/telemetry/sources") return jsonResponse(["orders-prod"]);
      if (url.startsWith("/api/v1/telemetry/alerts")) return alerts.promise;
      if (url.startsWith("/api/v1/telemetry/audit-events")) return audits.promise;
      if (url === "/api/v1/workspaces") return jsonResponse([]);
      return jsonResponse({});
    });
    render(<App />);
    const requestAudit = await screen.findByRole("tab", { name: "Request audit" });
    alerts.resolve(responseFor({ items: [alert], skipped_lines: 0 }));
    fireEvent.click(requestAudit);
    await act(async () => { await Promise.resolve(); });
    await act(async () => { audits.resolve(responseFor({ items: [event], skipped_lines: 0 })); await Promise.resolve(); });
    expect(await screen.findByText("/orders")).toBeInTheDocument();
    expect(screen.queryByText("ip_only")).not.toBeInTheDocument();
  });

  it("does not substitute the current plan version for a legacy bundle", async () => {
    window.history.replaceState(null, "", "/applications/workspace-1/deployments");
    const legacyWorkspace: Workspace = {
      ...sampleWorkspace,
      plan: { ...sampleWorkspace.plan!, version: "9" },
      bundles: [{ id: "bundle-legacy", plan_sha256: "a".repeat(64), config_sha256: "b", discovery_sha256: "c", openapi_sha256: "d", reviewed_by: "Reviewer", approved_at: "2026-01-02T00:00:00Z" }],
    };
    vi.spyOn(globalThis, "fetch").mockImplementation((input) => {
      const url = String(input);
      if (url === "/api/v1/workspaces") return jsonResponse([{ id: "workspace-1", name: "Orders", updated_at: "2026", genuine_operation_count: 1, proposed_decoy_count: 1, plan_state: "draft" }]);
      if (url === "/api/v1/workspaces/workspace-1") return jsonResponse(legacyWorkspace);
      return jsonResponse({});
    });
    render(<App />);
    const row = (await screen.findByText("bundle-legacy")).closest("tr")!;
    expect(within(row).getByText("—")).toBeInTheDocument();
    expect(within(row).queryByText("9")).not.toBeInTheDocument();
  });

  it("refreshes approved bundles when the deployments tab regains focus", async () => {
    window.history.replaceState(null, "", "/applications/workspace-1/deployments");
    let workspaceReads = 0;
    const updatedWorkspace: Workspace = {
      ...sampleWorkspace,
      bundles: [{ id: "bundle-new", plan_version: "2", plan_sha256: "a".repeat(64), config_sha256: "b", discovery_sha256: "c", openapi_sha256: "d", reviewed_by: "Reviewer", approved_at: "2026-01-02T00:00:00Z" }],
    };
    vi.spyOn(globalThis, "fetch").mockImplementation((input) => {
      const url = String(input);
      if (url === "/api/v1/workspaces") return jsonResponse([{ id: "workspace-1", name: "Orders", updated_at: "2026", genuine_operation_count: 1, proposed_decoy_count: 1, plan_state: "approved" }]);
      if (url === "/api/v1/workspaces/workspace-1") {
        workspaceReads += 1;
        return jsonResponse(workspaceReads === 1 ? sampleWorkspace : updatedWorkspace);
      }
      return jsonResponse({});
    });
    render(<App />);
    await screen.findByText("No approved bundles");
    act(() => { window.dispatchEvent(new Event("focus")); });
    await screen.findByText("bundle-new");
    expect(workspaceReads).toBeGreaterThanOrEqual(2);
  });
});
