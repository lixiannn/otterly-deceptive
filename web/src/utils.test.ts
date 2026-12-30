import { describe, expect, it } from "vitest";
import { dashboardSourceFromName, defaultServiceConfig, validDashboardSource } from "./utils";

describe("defaultServiceConfig", () => {
  it("enables client-visible discovery by default", () => {
    expect(defaultServiceConfig().discovery).toEqual({ enabled: true, path: "/openapi.json" });
  });

  it("enables dashboard telemetry by default", () => {
    expect(defaultServiceConfig().telemetry).toEqual({
      audit_path: "/var/log/otterly/runtime/audit.jsonl",
      alert_path: "/var/log/otterly/runtime/alerts.jsonl",
      dashboard_source: "runtime",
    });
  });

  it("turns application names into safe dashboard source names", () => {
    expect(dashboardSourceFromName("DVWA / Local")).toBe("dvwa-local");
    expect(dashboardSourceFromName("   ")).toBe("runtime");
    expect(validDashboardSource("dvwa-local")).toBe(true);
    expect(validDashboardSource("../dvwa")).toBe(false);
  });
});
