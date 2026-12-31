import { describe, expect, it } from "vitest";
import { dashboardSourceFromName, defaultPlannerConfig, defaultServiceConfig, normalizePlannerConfig, plannerConfigOrDefault, validDashboardSource } from "./utils";

describe("planner configuration", () => {
  it("defaults to the OpenRouter DeepSeek configuration", () => {
    expect(defaultPlannerConfig()).toMatchObject({
      base_url: "https://openrouter.ai/api/v1",
      model: "deepseek/deepseek-v4.1-flash-1214",
    });
    expect(plannerConfigOrDefault({})).toMatchObject({
      base_url: "https://openrouter.ai/api/v1",
      model: "deepseek/deepseek-v4.1-flash-1214",
    });
  });

  it("trims surrounding whitespace from identifiers before submission", () => {
    expect(normalizePlannerConfig({
      base_url: "  \ufeffhttps://openrouter.ai/api/v1\u200b  ",
      model: " \ufeffdeepseek/deepseek-v4.1-flash-1214\u2060 ",
    })).toMatchObject({
      base_url: "https://openrouter.ai/api/v1",
      model: "deepseek/deepseek-v4.1-flash-1214",
    });
  });
});

describe("defaultServiceConfig", () => {
  it("serves reviewed decoy responses by default", () => {
    expect(defaultServiceConfig().mode).toBe("deceive");
  });

  it("enables all evidence correlation policies by default", () => {
    const evidence = defaultServiceConfig().evidence as Record<string, Record<string, unknown>>;
    expect(evidence.session.enabled).toBe(true);
    expect(evidence.canary.enabled).toBe(true);
    expect(evidence.ip.enabled).toBe(true);
  });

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
