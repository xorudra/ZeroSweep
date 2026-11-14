import { describe, expect, it } from "vitest";
import {
  FixtureToolRunner, MockSecurityAdapter, ToolRegistry,
  apiHealthBySlug, buildApiFixtures, createApiAdapterSet, registerApiAdapters,
} from "@zerosweep/security-sdk";
import { StageExecutor, isAllowedSchemaUrl } from "./stage-executor";
import { FakeStore, TEST_SCOPE } from "../testing/fake-store";

/**
 * Regression tests for audit run-1 findings zs-worker-dns-ssrf (HIGH)
 * and zs-schemathesis-location-ssrf (MEDIUM). No network: the executor's
 * resolver is injected, and adapters run on fixture runners.
 */

describe("zs-worker-dns-ssrf — resolved-address gate", () => {
  it("denies a network stage whose target resolves to 127.0.0.1, before the adapter runs", async () => {
    const store = new FakeStore("PASSIVE_RECON");
    const registry = new ToolRegistry();
    registry.register(new MockSecurityAdapter());
    const executor = new StageExecutor(registry, store, undefined, {
      resolveHost: async () => ["127.0.0.1"],
    });
    await store.ensureExecution("scan-1", "PASSIVE_RECON", "mock", 1);
    const outcome = await executor.run({ kind: "STAGE_EXECUTION", scanId: "scan-1", stageId: "PASSIVE_RECON", toolExecutionId: "exec-PASSIVE_RECON-mock", attempt: 1 });
    expect(outcome.status).toBe("DENIED");
    if (outcome.status === "DENIED") expect(outcome.reasonCode).toBe("TARGET_OUT_OF_SCOPE");
    expect(store.executions.get("exec-PASSIVE_RECON-mock")!.status).toBe("FAILED");
    expect(store.events.some((e) => e.type === "scope.violation")).toBe(true);
    expect(store.findings).toHaveLength(0);
    expect(store.assets).toHaveLength(0);
  });

  it("denies when the target resolves to the cloud metadata address", async () => {
    const store = new FakeStore("PASSIVE_RECON");
    const registry = new ToolRegistry();
    registry.register(new MockSecurityAdapter());
    const executor = new StageExecutor(registry, store, undefined, {
      resolveHost: async () => ["93.184.216.34", "169.254.169.254"],
    });
    await store.ensureExecution("scan-1", "PASSIVE_RECON", "mock", 1);
    const outcome = await executor.run({ kind: "STAGE_EXECUTION", scanId: "scan-1", stageId: "PASSIVE_RECON", toolExecutionId: "exec-PASSIVE_RECON-mock", attempt: 1 });
    expect(outcome.status).toBe("DENIED");
  });

  it("allows a network stage whose target resolves to a public address", async () => {
    const store = new FakeStore("PASSIVE_RECON");
    const registry = new ToolRegistry();
    registry.register(new MockSecurityAdapter());
    const executor = new StageExecutor(registry, store, undefined, {
      resolveHost: async () => ["93.184.216.34"],
    });
    await store.ensureExecution("scan-1", "PASSIVE_RECON", "mock", 1);
    const outcome = await executor.run({ kind: "STAGE_EXECUTION", scanId: "scan-1", stageId: "PASSIVE_RECON", toolExecutionId: "exec-PASSIVE_RECON-mock", attempt: 1 });
    expect(outcome.status).toBe("COMPLETED");
  });
});

describe("zs-schemathesis-location-ssrf — schemaUrl validation", () => {
  it("accepts only in-scope http/https locations with unblocked hosts", () => {
    expect(isAllowedSchemaUrl("https://api.example.com/v1/openapi.json", TEST_SCOPE)).toBe(true);
    expect(isAllowedSchemaUrl("http://169.254.169.254/latest/meta-data/", TEST_SCOPE)).toBe(false);
    expect(isAllowedSchemaUrl("http://127.0.0.1:4000/openapi.json", TEST_SCOPE)).toBe(false);
    expect(isAllowedSchemaUrl("https://evil.example.org/openapi.json", TEST_SCOPE)).toBe(false);
    expect(isAllowedSchemaUrl("file:///etc/passwd", TEST_SCOPE)).toBe(false);
    expect(isAllowedSchemaUrl("api-specs/abc123", TEST_SCOPE)).toBe(false);
  });

  it("never hands an out-of-scope spec location to schemathesis", async () => {
    const apiRunner = new FixtureToolRunner(buildApiFixtures());
    const buildRegistry = () => {
      const r = new ToolRegistry();
      r.register(new MockSecurityAdapter());
      registerApiAdapters(r, apiRunner);
      return r;
    };
    const store = new FakeStore("API_ASSESSMENT", {
      planRegistry: buildRegistry(),
      healthBySlug: { ...apiHealthBySlug(createApiAdapterSet(apiRunner)) },
      targetType: "API",
      apiFixtures: {
        specUrls: ["https://evil.example.org/openapi.json"],
        operations: ["GET /users listUsers"],
      },
    });
    const executor = new StageExecutor(buildRegistry(), store, undefined, {
      resolveHost: async () => ["93.184.216.34"],
    });
    await store.ensureExecution("scan-1", "SAFE_SCHEMA_TESTING", "schemathesis", 1);
    const outcome = await executor.run({ kind: "STAGE_EXECUTION", scanId: "scan-1", stageId: "SAFE_SCHEMA_TESTING", toolExecutionId: "exec-SAFE_SCHEMA_TESTING-schemathesis", attempt: 1 });
    // No valid schemaUrl → the adapter refuses (FAILED) and the
    // schemathesis binary is never invoked with the hostile location.
    expect(outcome.status).toBe("FAILED");
    expect(apiRunner.calls.filter((c) => c.executable === "schemathesis")).toHaveLength(0);
  });
});
