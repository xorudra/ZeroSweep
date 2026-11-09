import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { OPERATOR_RETRYABLE_KINDS, operatorRetryAllowed } from "@zerosweep/security-sdk";

/**
 * The operator-retry allow-list (§198) names job kinds as plain strings,
 * while the worker declares the same kinds as string-literal types. A
 * misspelling in the allow-list fails silently — the real kind is simply
 * never matched and the retry is refused — so this test pins the two
 * together: every allow-listed kind must be a job kind the worker
 * actually declares.
 */
describe("operator retry allow-list ↔ worker job kinds (§198)", () => {
  const jobsSource = readFileSync(resolve(__dirname, "../../../worker/src/jobs.ts"), "utf8");
  const workerKinds = new Set([...jobsSource.matchAll(/\bkind:\s*"([A-Z][A-Z0-9_]+)"/g)].map((m) => m[1]));

  it("reads the job kinds the worker declares", () => {
    expect(workerKinds.has("SCAN_ORCHESTRATION")).toBe(true);
    expect(workerKinds.has("RETEST_EXECUTION")).toBe(true);
  });

  it("every allow-listed kind is a real worker job kind", () => {
    const unknown = [...OPERATOR_RETRYABLE_KINDS].filter((kind) => !workerKinds.has(kind));
    expect(unknown).toEqual([]);
  });

  it("scan orchestration — the primary queue — is operator-retryable", () => {
    expect(operatorRetryAllowed("SCAN_ORCHESTRATION")).toBe(true);
  });
});
