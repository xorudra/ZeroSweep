import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, resolve } from "node:path";
import { PRODUCT_AUDIT_ACTIONS } from "@zerosweep/security-sdk";

/**
 * Prisma validates enum values at query time, so an audit action that is
 * missing from the AuditAction enum does not fail a unit test (the fakes
 * accept any string) — it fails in production, usually AFTER the audited
 * change was already written. These tests read the schema and the API
 * sources and pin the two together.
 */
const repoRoot = resolve(__dirname, "../../../../..");
const schema = readFileSync(join(repoRoot, "packages/database/prisma/schema.prisma"), "utf8");
const enumBody = /enum AuditAction \{([\s\S]*?)\n\}/.exec(schema)?.[1] ?? "";
const auditActions = new Set(
  enumBody
    .split("\n")
    .map((line) => line.replace(/\/\/.*$/, "").trim())
    .filter((line) => /^[A-Z][A-Z0-9_]*$/.test(line)),
);

function sourceFiles(dir: string): string[] {
  const out: string[] = [];
  for (const name of readdirSync(dir)) {
    const full = join(dir, name);
    if (statSync(full).isDirectory()) out.push(...sourceFiles(full));
    else if (name.endsWith(".ts") && !name.endsWith(".spec.ts") && !name.endsWith(".d.ts")) out.push(full);
  }
  return out;
}

/** The literal `action: "X"` of every `audit.record({ ... })` call in the source. */
function literalAuditActions(source: string): string[] {
  const found: string[] = [];
  const opener = /\baudit\.record\(\s*\{/g;
  let match: RegExpExecArray | null;
  while ((match = opener.exec(source))) {
    let depth = 1;
    let i = match.index + match[0].length;
    while (i < source.length && depth > 0) {
      if (source[i] === "{") depth++;
      else if (source[i] === "}") depth--;
      i++;
    }
    const call = source.slice(match.index, i);
    const action = /\baction:\s*"([A-Z][A-Z0-9_]*)"/.exec(call);
    if (action) found.push(action[1]);
  }
  return found;
}

describe("AuditAction enum ↔ the actions the API records", () => {
  it("reads the enum from schema.prisma", () => {
    expect(auditActions.size).toBeGreaterThan(100);
    expect(auditActions.has("QUOTA_EXCEEDED")).toBe(true);
  });

  it("every product audit action in the SDK exists in the enum", () => {
    const missing = PRODUCT_AUDIT_ACTIONS.filter((action) => !auditActions.has(action));
    expect(missing).toEqual([]);
  });

  it("every literal action passed to audit.record() exists in the enum", () => {
    const calls: Array<{ file: string; action: string }> = [];
    for (const file of sourceFiles(join(repoRoot, "apps/api/src"))) {
      for (const action of literalAuditActions(readFileSync(file, "utf8"))) calls.push({ file, action });
    }
    expect(calls.length).toBeGreaterThan(20); // the scan must not silently go vacuous
    const missing = calls.filter((c) => !auditActions.has(c.action)).map((c) => `${c.action} (${c.file.replace(repoRoot + "/", "")})`);
    expect(missing).toEqual([]);
  });
});
