import { IntelDatabaseService, type IntelClientFactory } from "./intel-database.service";
import type { PrismaClientLike } from "./prisma.module";

/**
 * CVE Phase 4 bridge provider (§ Phase 4): intel reads resolve to the
 * dedicated intel client only when INTEL_DATABASE_URL is set AND the
 * database answers a probe; every other case falls back to the primary
 * client and never throws.
 */
describe("IntelDatabaseService", () => {
  const primary = { marker: "primary" } as unknown as PrismaClientLike;
  let savedUrl: string | undefined;

  beforeEach(() => {
    savedUrl = process.env.INTEL_DATABASE_URL;
    delete process.env.INTEL_DATABASE_URL;
  });

  afterEach(() => {
    if (savedUrl === undefined) delete process.env.INTEL_DATABASE_URL;
    else process.env.INTEL_DATABASE_URL = savedUrl;
  });

  it("returns the primary client when INTEL_DATABASE_URL is not set", async () => {
    const factory = jest.fn();
    const svc = new IntelDatabaseService(primary, factory as unknown as IntelClientFactory);
    expect(svc.configured).toBe(false);
    await expect(svc.intel()).resolves.toBe(primary);
    expect(factory).not.toHaveBeenCalled();
  });

  it("falls back to the primary client when the intel database is unreachable", async () => {
    process.env.INTEL_DATABASE_URL = "postgresql://zsintel:secret@192.0.2.1:5432/zerosweep_intel";
    const unreachable = {
      $queryRaw: jest.fn(async () => {
        throw new Error("connect ECONNREFUSED");
      }),
      $disconnect: jest.fn(async () => undefined),
    } as unknown as PrismaClientLike;
    const factory = jest.fn((_url: string) => unreachable);
    const svc = new IntelDatabaseService(primary, factory as unknown as IntelClientFactory);
    expect(svc.configured).toBe(true);
    expect(factory).toHaveBeenCalledWith("postgresql://zsintel:secret@192.0.2.1:5432/zerosweep_intel");
    await expect(svc.intel()).resolves.toBe(primary);
    // The failed probe is cached: a second resolution does not re-probe.
    await expect(svc.intel()).resolves.toBe(primary);
    expect((unreachable.$queryRaw as jest.Mock).mock.calls.length).toBe(1);
  });

  it("returns the dedicated client when the intel database answers the probe", async () => {
    process.env.INTEL_DATABASE_URL = "postgresql://zsintel:secret@10.0.0.8:5432/zerosweep_intel";
    const reachable = {
      $queryRaw: jest.fn(async () => [{ "?column?": 1 }]),
      $disconnect: jest.fn(async () => undefined),
    } as unknown as PrismaClientLike;
    const svc = new IntelDatabaseService(primary, (() => reachable) as IntelClientFactory);
    await expect(svc.intel()).resolves.toBe(reachable);
    // The successful probe is cached too.
    await expect(svc.intel()).resolves.toBe(reachable);
    expect((reachable.$queryRaw as jest.Mock).mock.calls.length).toBe(1);
  });
});
