import { QUEUES } from "@zerosweep/config";
import { OPERATOR_RETRYABLE_KINDS } from "@zerosweep/security-sdk";
import { QueueService } from "./queue.service";

/* eslint-disable @typescript-eslint/no-explicit-any */

/**
 * The queue administration read models (§198). Two things a console must be
 * able to trust:
 *  - a queue that could not be read is reported as unreadable, never as an
 *    empty, healthy queue (the old behaviour was a row of zeros);
 *  - each failed job says whether the admin plane may retry its kind, using
 *    the same allow-list `adminRetryJob` enforces.
 *
 * No Redis: the service's per-queue handles are replaced with fakes.
 */
type FakeJob = { id: string; name: string; data: any; attemptsMade: number; failedReason?: string | null };

interface FakeQueueOptions {
  counts?: Record<string, number>;
  oldestWaitingTimestamp?: number;
  paused?: boolean;
  failed?: FakeJob[];
  unreadable?: string;
  /** Never answers and never fails: what a command does while Redis is unreachable (maxRetriesPerRequest: null). */
  hangs?: boolean;
}

/** Reads that reached a fake queue; lets a test prove a refused read never touched Redis. */
const reads = { count: 0 };

function fakeQueue(opts: FakeQueueOptions = {}) {
  const refuse = () => { reads.count++; if (opts.unreadable) throw new Error(opts.unreadable); };
  const silent = () => new Promise<never>(() => undefined);
  return {
    getJobCounts: async () => { refuse(); if (opts.hangs) return silent(); return opts.counts ?? {}; },
    getWaiting: async () => { refuse(); if (opts.hangs) return silent(); return opts.oldestWaitingTimestamp ? [{ timestamp: opts.oldestWaitingTimestamp }] : []; },
    isPaused: async () => { refuse(); if (opts.hangs) return silent(); return opts.paused ?? false; },
    getFailed: async () => { refuse(); if (opts.hangs) return silent(); return opts.failed ?? []; },
    getJob: async (id: string) => {
      const job = (opts.failed ?? []).find((j) => j.id === id);
      if (!job) return null;
      return { ...job, getState: async () => "failed", retry: async () => { retried.push(id); }, remove: async () => undefined };
    },
  };
}

const retried: string[] = [];

/** A service whose queue handles are the given fakes (one per governed queue; unlisted ones are healthy and empty). */
function serviceWith(byName: Record<string, FakeQueueOptions> = {}) {
  const svc: any = new QueueService();
  svc.connection = {}; // adminQueue() builds a real Queue only while there is no connection yet
  for (const name of Object.values(QUEUES)) svc.adminQueues.set(name, fakeQueue(byName[name]));
  return svc as QueueService;
}

describe("adminSnapshot", () => {
  it("reports one row per governed queue, in the order they are declared", async () => {
    const rows = await serviceWith().adminSnapshot();
    expect(rows.map((r) => r.name)).toEqual(Object.values(QUEUES));
  });

  it("a readable queue is available and carries its real counts", async () => {
    const now = Date.now();
    const rows = await serviceWith({
      [QUEUES.SCAN_ORCHESTRATION]: {
        counts: { waiting: 3, active: 1, completed: 10, failed: 2, delayed: 4 },
        paused: true,
        oldestWaitingTimestamp: now - 5_000,
      },
    }).adminSnapshot();
    const row = rows.find((r) => r.name === QUEUES.SCAN_ORCHESTRATION)!;
    expect(row).toMatchObject({ available: true, waiting: 3, active: 1, completed: 10, failed: 2, delayed: 4, paused: true });
    expect(row.oldestWaitingAgeMs).toBeGreaterThanOrEqual(5_000);
    expect(row.oldestWaitingAgeMs).toBeLessThan(15_000);
  });

  it("a healthy, empty queue is available with zero counts and no oldest job", async () => {
    const row = (await serviceWith().adminSnapshot()).find((r) => r.name === QUEUES.REPORTS)!;
    expect(row).toEqual({
      name: QUEUES.REPORTS, available: true, waiting: 0, active: 0, completed: 0, failed: 0, delayed: 0, paused: false, oldestWaitingAgeMs: null,
    });
  });

  it("a queue that cannot be read is unavailable — not an empty healthy queue — and does not hide the others", async () => {
    const rows = await serviceWith({
      [QUEUES.TOOL_EXECUTION]: { unreadable: "connect ECONNREFUSED 127.0.0.1:6379" },
      [QUEUES.REPORTS]: { counts: { waiting: 7 } },
    }).adminSnapshot();
    const broken = rows.find((r) => r.name === QUEUES.TOOL_EXECUTION)!;
    expect(broken.available).toBe(false);
    expect(rows.find((r) => r.name === QUEUES.REPORTS)).toMatchObject({ available: true, waiting: 7 });
    expect(rows.filter((r) => !r.available).map((r) => r.name)).toEqual([QUEUES.TOOL_EXECUTION]);
  });

  it("with Redis down every row is unavailable", async () => {
    const down = Object.fromEntries(Object.values(QUEUES).map((n) => [n, { unreadable: "Connection is closed." }]));
    const rows = await serviceWith(down).adminSnapshot();
    expect(rows).toHaveLength(Object.values(QUEUES).length);
    expect(rows.every((r) => r.available === false)).toBe(true);
  });

  it("unavailable rows keep numeric fields, so a consumer that ignores the flag does not crash", async () => {
    const row = (await serviceWith({ [QUEUES.REPORTS]: { unreadable: "boom" } }).adminSnapshot()).find((r) => r.name === QUEUES.REPORTS)!;
    expect([row.waiting, row.active, row.completed, row.failed, row.delayed]).toEqual([0, 0, 0, 0, 0]);
  });
});

describe("a Redis that never answers", () => {
  // The API's connection uses maxRetriesPerRequest: null, so while Redis is
  // unreachable a command is held, never rejected. Only a deadline turns that
  // into "unavailable"; without one the console hangs during an outage.
  const DEADLINE = 60;
  const all = (opts: FakeQueueOptions) => Object.fromEntries(Object.values(QUEUES).map((n) => [n, opts]));
  const withDeadline = (byName: Record<string, FakeQueueOptions>, connection: unknown = {}) => {
    const svc: any = serviceWith(byName);
    svc.adminReadDeadlineMs = DEADLINE;
    svc.connection = connection;
    return svc as QueueService;
  };

  it("reports a silent queue as unavailable after the deadline and still returns the others", async () => {
    const rows = await withDeadline({
      [QUEUES.TOOL_EXECUTION]: { hangs: true },
      [QUEUES.REPORTS]: { counts: { waiting: 7 } },
    }).adminSnapshot();
    expect(rows.filter((r) => !r.available).map((r) => r.name)).toEqual([QUEUES.TOOL_EXECUTION]);
    expect(rows.find((r) => r.name === QUEUES.REPORTS)).toMatchObject({ available: true, waiting: 7 });
  });

  it("with every queue silent the whole snapshot takes about one deadline, not one per queue", async () => {
    expect(Object.values(QUEUES).length).toBeGreaterThan(3); // otherwise the bound below proves nothing
    const t0 = Date.now();
    const rows = await withDeadline(all({ hangs: true })).adminSnapshot();
    const took = Date.now() - t0;
    expect(rows.every((r) => r.available === false)).toBe(true);
    expect(took).toBeGreaterThanOrEqual(DEADLINE - 10);
    expect(took).toBeLessThan(DEADLINE * 3);
  });

  it("a connection already known to be down is refused at once, without sending a read that would run when Redis returns", async () => {
    for (const status of ["reconnecting", "close", "end"]) {
      reads.count = 0;
      const t0 = Date.now();
      const rows = await withDeadline(all({}), { status }).adminSnapshot();
      expect(rows.every((r) => r.available === false)).toBe(true);
      expect(reads.count).toBe(0);
      expect(Date.now() - t0).toBeLessThan(DEADLINE);
    }
  });

  it("a connection that is ready, connecting for the first time, or lazily waiting is read normally", async () => {
    for (const status of ["ready", "wait", "connecting", "connect"]) {
      const rows = await withDeadline(all({ counts: { waiting: 1 } }), { status }).adminSnapshot();
      expect(rows.every((r) => r.available === true)).toBe(true);
    }
  });

  it("the failed-job list rejects instead of hanging, and refuses outright while Redis is known to be down", async () => {
    const queue = QUEUES.SCAN_ORCHESTRATION;
    await expect(withDeadline({ [queue]: { hangs: true } }).adminFailedJobs(queue)).rejects.toThrow(/timed out/);
    reads.count = 0;
    await expect(withDeadline({}, { status: "reconnecting" }).adminFailedJobs(queue)).rejects.toThrow(/reconnecting/);
    expect(reads.count).toBe(0);
  });
});

describe("adminFailedJobs", () => {
  const job =(id: string, data: any, over: Partial<FakeJob> = {}): FakeJob => ({ id, name: "job-name", data, attemptsMade: 3, failedReason: "boom", ...over });

  it("marks a job retryable exactly when its kind is on the operator allow-list", async () => {
    const queue = QUEUES.SCAN_ORCHESTRATION;
    const jobs = await serviceWith({
      [queue]: { failed: [job("1", { kind: "SCAN_ORCHESTRATION" }), job("2", { kind: "REPORT_GENERATION" }), job("3", { kind: "VALIDATION_EXECUTION" })] },
    }).adminFailedJobs(queue);
    expect(jobs.map((j) => [j.id, j.kind, j.retryable])).toEqual([
      ["1", "SCAN_ORCHESTRATION", true],
      ["2", "REPORT_GENERATION", false],
      ["3", "VALIDATION_EXECUTION", true],
    ]);
    // the fixtures above only mean something while the allow-list says what they assume
    expect(OPERATOR_RETRYABLE_KINDS.has("SCAN_ORCHESTRATION")).toBe(true);
    expect(OPERATOR_RETRYABLE_KINDS.has("REPORT_GENERATION")).toBe(false);
  });

  it("a job whose payload names no kind falls back to the job name, and is retryable only if that is allow-listed", async () => {
    const queue = QUEUES.REPORTS;
    const jobs = await serviceWith({
      [queue]: { failed: [job("1", null, { name: "report-generation" }), job("2", {}, { name: "RETEST_EXECUTION" })] },
    }).adminFailedJobs(queue);
    expect(jobs.map((j) => [j.kind, j.retryable])).toEqual([["report-generation", false], ["RETEST_EXECUTION", true]]);
  });

  it("keeps the failure reason bounded and never blank", async () => {
    const queue = QUEUES.REPORTS;
    const jobs = await serviceWith({
      [queue]: { failed: [job("1", { kind: "X" }, { failedReason: "e".repeat(1000) }), job("2", { kind: "X" }, { failedReason: null })] },
    }).adminFailedJobs(queue);
    expect(jobs[0].failedReason).toHaveLength(300);
    expect(jobs[1].failedReason).toBe("unknown");
    expect(jobs[0].attemptsMade).toBe(3);
  });

  it("the flag agrees with what adminRetryJob does: a job reported as not retryable is refused", async () => {
    const queue = QUEUES.REPORTS;
    retried.length = 0;
    const svc = serviceWith({ [queue]: { failed: [job("ok", { kind: "SCAN_ORCHESTRATION" }), job("no", { kind: "REPORT_GENERATION" })] } });
    const listed = await svc.adminFailedJobs(queue);
    const outcome = Object.fromEntries(await Promise.all(listed.map(async (j) => [j.id, (await svc.adminRetryJob(queue, j.id)).ok])));
    expect(outcome).toEqual(Object.fromEntries(listed.map((j) => [j.id, j.retryable])));
    expect(retried).toEqual(["ok"]);
  });
});
