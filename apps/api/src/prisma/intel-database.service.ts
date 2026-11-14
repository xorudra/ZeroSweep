import { Inject, Injectable, Logger, Optional, OnModuleDestroy } from "@nestjs/common";
import { PrismaClient, boundedDatasourceUrl } from "@zerosweep/database";
import { PRISMA } from "./prisma.tokens";
import type { PrismaClientLike } from "./prisma.module";

/** Test seam: lets unit specs substitute the dedicated intel client. */
export const INTEL_CLIENT_FACTORY = Symbol("INTEL_CLIENT_FACTORY");
export type IntelClientFactory = (url: string) => PrismaClientLike;

const PROBE_TIMEOUT_MS = 2_000;
const PROBE_CACHE_MS = 60_000;

/**
 * CVE Phase 4 bridge. The full CVE corpus lives in the dedicated intel
 * database (estate, INTEL_DATABASE_URL) while the primary database
 * (Neon) holds the application data plus a working slice of intel.
 * Reads of the GLOBAL intel tables (VulnerabilityRecord, CvssAssessment,
 * KevRecord, EpssRecord, affected products/ranges, sync state, provider
 * health, …) resolve through `intel()`: the dedicated client when it is
 * configured AND reachable, the primary client otherwise.
 *
 * Reachability is probed lazily (SELECT 1, ~2s timeout) and the result
 * cached for ~60s, so a down intel DB costs at most one short probe per
 * minute and NEVER fails a request — intel reads degrade to the primary
 * database. App/workspace data is never routed here; it stays on the
 * primary client by construction (callers keep using PRISMA for it).
 */
@Injectable()
export class IntelDatabaseService implements OnModuleDestroy {
  private readonly logger = new Logger(IntelDatabaseService.name);
  private readonly dedicated: PrismaClientLike | null;
  private probeState: { ok: boolean; at: number } | null = null;
  private probeInFlight: Promise<boolean> | null = null;

  constructor(
    @Inject(PRISMA) private readonly primary: PrismaClientLike,
    @Optional() @Inject(INTEL_CLIENT_FACTORY) clientFactory?: IntelClientFactory,
  ) {
    const url = process.env.INTEL_DATABASE_URL;
    if (!url) {
      this.dedicated = null;
      return;
    }
    const factory: IntelClientFactory = clientFactory ?? ((u: string) => new PrismaClient({
      datasources: { db: { url: boundedDatasourceUrl(u, process.env.DATABASE_CONNECTION_LIMIT) ?? u } },
      log: ["error"],
    }));
    this.dedicated = factory(url);
  }

  /** True when a dedicated intel database URL is configured. */
  get configured(): boolean {
    return this.dedicated !== null;
  }

  /**
   * The client intel-table reads should use right now: the dedicated
   * intel client when configured and reachable, else the primary
   * client. Never throws.
   */
  async intel(): Promise<PrismaClientLike> {
    if (!this.dedicated) return this.primary;
    return (await this.reachable()) ? this.dedicated : this.primary;
  }

  private reachable(): Promise<boolean> {
    const cached = this.probeState;
    if (cached && Date.now() - cached.at < PROBE_CACHE_MS) return Promise.resolve(cached.ok);
    if (!this.probeInFlight) {
      this.probeInFlight = this.probe().then((ok) => {
        this.probeInFlight = null;
        return ok;
      });
    }
    return this.probeInFlight;
  }

  private async probe(): Promise<boolean> {
    let ok = false;
    try {
      await Promise.race([
        this.dedicated!.$queryRaw`SELECT 1`,
        new Promise<never>((_resolve, reject) => {
          const timer = setTimeout(
            () => reject(new Error(`intel database probe timed out after ${PROBE_TIMEOUT_MS}ms`)),
            PROBE_TIMEOUT_MS,
          );
          timer.unref?.();
        }),
      ]);
      ok = true;
    } catch {
      ok = false;
    }
    const previous = this.probeState?.ok;
    this.probeState = { ok, at: Date.now() };
    if (!ok && previous !== false) {
      this.logger.warn(
        "INTEL_DATABASE_URL is set but the intel database is unreachable — intel reads fall back to the primary database",
      );
    } else if (ok && previous === false) {
      this.logger.log("intel database is reachable again — intel reads routed to INTEL_DATABASE_URL");
    }
    return ok;
  }

  async onModuleDestroy(): Promise<void> {
    if (this.dedicated) await this.dedicated.$disconnect().catch(() => undefined);
  }
}
