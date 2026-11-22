import { PrismaClient } from "@prisma/client";

/**
 * Datasource URL with a BOUNDED connection pool (Prompt 25 §35): when
 * DATABASE_CONNECTION_LIMIT is set it is appended as Prisma's
 * `connection_limit` so a horizontally scaled deployment cannot exhaust the
 * database with unbounded per-instance pools. Unset = driver default.
 */
export function boundedDatasourceUrl(raw: string | undefined, limitRaw: string | undefined): string | undefined {
  if (!raw) return raw;
  const limit = Number(limitRaw);
  if (!limitRaw || !Number.isInteger(limit) || limit < 1 || limit > 100) return raw;
  if (/[?&]connection_limit=/.test(raw)) return raw;
  return `${raw}${raw.includes("?") ? "&" : "?"}connection_limit=${limit}`;
}

/** Single reusable Prisma client (global-cached to survive dev hot reloads). */
const globalForPrisma = globalThis as unknown as { zerosweepPrisma?: PrismaClient };

const datasourceUrl = boundedDatasourceUrl(process.env.DATABASE_URL, process.env.DATABASE_CONNECTION_LIMIT);
export const prisma: PrismaClient =
  globalForPrisma.zerosweepPrisma ??
  new PrismaClient({
    ...(datasourceUrl ? { datasources: { db: { url: datasourceUrl } } } : {}),
    log: process.env.NODE_ENV === "development" ? ["warn", "error"] : ["error"],
  });

if (process.env.NODE_ENV !== "production") globalForPrisma.zerosweepPrisma = prisma;

/**
 * Dedicated client for the GLOBAL intelligence corpus (CVE / EPSS / KEV
 * tables) when INTEL_DATABASE_URL is configured — the same split the
 * API's IntelDatabaseService performs. Falls back to the primary client
 * when no intel URL is set (single-database deployments and tests).
 */
const globalForIntel = globalThis as unknown as { zerosweepIntelPrisma?: PrismaClient };
const intelDatasourceUrl = boundedDatasourceUrl(process.env.INTEL_DATABASE_URL, process.env.DATABASE_CONNECTION_LIMIT);
export const intelPrisma: PrismaClient =
  globalForIntel.zerosweepIntelPrisma ??
  (intelDatasourceUrl
    ? new PrismaClient({ datasources: { db: { url: intelDatasourceUrl } }, log: ["error"] })
    : prisma);
if (process.env.NODE_ENV !== "production") globalForIntel.zerosweepIntelPrisma = intelPrisma;

export * from "@prisma/client";
