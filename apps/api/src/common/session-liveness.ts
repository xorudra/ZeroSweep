import { UnauthorizedException } from "@nestjs/common";
import { clampSessionPolicy, sessionExpired } from "@zerosweep/security-sdk";
import type { PrismaClientLike } from "../prisma/prisma.module";

/**
 * Launch Safety A7 — session liveness for session-linked JWTs.
 *
 * A platform JWT now carries the id (`sid`) of the server-side UserSession
 * it was minted for, and the JWT guard re-checks that session on every
 * request. The rules are EXACTLY the ones SessionsService applies to the
 * opaque session token (§42/§43): the organization's session policy
 * clamped to platform safety bounds, revoked / absolute / idle evaluated
 * by the shared `sessionExpired` helper, and a successful check touches
 * `lastSeenAt` so the idle window slides with activity. The duplication of
 * the policy lookup is deliberate: the auth module cannot import the
 * identity module (which owns SessionsService) without a cycle, and both
 * sides share the security-sdk primitives that define the rules.
 */
export async function sessionPolicyFor(
  prisma: PrismaClientLike,
  organizationId: string,
): Promise<{ idleMinutes: number; absoluteMinutes: number }> {
  const policy = await prisma.organizationSecurityPolicy.findUnique({ where: { organizationId } });
  return clampSessionPolicy(
    (policy?.sessionIdleMinutes as number) ?? 30,
    (policy?.sessionAbsoluteMinutes as number) ?? 720,
  );
}

/** The shared expiry evaluation (revoked / absolute / idle) used by both
 *  the strict per-request check and the parallel request loader. */
export function sessionExpiryReason(
  session: { createdAt: unknown; lastSeenAt: unknown; revokedAt?: unknown },
  policy: { idleMinutes: number; absoluteMinutes: number },
  nowMs: number,
): string | null {
  return sessionExpired({
    createdAtMs: new Date(session.createdAt as Date).getTime(),
    lastSeenAtMs: new Date(session.lastSeenAt as Date).getTime(),
    idleMinutes: policy.idleMinutes,
    absoluteMinutes: policy.absoluteMinutes,
    revokedAtMs: session.revokedAt ? new Date(session.revokedAt as Date).getTime() : null,
  }, nowMs);
}

const TOUCH_INTERVAL_MS = 30_000;
const lastTouchBySession = new Map<string, number>();

/**
 * Slide a session's idle window, at most once per 30s per session per
 * process. The liveness READ still happens on every request (revocation
 * and expiry bite immediately); only the lastSeenAt WRITE is throttled.
 * On a database whose every round trip costs ~250ms (Mumbai app server,
 * US-region database) a write per request per user is pure overhead:
 * the idle window is 30 minutes, so a 30s touch granularity changes
 * nothing observable.
 */
export async function touchSessionThrottled(prisma: PrismaClientLike, sessionId: string, nowMs: number): Promise<void> {
  const last = lastTouchBySession.get(sessionId) ?? 0;
  if (nowMs - last < TOUCH_INTERVAL_MS) return;
  lastTouchBySession.set(sessionId, nowMs);
  await prisma.userSession.update({ where: { id: sessionId }, data: { lastSeenAt: new Date(nowMs) } });
}

/**
 * Parallel loader for the JWT strategy (speed pass 2026-11-15). The
 * old chain ran session → policy → touch → user → membership strictly
 * sequentially; at ~250ms per database round trip that alone cost
 * ~1.5s on EVERY authenticated request. The four reads are independent
 * (all keyed by claims in the signed token), so they now run in one
 * wave; every validation rule and failure mode is unchanged, including
 * the org binding: a session whose organization differs from the
 * token's is refused, which minted tokens never trigger.
 */
export async function loadRequestUser(
  prisma: PrismaClientLike,
  payload: { sub: string; organizationId: string; sid: string },
  nowMs: number = Date.now(),
): Promise<{ user: Record<string, unknown>; membership: Record<string, unknown> }> {
  const [session, policyRow, user, membership] = await Promise.all([
    prisma.userSession.findUnique({ where: { id: payload.sid } }),
    prisma.organizationSecurityPolicy.findUnique({ where: { organizationId: payload.organizationId } }),
    prisma.user.findUnique({ where: { id: payload.sub } }),
    prisma.membership.findFirst({ where: { userId: payload.sub, organizationId: payload.organizationId, status: "ACTIVE" } }),
  ]);
  if (!session || (session.userId as string) !== payload.sub || (session.organizationId as string) !== payload.organizationId) {
    throw new UnauthorizedException("Session is not active");
  }
  const policy = clampSessionPolicy(
    (policyRow?.sessionIdleMinutes as number) ?? 30,
    (policyRow?.sessionAbsoluteMinutes as number) ?? 720,
  );
  const expired = sessionExpiryReason(session as never, policy, nowMs);
  if (expired) throw new UnauthorizedException(`Session ${expired.toLowerCase().replace("_", " ")}`);
  await touchSessionThrottled(prisma, payload.sid, nowMs);
  if (!user || !(user.isActive as boolean) || ["SUSPENDED", "DEACTIVATED"].includes(user.status as string)) {
    throw new UnauthorizedException();
  }
  if (!membership) throw new UnauthorizedException();
  return { user: user as Record<string, unknown>, membership: membership as Record<string, unknown> };
}

/** Throws UnauthorizedException unless the named session exists, belongs
 *  to the named user, and is neither revoked nor past its absolute/idle
 *  windows. On success the session's idle window slides (lastSeenAt). */
export async function assertSessionLive(
  prisma: PrismaClientLike,
  sessionId: string,
  userId: string,
  nowMs: number = Date.now(),
): Promise<void> {
  const session = await prisma.userSession.findUnique({ where: { id: sessionId } });
  if (!session || (session.userId as string) !== userId) {
    throw new UnauthorizedException("Session is not active");
  }
  const policy = await sessionPolicyFor(prisma, session.organizationId as string);
  const expired = sessionExpiryReason(session as never, policy, nowMs);
  if (expired) throw new UnauthorizedException(`Session ${expired.toLowerCase().replace("_", " ")}`);
  await prisma.userSession.update({ where: { id: sessionId }, data: { lastSeenAt: new Date(nowMs) } });
}
