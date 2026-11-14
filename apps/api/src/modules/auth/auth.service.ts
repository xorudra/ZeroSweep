import { ConflictException, ForbiddenException, HttpException, HttpStatus, Inject, Injectable, UnauthorizedException } from "@nestjs/common";
import { JwtService } from "@nestjs/jwt";
import * as bcrypt from "bcryptjs";
import { loginSchema, registerSchema } from "@zerosweep/validation";
import {
  GENERIC_AUTH_ERROR, isPrivilegedOrgRole, normalizeEmail, randomToken, sha256Hex,
} from "@zerosweep/security-sdk";
import { isPlatformAdminEmail, loadEnv, registrationMode } from "@zerosweep/config";
import { PRISMA, type PrismaClientLike } from "../../prisma/prisma.module";
import { parseOrThrow } from "../../common/parse";
import { rateLimitCheck, rateLimitHit, rateLimitRecord } from "../../common/rate-limit-store";
import type { RequestUser } from "../../common/decorators/auth.decorators";
import { AuditService } from "../audit/audit.service";

/**
 * Local password authentication, extended by Prompt 23 WITHOUT breaking the
 * established register/login contract:
 * - Generic failure messages (§23) — never reveal which factor failed.
 * - Login/reset/MFA attempts are rate-limited by account+IP buckets (§22).
 * - When organization policy or enrollment requires MFA, login returns a
 *   challenge instead of a token; completion happens in the identity
 *   module's MFA verify endpoint (§24–28).
 * - When SSO is enforced, password login is refused AFTER password
 *   verification — except enrolled break-glass admins (§58/59), whose use
 *   is audited and alerted.
 * - Every successful login mints a BRAND-NEW server-side session (§41/122)
 *   and returns its opaque token alongside the platform JWT.
 */
/** Precomputed bcrypt hash (cost 12, same as real password hashes) of a
 *  throwaway value. Login compares against it when the account does not
 *  exist so a missing account costs the same bcrypt work as a real one —
 *  otherwise response timing alone enumerates registered emails despite
 *  the generic error. The comparison result is always discarded. */
const DUMMY_PASSWORD_HASH = "$2a$12$s7co1yV7FHcYsYpfGd6MIOActRHxxsJ6iDGZyUVEFDGBInC6Z2m9K";

@Injectable()
export class AuthService {

  constructor(
    @Inject(PRISMA) private readonly prisma: PrismaClientLike,
    private readonly jwt: JwtService,
    private readonly audit: AuditService,
  ) {}


  /** Profile view behind GET /auth/me: the token identity plus persisted
   *  account facts for the profile page (member since, last login,
   *  organization and workspace names). Additive only — every field the
   *  token already carried stays identical. A lookup failure degrades to
   *  the token identity rather than breaking /me, which the shell's
   *  profile block depends on. */
  async meProfile(user: RequestUser) {
    const base = {
      id: user.id, email: user.email, name: user.name,
      organizationId: user.organizationId, role: user.role,
      isPlatformAdmin: Boolean(user.isPlatformAdmin),
    };
    try {
      const row = await this.prisma.user.findUnique({ where: { id: user.id } });
      const org = await this.prisma.organization.findUnique({ where: { id: user.organizationId } });
      const ws = await this.prisma.workspace.findFirst({
        where: { organizationId: user.organizationId }, orderBy: { createdAt: "asc" },
      });
      return {
        ...base,
        name: row?.name ?? user.name,
        organizationName: org?.name ?? null,
        workspaceName: ws?.name ?? null,
        memberSince: row?.createdAt ?? null,
        lastLoginAt: row?.lastLoginAt ?? null,
        emailVerified: Boolean(row?.emailVerifiedAt),
        accountStatus: row?.status ?? null,
      };
    } catch {
      return {
        ...base, organizationName: null, workspaceName: null, memberSince: null,
        lastLoginAt: null, emailVerified: false, accountStatus: null,
      };
    }
  }

  /** Registration creates the user + their first organization, OWNER membership
   *  and a default workspace — the multi-tenant root. Passwords are bcrypt-hashed. */
  async register(raw: unknown, ip = "unknown") {
    const data = parseOrThrow(registerSchema, raw);
    // Invite-only deployments (REGISTRATION_MODE=invite-only): public
    // sign-up is closed. New accounts are created by accepting an
    // organization invitation (§63) — this endpoint must not be a way
    // around that, so the refusal happens before any other work.
    if (registrationMode() === "invite-only") {
      throw new ForbiddenException("This deployment is invite-only. Public sign-up is closed — ask an organization admin to invite you.");
    }
    await this.checkRegisterRateLimit(ip);
    const normalizedEmail = normalizeEmail(data.email);
    const existing = await this.prisma.user.findUnique({ where: { email: data.email } });
    if (existing) throw new ConflictException("An account with this email already exists");
    const passwordHash = await bcrypt.hash(data.password, 12);
    const slug = data.organizationName.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "") + "-" + Math.random().toString(36).slice(2, 8);
    // Prompt 40 §96: platform-admin bootstrap comes only from trusted
    // deployment configuration — never from the request payload.
    const isPlatformAdmin = isPlatformAdminEmail(data.email, loadEnv());
    // F26: the consent record — which Terms/Privacy version was accepted
    // and when — is stored on the user row at the moment of registration.
    const user = await this.prisma.user.create({
      data: {
        email: data.email, normalizedEmail, name: data.name, passwordHash, isPlatformAdmin,
        termsAcceptedAt: new Date(), termsVersion: data.termsVersion,
      },
    });
    const org = await this.prisma.organization.create({ data: { name: data.organizationName, slug } });
    await this.prisma.membership.create({ data: { userId: user.id, organizationId: org.id, role: "OWNER", joinedAt: new Date() } });
    const workspace = await this.prisma.workspace.create({ data: { organizationId: org.id, name: "Default Workspace" } });
    await this.audit.record({ actorId: user.id, organizationId: org.id, workspaceId: workspace.id, action: "REGISTER", resourceType: "User", resourceId: user.id, metadata: { termsVersion: data.termsVersion } });
    const session = await this.createSession(user.id as string, org.id as string, "AAL1");
    return { user: { id: user.id, email: user.email, name: user.name, isPlatformAdmin: user.isPlatformAdmin }, organization: org, workspace, ...this.issueToken(user.id, user.email, org.id, "OWNER", user.isPlatformAdmin, user.name, session.sessionId), ...session };
  }

  async login(raw: unknown, ip = "unknown") {
    const data = parseOrThrow(loginSchema, raw);
    const bucketKey = `${normalizeEmail(data.email)}|${ip}`;
    // Account-only bucket (zs-login-bucket-ip-keyed): the pair bucket
    // alone lets rotating source IPs reset the per-account budget, so
    // failures also aggregate under the email alone (25 / 15 min).
    const emailBucketKey = `login-email|${normalizeEmail(data.email)}`;
    await this.checkRateLimit(bucketKey);
    await this.checkRateLimit(emailBucketKey, 25);
    const user = await this.prisma.user.findUnique({ where: { email: data.email }, include: { memberships: { where: { status: "ACTIVE" }, take: 1 } } });
    // Timing equalization: always run one bcrypt comparison — against
    // the real hash when the account exists, against a dummy hash when
    // it does not — so elapsed time does not reveal account existence.
    const passwordOk = user
      ? await bcrypt.compare(data.password, user.passwordHash as string)
      : await bcrypt.compare(data.password, DUMMY_PASSWORD_HASH).then(() => false);
    if (!user || !user.isActive || (user.status as string) === "DEACTIVATED" || (user.status as string) === "SUSPENDED" || !passwordOk) {
      await this.recordLoginFailure(bucketKey, emailBucketKey);
      if (user) await this.event(user.id as string, null, "LOGIN_FAILED", ip);
      throw new UnauthorizedException(GENERIC_AUTH_ERROR);
    }
    const membership = user.memberships[0];
    if (!membership) {
      await this.recordLoginFailure(bucketKey, emailBucketKey);
      throw new UnauthorizedException(GENERIC_AUTH_ERROR);
    }
    const organizationId = membership.organizationId as string;

    // SSO enforcement gate (§58/59) — checked only after the password has
    // been proven, so unauthenticated callers learn nothing.
    const gate = await this.ssoGate(organizationId, user.id as string);
    if (!gate.allowed) {
      await this.event(user.id as string, organizationId, "LOGIN_FAILED", ip);
      throw new ForbiddenException("Single sign-on is required for this organization");
    }

    // MFA gate (§24/25): org policy (all/admins) or an enrolled method.
    const mfa = await this.mfaGate(organizationId, user.id as string, membership.role as string);
    if (mfa.required) {
      const challengeToken = randomToken(32);
      await this.prisma.authChallenge.create({
        data: {
          userId: user.id, type: "MFA_TOTP", tokenHash: sha256Hex(challengeToken),
          expiresAt: new Date(Date.now() + 10 * 60_000),
          metadata: { organizationId, role: membership.role, enrolled: mfa.enrolled, breakGlass: gate.breakGlass },
        },
      });
      await this.event(user.id as string, organizationId, "MFA_CHALLENGE", ip);
      await this.audit.record({ actorId: user.id, organizationId, action: "MFA_CHALLENGE_ISSUED", resourceType: "User", resourceId: user.id });
      return { mfaRequired: true, enrolled: mfa.enrolled, challengeToken, user: { id: user.id, email: user.email, name: user.name } };
    }

    return this.completeLogin(user, membership, ip, gate.breakGlass, "AAL1");
  }

  /** Shared completion for password + (post-MFA) logins. Always mints a
   *  fresh server-side session — no pre-auth identifier is ever honored. */
  async completeLogin(user: Record<string, unknown>, membership: Record<string, unknown>, ip = "unknown", breakGlass = false, assurance = "AAL1") {
    const organizationId = membership.organizationId as string;
    // Prompt 40 §96 reconciliation: the platform-admin flag is granted or
    // revoked ONLY from the trusted deployment allowlist. Registration
    // stamps it at signup; reconciling at login lets an operator promote
    // (or demote) an existing account by changing deployment config —
    // never via any tenant API or request payload.
    const envAdmin = isPlatformAdminEmail(user.email as string, loadEnv());
    let isPlatformAdmin = user.isPlatformAdmin === true;
    if (envAdmin !== isPlatformAdmin) {
      isPlatformAdmin = envAdmin;
      await this.prisma.user.update({ where: { id: user.id as string }, data: { isPlatformAdmin: envAdmin } });
    }
    await this.prisma.user.update({ where: { id: user.id as string }, data: { lastLoginAt: new Date() } });
    await this.event(user.id as string, organizationId, "LOGIN_SUCCESS", ip);
    await this.audit.record({ actorId: user.id as string, organizationId, action: "USER_LOGIN_SUCCEEDED", resourceType: "User", resourceId: user.id as string, ipAddress: ip === "unknown" ? undefined : ip });
    if (breakGlass) {
      await this.audit.record({ actorId: user.id as string, organizationId, action: "BREAK_GLASS_LOGIN", resourceType: "User", resourceId: user.id as string });
    }
    await this.audit.record({ actorId: user.id as string, organizationId, action: "LOGIN", resourceType: "User", resourceId: user.id as string });
    const session = await this.createSession(user.id as string, organizationId, assurance);
    return { user: { id: user.id, email: user.email, name: user.name, isPlatformAdmin }, ...this.issueToken(user.id as string, user.email as string, organizationId, membership.role as string, isPlatformAdmin, user.name as string, session.sessionId), ...session };
  }

  private async createSession(userId: string, organizationId: string, assurance: string) {
    const token = randomToken(32);
    const now = Date.now();
    const session = await this.prisma.userSession.create({
      data: {
        userId, organizationId, tokenHash: sha256Hex(token), assurance: assurance as never,
        expiresAt: new Date(now + 720 * 60_000), idleExpiresAt: new Date(now + 30 * 60_000),
      },
    });
    return { sessionToken: token, sessionId: session.id as string };
  }

  private async mfaGate(organizationId: string, userId: string, role: string): Promise<{ required: boolean; enrolled: boolean }> {
    const policy = await this.prisma.organizationSecurityPolicy.findUnique({ where: { organizationId } });
    const requirement = (policy?.mfaRequirement as string) ?? "OPTIONAL";
    const [totpCount, passkeyCount, recoveryCount] = await Promise.all([
      this.prisma.mfaMethod.count({ where: { userId, type: "TOTP", isActive: true } }),
      this.prisma.webAuthnCredential.count({ where: { userId } }),
      this.prisma.recoveryCode.count({ where: { userId, usedAt: null } }),
    ]);
    const enrolled = totpCount > 0 || passkeyCount > 0 || recoveryCount > 0;
    if (requirement === "REQUIRED_FOR_ALL") return { required: true, enrolled };
    if (requirement === "REQUIRED_FOR_ADMINS" && isPrivilegedOrgRole(role)) return { required: true, enrolled };
    return { required: enrolled, enrolled };
  }

  private async ssoGate(organizationId: string, userId: string): Promise<{ allowed: boolean; breakGlass: boolean }> {
    const policy = await this.prisma.organizationSecurityPolicy.findUnique({ where: { organizationId } });
    const providers = await this.prisma.enterpriseSsoProvider.findMany({ where: { organizationId, enabled: true } });
    const enforced = (policy?.ssoRequirement as string) === "SSO_REQUIRED" || providers.some((p) => p.enforceSso);
    if (!enforced) return { allowed: true, breakGlass: false };
    const enrollment = await this.prisma.breakGlassEnrollment.findFirst({ where: { organizationId, userId, status: "ACTIVE" } });
    if (!enrollment) return { allowed: false, breakGlass: false };
    await this.prisma.breakGlassEnrollment.update({ where: { id: enrollment.id }, data: { lastUsedAt: new Date() } });
    await this.event(userId, organizationId, "BREAK_GLASS_LOGIN", "unknown");
    return { allowed: true, breakGlass: true };
  }

  private async checkRateLimit(key: string, limit = 10) {
    const decision = await rateLimitCheck(key, limit, 15 * 60_000);
    if (!decision.allowed) {
      throw new HttpException(GENERIC_AUTH_ERROR, HttpStatus.TOO_MANY_REQUESTS);
    }
  }

  private async recordLoginFailure(bucketKey: string, emailBucketKey: string) {
    await this.recordAttempt(bucketKey);
    await this.recordAttempt(emailBucketKey);
  }

  private async recordAttempt(key: string, windowMs = 15 * 60_000) {
    await rateLimitRecord(key, windowMs);
  }

  /** Registration is a write-heavy unauthenticated endpoint (bcrypt +
   *  user + organization + workspace rows per call): cap it per IP —
   *  10 per hour — with the same bucket machinery as login (§22). */
  private async checkRegisterRateLimit(ip: string) {
    // Single atomic check-and-record: every attempt counts, decided on
    // the post-increment count (run-3: no check/record race window).
    const decision = await rateLimitHit(`register|${ip}`, 10, 60 * 60_000);
    if (!decision.allowed) {
      throw new HttpException("Too many registration attempts — please try again later.", HttpStatus.TOO_MANY_REQUESTS);
    }
  }

  private async event(userId: string | null, organizationId: string | null, eventType: string, ip: string) {
    await this.prisma.authenticationEvent.create({
      data: { userId, organizationId, eventType, ipAddress: ip === "unknown" ? null : ip },
    });
  }

  private issueToken(sub: string, email: string, organizationId: string, role: string, isPlatformAdmin = false, name?: string, sessionId?: string) {
    return { accessToken: this.issueAccessToken({ sub, email, name, organizationId, role, isPlatformAdmin, sessionId }) };
  }

  /** Launch Safety A7: mint an access JWT bound to a server-side session.
   *  The `sid` claim names the UserSession the token was issued for; the
   *  JWT guard re-validates that session on every request, and the
   *  refresh flow re-mints through here after rotating the session
   *  credential. A token without a live session behind it is worthless. */
  issueAccessToken(input: { sub: string; email: string; name?: string; organizationId: string; role: string; isPlatformAdmin?: boolean; sessionId?: string }): string {
    return this.jwt.sign({ sub: input.sub, email: input.email, name: input.name, organizationId: input.organizationId, role: input.role, isPlatformAdmin: input.isPlatformAdmin === true, sid: input.sessionId });
  }
}
