-- Add SUPPORT_ACCESS_APPROVED to the audit action enum.
--
-- PlatformControlDataService.approveSupportSession records this action,
-- but the enum did not carry it. Prisma rejects the unknown enum value,
-- so the audit write threw AFTER the session row had already been set to
-- ACTIVE: the approver got a 500, the approval had taken effect, and no
-- audit row existed for it (the same failure TARGET_DELETED had).
ALTER TYPE "AuditAction" ADD VALUE 'SUPPORT_ACCESS_APPROVED';
