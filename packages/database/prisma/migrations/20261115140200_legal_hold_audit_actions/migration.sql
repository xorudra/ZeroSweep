-- Dedicated audit actions for legal-hold changes.
--
-- OrganizationLifecycleService.setLegalHold recorded every hold change as
-- ROLE_CHANGED, so a hold could not be told apart from a membership
-- change when reading the audit trail. A legal hold blocks destructive
-- deletion (§94); placing and releasing one must be findable on its own.
ALTER TYPE "AuditAction" ADD VALUE 'ORGANIZATION_LEGAL_HOLD_PLACED';
ALTER TYPE "AuditAction" ADD VALUE 'ORGANIZATION_LEGAL_HOLD_RELEASED';
