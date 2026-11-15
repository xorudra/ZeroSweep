-- Add the CVE-check + manual-list audit actions (the scan CVE check
-- and the hand-added software list record them; without these values
-- the audit write fails and the endpoints return 500 after the work
-- itself already succeeded — same failure mode as TARGET_DELETED).
ALTER TYPE "AuditAction" ADD VALUE 'SCAN_CVE_CORRELATED';
ALTER TYPE "AuditAction" ADD VALUE 'COMPONENT_ADDED';
ALTER TYPE "AuditAction" ADD VALUE 'COMPONENT_REMOVED';
