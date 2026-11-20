-- Quota limits and invoice amounts were INTEGER (32-bit, max 2,147,483,647).
-- The example plans carry STORAGE_BYTES quotas of 5 GiB (5,368,709,120) and
-- up, which Prisma refuses to write into an INT4 column, so materialising a
-- plan's quotas failed AFTER the organization had already been created.
--
-- DOUBLE PRECISION stores every whole number up to 2^53 exactly (9 PB in
-- bytes, 90 trillion in cents); the API now rejects anything beyond that.
-- Existing INTEGER values convert without loss.

-- AlterTable
ALTER TABLE "QuotaPolicy" ALTER COLUMN "limit" SET DATA TYPE DOUBLE PRECISION;

-- AlterTable
ALTER TABLE "QuotaOverride" ALTER COLUMN "newLimit" SET DATA TYPE DOUBLE PRECISION;

-- AlterTable
ALTER TABLE "BillingInvoiceReference" ALTER COLUMN "amountCents" SET DATA TYPE DOUBLE PRECISION;
