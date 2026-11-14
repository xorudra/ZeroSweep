/**
 * DI token for the primary Prisma client. Kept in its own module so
 * providers such as IntelDatabaseService can inject the primary client
 * without a circular import through prisma.module.
 */
export const PRISMA = Symbol("PRISMA_CLIENT");
