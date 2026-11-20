/* eslint-disable @typescript-eslint/no-explicit-any */

/**
 * In-memory Prisma double WITH REAL TRANSACTION SEMANTICS, for tests that
 * must prove "these writes commit together or not at all".
 *
 * The existing product.fake.ts serialises $transaction but cannot roll
 * back. Here, writes made through the transaction client are staged on a
 * copy of the state and applied only if the callback resolves; writes made
 * through the root client apply immediately. That is what distinguishes
 * "written inside the transaction" from "written next to it".
 *
 * `failWhen` injects a failure (e.g. an audit write that Prisma would
 * reject, or an INT4 overflow) into a given table/operation.
 */
type Row = Record<string, any>;

export interface TxDbOptions {
  failWhen?: (table: string, op: "create" | "update", data: Row) => string | undefined;
}

export function makeTxDb(tables: string[], opts: TxDbOptions = {}) {
  const state: Record<string, Row[]> = Object.fromEntries(tables.map((t) => [t, [] as Row[]]));
  let seq = 0;
  let updates = 0;

  const matches = (row: Row, where: Row = {}): boolean =>
    Object.entries(where).every(([key, want]) => {
      if (want && typeof want === "object" && !(want instanceof Date) && Array.isArray((want as any).in)) return (want as any).in.includes(row[key]);
      return row[key] === want;
    });

  const delegate = (table: string, get: () => Record<string, Row[]>) => ({
    findUnique: async ({ where }: { where: Row }) => get()[table].find((r) => matches(r, where)) ?? null,
    findFirst: async ({ where }: { where?: Row } = {}) => get()[table].find((r) => matches(r, where)) ?? null,
    findMany: async ({ where }: { where?: Row } = {}) => get()[table].filter((r) => matches(r, where)),
    count: async ({ where }: { where?: Row } = {}) => get()[table].filter((r) => matches(r, where)).length,
    create: async ({ data }: { data: Row }) => {
      const failure = opts.failWhen?.(table, "create", data);
      if (failure) throw new Error(failure);
      const row = { id: `${table}-${++seq}`, ...data };
      get()[table].push(row);
      return { ...row };
    },
    update: async ({ where, data }: { where: Row; data: Row }) => {
      const failure = opts.failWhen?.(table, "update", data);
      if (failure) throw new Error(failure);
      const row = get()[table].find((r) => matches(r, where));
      if (!row) throw new Error(`${table}: record not found`);
      Object.assign(row, data);
      updates++;
      return { ...row };
    },
  });

  const handle = (get: () => Record<string, Row[]>): any =>
    Object.fromEntries(tables.map((t) => [t, delegate(t, get)]));

  const root: any = handle(() => state);
  root.$transaction = async (fn: (tx: any) => Promise<unknown>) => {
    const draft: Record<string, Row[]> = Object.fromEntries(
      Object.entries(state).map(([t, rows]) => [t, rows.map((r) => ({ ...r }))]),
    );
    const result = await fn(handle(() => draft));
    for (const t of Object.keys(state)) state[t] = draft[t];
    return result;
  };
  /** Direct access for assertions and seeding. */
  root.__state = state;
  root.__updateCount = () => updates;
  return root;
}
