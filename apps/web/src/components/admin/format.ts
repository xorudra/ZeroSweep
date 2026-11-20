/**
 * Display helpers for the admin plane. Pure functions, no I/O.
 *
 * Rule for every helper: a value that is missing or unmeasured renders as
 * "—", never as 0 or a plausible-looking number (the platform reports
 * what it measured and nothing else).
 */

const DASH = "—";

/** 5368709120 → "5.00 GiB". Accepts the string form the API uses for BigInt columns. */
export function formatBytes(value: number | string | null | undefined): string {
  if (value === null || value === undefined || value === "") return DASH;
  const n = typeof value === "string" ? Number(value) : value;
  if (!Number.isFinite(n) || n < 0) return DASH;
  const units = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
  let v = n;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
  const digits = i === 0 || v >= 100 ? 0 : v >= 10 ? 1 : 2;
  return `${v.toFixed(digits)} ${units[i]}`;
}

/** 842 → "842 ms", 3200 → "3.2 s", 245000 → "4 min 5 s", 7_800_000 → "2 h 10 min". */
export function formatDuration(ms: number | null | undefined): string {
  if (ms === null || ms === undefined || !Number.isFinite(ms) || ms < 0) return DASH;
  if (ms < 1000) return `${Math.round(ms)} ms`;
  const s = ms / 1000;
  if (s < 60) return `${s < 10 ? s.toFixed(1) : Math.round(s)} s`;
  const totalMin = Math.floor(s / 60);
  if (totalMin < 60) return `${totalMin} min ${Math.round(s - totalMin * 60)} s`;
  const h = Math.floor(totalMin / 60);
  if (h < 48) return `${h} h ${totalMin - h * 60} min`;
  return `${Math.floor(h / 24)} d ${h % 24} h`;
}

/** "4 min 5 s" → "4 min", "3 h 10 min" → "3 h", "2 d 5 h" → "2 d": the leading unit of a formatDuration string. */
function leadingUnit(duration: string): string {
  return duration.replace(/ \d+ s$/, "").replace(/ \d+ min$/, "").replace(/ \d+ h$/, "");
}

/** Age of something that already happened: 42_000 → "42 s ago", 245_000 → "4 min 5 s ago". Already ends in "ago". */
export function formatAge(ms: number | null | undefined): string {
  if (ms === null || ms === undefined || !Number.isFinite(ms)) return DASH;
  if (ms < 5000) return "just now";
  return `${formatDuration(ms)} ago`;
}

/** formatAge with only the leading unit, for ages measured in minutes or hours where the remainder is noise: 1_260_000 → "21 min ago". */
export function formatAgeCoarse(ms: number | null | undefined): string {
  if (ms === null || ms === undefined || !Number.isFinite(ms)) return DASH;
  if (ms < 5000) return "just now";
  return `${leadingUnit(formatDuration(ms))} ago`;
}

/** Relative time to now, in either direction: "5 min ago" / "in 3 h". */
export function formatRelative(value: string | Date | null | undefined, now: number = Date.now()): string {
  if (!value) return DASH;
  const t = new Date(value).getTime();
  if (!Number.isFinite(t)) return DASH;
  const diff = t - now;
  const span = leadingUnit(formatDuration(Math.abs(diff)));
  if (Math.abs(diff) < 5000) return "just now";
  return diff < 0 ? `${span} ago` : `in ${span}`;
}

export function formatDateTime(value: string | Date | null | undefined): string {
  if (!value) return DASH;
  const d = new Date(value);
  if (!Number.isFinite(d.getTime())) return DASH;
  return d.toLocaleString(undefined, { year: "numeric", month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
}

export function formatDate(value: string | Date | null | undefined): string {
  if (!value) return DASH;
  const d = new Date(value);
  if (!Number.isFinite(d.getTime())) return DASH;
  return d.toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });
}

/** 2026-11-12 — the calendar date in UTC, for periods and validity windows the API defines in UTC. */
export function formatDateUtc(value: string | Date | null | undefined): string {
  if (!value) return DASH;
  const d = new Date(value);
  if (!Number.isFinite(d.getTime())) return DASH;
  return d.toISOString().slice(0, 10);
}

/** 2026-11-12 10:55:04 — a timestamp in UTC to the second, for audit rows and session windows. */
export function formatDateTimeUtc(value: string | Date | null | undefined): string {
  if (!value) return DASH;
  const d = new Date(value);
  if (!Number.isFinite(d.getTime())) return DASH;
  return d.toISOString().slice(0, 19).replace("T", " ");
}

export function formatCount(value: number | null | undefined): string {
  if (value === null || value === undefined || !Number.isFinite(value)) return DASH;
  return value.toLocaleString();
}

/**
 * An SLO target as a percentage without losing precision:
 * 0.999 → "99.9%", 0.95 → "95%", 0.9995 → "99.95%".
 * (The old page used toFixed(0) and showed a 99.9% objective as "100%".)
 */
export function formatTarget(target: number | null | undefined): string {
  if (target === null || target === undefined || !Number.isFinite(target)) return DASH;
  return `${trimZeros((target * 100).toFixed(2))}%`;
}

/**
 * A measured ratio as a percentage, TRUNCATED rather than rounded: a ratio
 * below 1 never displays as "100%", so one failure in 10,000 reads 99.99%.
 */
export function formatRatio(ratio: number | null | undefined): string {
  if (ratio === null || ratio === undefined || !Number.isFinite(ratio)) return DASH;
  const pct = Math.floor(ratio * 10_000 + 1e-9) / 100;
  return `${trimZeros(pct.toFixed(2))}%`;
}

function trimZeros(s: string): string {
  return s.includes(".") ? s.replace(/0+$/, "").replace(/\.$/, "") : s;
}

/** "SCAN_STARTS" → "Scan starts". */
export function humanize(value: string | null | undefined): string {
  if (!value) return DASH;
  const spaced = value.replace(/_/g, " ").toLowerCase();
  return spaced.charAt(0).toUpperCase() + spaced.slice(1);
}

export function shortId(id: string | null | undefined, length = 8): string {
  if (!id) return DASH;
  return id.length > length ? id.slice(0, length) : id;
}

/** Up-to-two-letter initials for avatars. */
export function initials(name: string | null | undefined): string {
  const parts = (name ?? "").trim().split(/\s+/).filter(Boolean);
  if (parts.length === 0) return "?";
  return (parts[0][0] + (parts.length > 1 ? parts[parts.length - 1][0] : "")).toUpperCase();
}

/** A full git SHA shortened to 12 characters; anything else ("unknown", a 7-char SHA) is shown as given. */
export function shortCommit(sha: string | null | undefined): string {
  if (!sha) return DASH;
  return /^[0-9a-f]{12,}$/i.test(sha) ? sha.slice(0, 12) : sha;
}
