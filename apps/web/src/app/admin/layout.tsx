"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import type { ReactNode } from "react";
import "./admin.css";

/**
 * Admin section shell — the dark "Dashdark" surface the product owner
 * selected (deep-navy panels, hairline borders, magenta accent). The main
 * console keeps its own light skin; the admin plane is visually distinct on
 * purpose: you should always know when you are operating the platform
 * rather than using it. Tokens and the 3D topology live in ./admin.css.
 *
 * Seven screens. Queues and Workers share one screen (two tabs); the old
 * /admin/platform/workers URL keeps working and opens on the Workers tab.
 */
const SCREENS: Array<{ href: string; label: string; match: (path: string) => boolean }> = [
  { href: "/admin", label: "Overview", match: (p) => p === "/admin" },
  { href: "/admin/platform", label: "Platform ops", match: (p) => p === "/admin/platform" },
  { href: "/admin/platform/queues", label: "Queues & workers", match: (p) => p.startsWith("/admin/platform/queues") || p.startsWith("/admin/platform/workers") },
  { href: "/admin/platform/backups", label: "Backups", match: (p) => p.startsWith("/admin/platform/backups") },
  { href: "/admin/organizations", label: "Organizations", match: (p) => p.startsWith("/admin/organizations") },
  { href: "/admin/product", label: "Plans & licenses", match: (p) => p.startsWith("/admin/product") },
  { href: "/admin/support", label: "Support & audit", match: (p) => p.startsWith("/admin/support") },
];

export default function AdminLayout({ children }: { children: ReactNode }) {
  const path = usePathname() ?? "";
  return (
    <div className="zs-admin min-h-full px-4 py-5 md:px-7 md:py-7">
      <div className="mb-6 flex flex-wrap items-center gap-x-3 gap-y-2">
        <span className="inline-flex items-center gap-2 text-[11px] font-semibold uppercase tracking-[0.18em] text-zs-accent-t">
          <span aria-hidden="true" className="inline-block h-1.5 w-1.5 rounded-full bg-zs-accent" /> Admin
        </span>
        <nav aria-label="Admin sections" className="flex min-w-0 flex-1 flex-wrap gap-2">
          {SCREENS.map((s) => {
            const active = s.match(path);
            return (
              <Link
                key={s.href}
                href={s.href}
                aria-current={active ? "page" : undefined}
                className={
                  "inline-flex min-h-[36px] items-center rounded-full px-3.5 text-[13px] transition-colors " +
                  (active
                    ? "bg-zs-accent font-semibold text-zs-on-accent"
                    : "border border-zs-line bg-zs-inset text-zs-muted hover:bg-zs-hover hover:text-zs-text")
                }
              >
                {s.label}
              </Link>
            );
          })}
        </nav>
      </div>
      {children}
    </div>
  );
}
