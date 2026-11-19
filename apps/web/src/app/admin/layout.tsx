"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { useEffect, useRef, type ReactNode } from "react";
import { cn } from "@/lib/utils";
import "./admin.css";

/**
 * Admin section shell. The main console keeps its own light skin; the admin
 * plane is a graphite surface with one teal accent, visually distinct on
 * purpose: you should always know when you are operating the platform
 * rather than using it. Tokens and the 3D topology live in ./admin.css.
 *
 * Seven screens. Queues and Workers share one screen (two tabs); the old
 * /admin/platform/workers URL keeps working and opens on the Workers tab.
 *
 * Text wraps with `text-pretty` throughout the plane (the property is inherited);
 * headings opt into `text-balance`.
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
  const active = useRef<HTMLAnchorElement | null>(null);
  // On a phone the sections sit in one scrolling row: keep the current one in view.
  useEffect(() => {
    active.current?.scrollIntoView?.({ inline: "center", block: "nearest" });
  }, [path]);
  return (
    <div className="zs-admin min-h-full px-4 py-5 text-pretty md:px-8 md:py-8">
      <div className="sticky top-0 z-20 -mx-4 -mt-5 mb-8 flex flex-col gap-3 bg-[rgb(var(--zs-bg))] px-4 pb-3 pt-5 md:-mx-8 md:-mt-8 md:flex-row md:items-center md:gap-4 md:px-8 md:pt-8">
        <span className="text-xs font-medium text-zs-accent-t">Admin</span>
        <nav aria-label="Admin sections" className="-mx-1 flex min-w-0 flex-1 gap-1 overflow-x-auto px-1 [scrollbar-width:none] md:flex-wrap md:overflow-visible [&::-webkit-scrollbar]:hidden">
          {SCREENS.map((s) => {
            const isActive = s.match(path);
            return (
              <Link
                key={s.href}
                href={s.href}
                ref={isActive ? active : undefined}
                aria-current={isActive ? "page" : undefined}
                className={cn(
                  "inline-flex min-h-9 flex-none items-center whitespace-nowrap rounded-lg border px-3 text-[13px] transition-colors motion-reduce:transition-none",
                  isActive
                    ? "border-zs-line bg-zs-inset font-medium text-zs-text"
                    : "border-transparent text-zs-muted hover:bg-zs-hover hover:text-zs-text",
                )}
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
