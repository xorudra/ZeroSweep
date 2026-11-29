"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { useEffect, useRef, type FocusEvent, type ReactNode } from "react";
import { EdgeFade, useScrollEdges } from "@/components/admin/scroll-x";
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
 *
 * The bar is pinned, and the console's own sidebar takes 228 px from `md` up, so the row has far less room than the
 * viewport suggests. Below 900 px (a phone, or a tablet held upright) the sections stay in one scrolling row, which
 * keeps the pinned bar one line tall. From 900 px they wrap in rows that start at the same edge, capped at 600 px so
 * seven sections split five and two instead of six and one; from 1190 px all seven fit in one row. The label sits
 * above them on a phone and beside them from `md`.
 *
 * A scrolling row clips, so it has 4 px of padding all round (offset by the same negative margin) to leave room for
 * the focus ring. A soft fade at each edge that has more beyond it shows that sections lie off-screen. The scroll
 * padding (`scroll-px-10`) is the fade's width: a section the keyboard lands on is scrolled clear of the fade, even
 * one that sits flush against the edge, which the browser would otherwise leave out of view.
 *
 * Two things are pinned on a phone: the console's own header (60 px, `top-0 z-40` in Shell) and this bar. The bar
 * pins 16 px down (`top-4`), so the label slides under the header and the sections stop just below it, with 4 px
 * to spare for their focus ring. That is the header's 60 px, less the 48 px from the bar's top to its sections,
 * plus 4: if the header's height changes, change this with it. From `md` the header is gone and the bar pins at
 * the top. Whatever is pinned hides what scrolls under it, and the browser does not know that: it leaves a control
 * the keyboard lands on where it is, in view but behind the bar. So the bar's bottom edge is measured whenever its
 * size changes (the sections wrap from 900 px) and published as `--zs-pinned`, and admin.css keeps focus that far
 * from the top.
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
  const nav = useRef<HTMLElement | null>(null);
  const root = useRef<HTMLDivElement | null>(null);
  const bar = useRef<HTMLDivElement | null>(null);
  const { start, end } = useScrollEdges(nav);
  // Publish where the pinned bar ends (its offset from the top plus its height), for the focus rule in admin.css. It is
  // read when the bar's size or the window's changes, never while scrolling.
  useEffect(() => {
    const host = root.current;
    const el = bar.current;
    if (!host || !el) return;
    const publish = () => host.style.setProperty("--zs-pinned", `${(parseFloat(getComputedStyle(el).top) || 0) + el.offsetHeight}px`);
    publish();
    const resize = new ResizeObserver(publish);
    resize.observe(el);
    window.addEventListener("resize", publish);
    return () => {
      resize.disconnect();
      window.removeEventListener("resize", publish);
      host.style.removeProperty("--zs-pinned");
    };
  }, []);
  // Where the sections sit in one scrolling row (see above), keep the current one in view.
  useEffect(() => {
    active.current?.scrollIntoView?.({ inline: "center", block: "nearest" });
  }, [path]);
  // The browser scrolls a tab into view only when almost none of it shows, which leaves a focused section half under
  // a fade. When the keyboard lands on one, bring it clear of the fades (the row's scroll padding is their width).
  function revealFocused(e: FocusEvent<HTMLElement>) {
    const row = nav.current;
    if (!row || row.scrollWidth <= row.clientWidth || !e.target.matches(":focus-visible")) return;
    const css = getComputedStyle(row);
    const box = row.getBoundingClientRect();
    const tab = e.target.getBoundingClientRect();
    const before = tab.left - (box.left + (parseFloat(css.scrollPaddingLeft) || 0));
    const after = tab.right - (box.right - (parseFloat(css.scrollPaddingRight) || 0));
    if (before < 0) row.scrollLeft += before;
    else if (after > 0) row.scrollLeft += after;
  }
  return (
    <div ref={root} className="zs-admin min-h-full px-4 py-5 text-pretty md:px-8 md:py-8">
      <div ref={bar} className="zs-bar sticky top-4 z-20 -mx-4 -mt-5 mb-8 flex flex-col gap-3 bg-[rgb(var(--zs-bg))] px-4 pb-3 pt-5 md:top-0 md:-mx-8 md:-mt-8 md:flex-row md:items-center md:gap-4 md:px-8 md:pt-8">
        <span className="text-xs font-medium text-zs-accent-t">Admin</span>
        <div className="relative -m-1 min-w-0 flex-1 min-[900px]:max-w-[600px] min-[1190px]:max-w-none">
          <nav ref={nav} onFocus={revealFocused} aria-label="Admin sections" className="flex scroll-px-10 gap-1 overflow-x-auto p-1 [scrollbar-width:none] min-[900px]:flex-wrap min-[900px]:overflow-visible [&::-webkit-scrollbar]:hidden">
            {SCREENS.map((s) => {
              const isActive = s.match(path);
              return (
                <Link
                  key={s.href}
                  href={s.href}
                  ref={isActive ? active : undefined}
                  aria-current={isActive ? "page" : undefined}
                  className={cn(
                    "inline-flex min-h-9 flex-none items-center whitespace-nowrap rounded-lg border px-3 text-[13px] transition-colors duration-150 ease-out motion-reduce:transition-none [@media(pointer:coarse)]:min-h-11",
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
          <EdgeFade edge="start" show={start} surface="page" />
          <EdgeFade show={end} surface="page" />
        </div>
      </div>
      {children}
    </div>
  );
}
