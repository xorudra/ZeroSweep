"use client";

import { useEffect, useState } from "react";
import { cn } from "@/lib/utils";

type Edges = { start: boolean; end: boolean };

/**
 * Which edges of a horizontal scroller have more content beyond them: `start` once it has been scrolled away from
 * its beginning, `end` while something still lies past its right edge. It follows scrolling and any change in
 * size, so a row that fits reports neither.
 */
export function useScrollEdges(scroller: { current: HTMLElement | null }): Edges {
  const [edges, setEdges] = useState<Edges>({ start: false, end: false });

  useEffect(() => {
    const el = scroller.current;
    if (!el) return;
    const update = () => {
      const start = el.scrollLeft > 1;
      const end = el.scrollLeft + el.clientWidth < el.scrollWidth - 1;
      setEdges((now) => (now.start === start && now.end === end ? now : { start, end }));
    };
    update();
    el.addEventListener("scroll", update, { passive: true });
    const resize = new ResizeObserver(update);
    resize.observe(el);
    // Every child, not only the first: a row of tabs or links changes width when any one of them does.
    for (const child of Array.from(el.children)) resize.observe(child);
    return () => {
      el.removeEventListener("scroll", update);
      resize.disconnect();
    };
  }, [scroller]);

  return edges;
}

/**
 * The soft fade at one edge of a scroller. It never takes pointer events and is hidden from assistive tech; the
 * scrolling itself is the browser's own. Put it inside a `relative` wrapper around the scroller, and name the
 * surface it fades into: `panel` for a card, `page` for the admin background. It is 40 px wide (`w-10`).
 */
export function EdgeFade({
  show,
  edge = "end",
  surface = "panel",
}: {
  show: boolean;
  edge?: "start" | "end";
  surface?: "panel" | "page";
}) {
  return (
    <span
      aria-hidden="true"
      className={cn(
        "pointer-events-none absolute inset-y-0 w-10 transition-opacity duration-150 ease-out motion-reduce:transition-none",
        edge === "end" ? "right-0 bg-gradient-to-l" : "left-0 bg-gradient-to-r",
        surface === "page" ? "from-zs-bg" : "from-zs-panel",
        show ? "opacity-100" : "opacity-0",
      )}
    />
  );
}
