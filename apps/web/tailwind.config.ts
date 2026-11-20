import type { Config } from "tailwindcss";

/** Admin plane palette (graphite and one teal accent): CSS-variable triplets
 *  defined in src/app/admin/admin.css, exposed as zs-* so utilities can take
 *  opacity (bg-zs-ok/15). Only used under .zs-admin; the console skin is untouched. */
const zs = (name: string) => `rgb(var(--zs-${name}) / <alpha-value>)`;

export default {
  content: ["./src/**/*.{ts,tsx}", "../../packages/ui/src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        zs: {
          deep: zs("deep"), bg: zs("bg"), panel: zs("panel"), inset: zs("inset"), hover: zs("hover"),
          line: zs("line"), line2: zs("line2"), ctl: zs("ctl-line"),
          text: zs("text"), muted: zs("muted"), dim: zs("dim"),
          accent: zs("accent"), "accent-t": zs("accent-t"), "on-accent": zs("on-accent"),
          ok: zs("ok"), warn: zs("warn"), err: zs("err"), "err-t": zs("err-t"), info: zs("info"),
          "sev-high": zs("sev-high"),
        },
      },
    },
  },
  plugins: [],
} satisfies Config;
