import type { ReactNode } from "react";
import { headers } from "next/headers";
import { IBM_Plex_Mono, IBM_Plex_Sans } from "next/font/google";
import "./globals.css";
import { AuthProvider } from "@/lib/auth";
import { Shell } from "@/components/Shell";

export const metadata = { title: "ZeroSweep — Authorized VAPT Platform", description: "GUI-first automated VAPT and security-assessment orchestration platform." };

// The phone's browser chrome follows the same theme as the page.
export const viewport = {
  themeColor: [
    { media: "(prefers-color-scheme: light)", color: "#eef3f6" },
    { media: "(prefers-color-scheme: dark)", color: "#0c0c0c" },
  ],
};

// Self-hosted at build time by next/font — the browser never fetches
// fonts from Google's servers at runtime.
const plexSans = IBM_Plex_Sans({ subsets: ["latin"], weight: ["400", "500", "600"], variable: "--font-plex-sans", display: "swap" });
const plexMono = IBM_Plex_Mono({ subsets: ["latin"], weight: ["400", "500"], variable: "--font-plex-mono", display: "swap" });

export default function RootLayout({ children }: { children: ReactNode }) {
  // The middleware stamps the request with its auth verdict so the very
  // first server paint is already the right page — no spinner, no flash.
  const verdict = headers().get("x-zs-auth");
  const initialAuth = verdict === "valid" || verdict === "anon" ? verdict : null;
  return (
    <html lang="en">
      <body className={`${plexSans.variable} ${plexMono.variable}`}>
        <AuthProvider initialAuth={initialAuth}>
          <Shell>{children}</Shell>
        </AuthProvider>
      </body>
    </html>
  );
}
