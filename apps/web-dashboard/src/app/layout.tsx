import type { Metadata } from "next";
import { Inter, JetBrains_Mono } from "next/font/google";
import type { ReactNode } from "react";
import { AppShell } from "@/components/AppShell";
import { DashboardStateProvider } from "@/components/DashboardStateProvider";
import { ThemeProvider } from "@/components/ThemeProvider";
import "./globals.css";

const inter = Inter({
  subsets: ["latin"],
  variable: "--font-inter",
  display: "swap",
});

const jetbrainsMono = JetBrains_Mono({
  subsets: ["latin"],
  variable: "--font-jetbrains-mono",
  display: "swap",
});

export const metadata: Metadata = {
  title: "GateGuard MCP \u2014 Pre-Release Security Auditor & Fixer",
  description:
    "Passive URL security auditor, client-side SHA-256 file hash checker, and Local MCP security report visualizer.",
};

const themeInitScript = `
(function () {
  try {
    var saved = localStorage.getItem('gateguard-theme');
    if (saved === 'light') {
      document.documentElement.classList.remove('dark');
    } else {
      document.documentElement.classList.add('dark');
    }
  } catch (e) {
    document.documentElement.classList.add('dark');
  }
})();
`;

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html
      lang="en"
      className={`${inter.variable} ${jetbrainsMono.variable} dark`}
      suppressHydrationWarning
    >
      <head>
        <script dangerouslySetInnerHTML={{ __html: themeInitScript }} />
      </head>
      <body className="font-sans antialiased selection:bg-primary-container selection:text-on-primary-container">
        <ThemeProvider>
          <DashboardStateProvider>
            <AppShell>{children}</AppShell>
          </DashboardStateProvider>
        </ThemeProvider>
      </body>
    </html>
  );
}