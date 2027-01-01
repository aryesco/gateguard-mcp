import type { Metadata } from "next";
import { Inter, JetBrains_Mono } from "next/font/google";
import type { ReactNode } from "react";
import { AiSettingsProvider } from "@/components/AiSettingsProvider";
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
  title: "GateGuard \u2014 AI Security Workbench & Pre-Release Auditor",
  description:
    "BYOK AI security workbench with Monaco Editor, passive URL auditor, SHA-256 threat checker, and Local MCP report visualizer.",
};


export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html
      lang="en"
      className={`${inter.variable} ${jetbrainsMono.variable} dark`}
      suppressHydrationWarning
    >
      <head>
        <script src="/theme-init.js" />
      </head>
      <body className="font-sans antialiased selection:bg-primary-container selection:text-on-primary-container">
        <ThemeProvider>
          <DashboardStateProvider>
            <AiSettingsProvider>
              <AppShell>{children}</AppShell>
            </AiSettingsProvider>
          </DashboardStateProvider>
        </ThemeProvider>
      </body>
    </html>
  );
}