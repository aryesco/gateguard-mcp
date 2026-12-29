"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import type { ReactNode } from "react";
import { FileText, Fingerprint, Moon, Shield, Sun, Terminal } from "lucide-react";
import { GateGuardLogo } from "./GateGuardLogo";
import { useTheme } from "./ThemeProvider";

const NAV_ITEMS = [
  { href: "/", label: "URL Auditor", mobileLabel: "URL Audit", icon: Shield },
  { href: "/file-hash", label: "File Hash Checker", mobileLabel: "File Hash", icon: Fingerprint },
  { href: "/reports", label: "Report Visualizer", mobileLabel: "Reports", icon: FileText },
  { href: "/mcp-setup", label: "MCP Setup", mobileLabel: "MCP Setup", icon: Terminal },
] as const;

function ThemeSwitch({ compact = false }: { compact?: boolean }) {
  const { theme, setTheme } = useTheme();
  const btnSize = compact ? "w-6 h-6" : "w-7 h-7";
  const iconSize = compact ? 14 : 15;

  return (
    <div
      role="group"
      aria-label="Color theme"
      className="inline-flex items-center p-0.5 rounded-[6px] bg-surface-container-high dark:bg-surface-container border border-outline-variant"
    >
      <button
        type="button"
        aria-label="Light mode"
        aria-pressed={theme === "light"}
        onClick={() => setTheme("light")}
        className={`inline-flex items-center justify-center ${btnSize} rounded-[4px] transition-colors duration-120 cursor-pointer ${
          theme === "light"
            ? "bg-surface-container text-primary shadow-sm"
            : "text-on-surface-variant hover:text-on-surface"
        }`}
      >
        <Sun size={iconSize} aria-hidden="true" />
      </button>
      <button
        type="button"
        aria-label="Dark mode"
        aria-pressed={theme === "dark"}
        onClick={() => setTheme("dark")}
        className={`inline-flex items-center justify-center ${btnSize} rounded-[4px] transition-colors duration-120 cursor-pointer ${
          theme === "dark"
            ? "bg-surface-container-high text-primary"
            : "text-on-surface-variant hover:text-on-surface"
        }`}
      >
        <Moon size={iconSize} aria-hidden="true" />
      </button>
    </div>
  );
}

export function AppShell({ children }: { children: ReactNode }) {
  const pathname = usePathname();

  const isActive = (href: string) =>
    href === "/" ? pathname === "/" : pathname.startsWith(href);

  return (
    <div className="min-h-screen flex flex-col bg-surface text-on-surface">
      {/* Top Navigation Bar (Responsive Desktop & Compact Mobile) */}
      <header className="sticky top-0 z-20 border-b border-outline-variant bg-surface-container dark:bg-surface">
        <div className="max-w-6xl mx-auto px-4 md:px-6 h-14 md:h-16 flex items-center justify-between gap-3 md:gap-4">
          {/* Brand */}
          <div className="md:hidden">
            <GateGuardLogo compact showVersion={false} />
          </div>
          <div className="hidden md:block">
            <GateGuardLogo />
          </div>

          {/* Center Desktop Tabs */}
          <nav className="hidden md:flex items-center h-full" aria-label="Primary modules">
            <div className="flex items-center gap-6 h-full">
              {NAV_ITEMS.map((item) => {
                const active = isActive(item.href);
                return (
                  <Link
                    key={item.href}
                    href={item.href}
                    aria-current={active ? "page" : undefined}
                    className={`h-full inline-flex items-center border-b-2 text-[12px] font-medium whitespace-nowrap transition-colors duration-120 ${
                      active
                        ? "border-primary text-on-surface"
                        : "border-transparent text-on-surface-variant hover:text-on-surface"
                    }`}
                  >
                    {item.label}
                  </Link>
                );
              })}
            </div>
          </nav>

          {/* Right Utility Actions */}
          <div className="flex items-center gap-2 shrink-0">
            <div className="md:hidden">
              <ThemeSwitch compact />
            </div>
            <div className="hidden md:block">
              <ThemeSwitch />
            </div>

            <a
              href="https://github.com/aryesco/gateguard-mcp"
              target="_blank"
              rel="noopener noreferrer"
              className="hidden md:inline-flex items-center justify-center gap-1.5 px-3 py-1.5 rounded-[6px] text-on-surface-variant hover:text-on-surface hover:bg-surface-container-high dark:hover:bg-surface-container text-[12px] font-medium whitespace-nowrap transition-colors duration-120"
            >
              <svg width="15" height="15" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true">
                <path
                  fillRule="evenodd"
                  clipRule="evenodd"
                  d="M12 2C6.477 2 2 6.484 2 12.017c0 4.425 2.865 8.18 6.839 9.504.5.092.682-.217.682-.483 0-.237-.008-.868-.013-1.703-2.782.605-3.369-1.343-3.369-1.343-.454-1.158-1.11-1.466-1.11-1.466-.908-.62.069-.608.069-.608 1.003.07 1.53 1.032 1.53 1.032.892 1.53 2.341 1.088 2.91.832.092-.647.35-1.088.636-1.338-2.22-.253-4.555-1.113-4.555-4.951 0-1.093.39-1.988 1.029-2.688-.103-.253-.446-1.272.098-2.65 0 0 .84-.27 2.75 1.026A9.564 9.564 0 0112 6.844c.85.004 1.705.115 2.504.337 1.909-1.296 2.747-1.027 2.747-1.027.546 1.379.202 2.398.1 2.651.64.7 1.028 1.595 1.028 2.688 0 3.848-2.339 4.695-4.566 4.943.359.309.678.92.678 1.855 0 1.338-.012 2.419-.012 2.747 0 .268.18.58.688.482A10.019 10.019 0 0022 12.017C22 6.484 17.522 2 12 2z"
                />
              </svg>
              <span>GitHub</span>
            </a>

            <Link
              href="/mcp-setup"
              className="inline-flex items-center justify-center gap-1.5 px-2.5 md:px-3 py-1.5 rounded-[6px] bg-surface-container border border-outline-variant text-on-surface text-[12px] font-medium hover:bg-surface-container-high hover:border-outline shadow-sm dark:shadow-none whitespace-nowrap transition-colors duration-120"
            >
              <Terminal size={14} className="text-primary" aria-hidden="true" />
              <span className="md:hidden">Local MCP</span>
              <span className="hidden md:inline">Connect Local MCP</span>
            </Link>
          </div>
        </div>
      </header>

      {/* Main Content */}
      <main className="flex-1 max-w-6xl w-full mx-auto px-4 md:px-6 py-6 md:py-8 pb-24 md:pb-12">
        {children}
      </main>

      {/* Mobile Bottom Tab Bar */}
      <nav
        className="md:hidden fixed bottom-0 inset-x-0 z-30 border-t border-outline-variant bg-surface-container px-1 py-2"
        aria-label="Mobile navigation"
      >
        <div className="grid grid-cols-4 gap-1">
          {NAV_ITEMS.map((item) => {
            const active = isActive(item.href);
            const Icon = item.icon;
            return (
              <Link
                key={item.href}
                href={item.href}
                aria-current={active ? "page" : undefined}
                className={`flex flex-col items-center justify-center gap-1 py-1 transition-colors duration-120 ${
                  active ? "text-primary" : "text-on-surface-variant"
                }`}
              >
                <Icon size={18} aria-hidden="true" />
                <span className="text-[11px] font-medium whitespace-nowrap">
                  {item.mobileLabel}
                </span>
              </Link>
            );
          })}
        </div>
      </nav>
    </div>
  );
}