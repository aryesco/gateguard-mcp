"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import type { ReactNode } from "react";
import { Bot, Code2, FileText, Fingerprint, Moon, Shield, Sun, Terminal } from "lucide-react";
import { useAiSettings } from "./AiSettingsProvider";
import { GateGuardLogo } from "./GateGuardLogo";
import { useTheme } from "./ThemeProvider";

const NAV_ITEMS = [
  { href: "/", label: "URL Auditor", mobileLabel: "URL Audit", icon: Shield },
  { href: "/workspace", label: "AI Workspace", mobileLabel: "Workspace", icon: Code2 },
  { href: "/file-hash", label: "File Hash", mobileLabel: "File Hash", icon: Fingerprint },
  { href: "/reports", label: "Reports", mobileLabel: "Reports", icon: FileText },
  { href: "/mcp-setup", label: "MCP Setup", mobileLabel: "MCP", icon: Terminal },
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
  const { providerMeta, isConfigured, openModal } = useAiSettings();

  const isActive = (href: string) =>
    href === "/" ? pathname === "/" : pathname === href || pathname.startsWith(`${href}/`);

  const isWorkspaceRoute = pathname.startsWith("/workspace");

  return (
    <div className="min-h-screen flex flex-col bg-surface text-on-surface">
      {/* Top Navigation Bar */}
      <header className="sticky top-0 z-20 border-b border-outline-variant bg-surface-container dark:bg-surface">
        <div
          className={`${
            isWorkspaceRoute ? "max-w-[1600px]" : "max-w-6xl"
          } mx-auto px-4 md:px-6 h-14 md:h-16 flex items-center justify-between gap-3 md:gap-4`}
        >
          {/* Brand */}
          <div className="md:hidden">
            <GateGuardLogo compact showVersion={false} />
          </div>
          <div className="hidden md:block">
            <GateGuardLogo />
          </div>

          {/* Center Desktop Tabs */}
          <nav className="hidden md:flex items-center h-full" aria-label="Primary modules">
            <div className="flex items-center gap-5 h-full">
              {NAV_ITEMS.map((item) => {
                const active = isActive(item.href);
                return (
                  <Link
                    key={item.href}
                    href={item.href}
                    aria-current={active ? "page" : undefined}
                    className={`h-full inline-flex items-center gap-1.5 border-b-2 text-[12px] font-medium whitespace-nowrap transition-colors duration-120 ${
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
            <button
              type="button"
              onClick={openModal}
              title="Konfigurasi AI Brain (BYOK)"
              aria-label={isConfigured ? `AI Settings (${providerMeta.shortLabel})` : "Configure AI Brain Settings"}
              className="inline-flex items-center justify-center gap-1.5 px-2.5 md:px-3 py-1.5 rounded-[6px] bg-surface-container border border-outline-variant text-on-surface text-[12px] font-medium hover:bg-surface-container-high hover:border-outline whitespace-nowrap transition-colors duration-120 cursor-pointer"
            >
              <span
                className={`w-1.5 h-1.5 rounded-full ${
                  isConfigured ? "bg-emerald-500" : "bg-amber-500"
                }`}
                aria-hidden="true"
              />
              <Bot size={14} className="text-primary" aria-hidden="true" />
              <span className="hidden sm:inline">
                {isConfigured ? `AI: ${providerMeta.shortLabel}` : "AI Settings"}
              </span>
            </button>

            <div className="md:hidden">
              <ThemeSwitch compact />
            </div>
            <div className="hidden md:block">
              <ThemeSwitch />
            </div>

            <Link
              href="/mcp-setup"
              className="hidden lg:inline-flex items-center justify-center gap-1.5 px-3 py-1.5 rounded-[6px] bg-surface-container border border-outline-variant text-on-surface text-[12px] font-medium hover:bg-surface-container-high hover:border-outline shadow-sm dark:shadow-none whitespace-nowrap transition-colors duration-120"
            >
              <Terminal size={14} className="text-primary" aria-hidden="true" />
              <span>Local MCP</span>
            </Link>
          </div>
        </div>
      </header>

      {/* Main Content */}
      <main
        className={`flex-1 w-full mx-auto ${
          isWorkspaceRoute
            ? "max-w-[1600px] px-3 md:px-5 py-4 pb-20 md:pb-6"
            : "max-w-6xl px-4 md:px-6 py-6 md:py-8 pb-24 md:pb-12"
        }`}
      >
        {children}
      </main>

      {/* Mobile Bottom Tab Bar */}
      <nav
        className="md:hidden fixed bottom-0 inset-x-0 z-30 border-t border-outline-variant bg-surface-container px-1 py-2"
        aria-label="Mobile navigation"
      >
        <div className="grid grid-cols-5 gap-1">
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
                <Icon size={17} aria-hidden="true" />
                <span className="text-[10px] font-medium whitespace-nowrap">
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