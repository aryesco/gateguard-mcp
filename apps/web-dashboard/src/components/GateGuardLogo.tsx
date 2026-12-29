import Link from "next/link";

interface GateGuardLogoProps {
  compact?: boolean;
  showVersion?: boolean;
}

export function GateGuardLogo({ compact = false, showVersion = true }: GateGuardLogoProps) {
  return (
    <Link href="/" className="flex items-center gap-2.5 shrink-0 group focus:outline-none">
      <div
        className={`${
          compact ? "w-7 h-7" : "w-8 h-8"
        } rounded-[6px] bg-brand-icon-bg border border-brand-icon-border flex items-center justify-center text-brand-icon-fg shrink-0 backdrop-blur-md transition-colors duration-150`}
        aria-hidden="true"
      >
        <svg
          width={compact ? 19 : 22}
          height={compact ? 19 : 22}
          viewBox="0 0 24 24"
          fill="none"
          xmlns="http://www.w3.org/2000/svg"
        >
          <path
            d="M4 3H7.5V5.5H10.25V3H13.75V5.5H16.5V3H20V11.5C20 16.4 16.5 19.8 12 21.5C7.5 19.8 4 16.4 4 11.5V3Z"
            fill="currentColor"
            fillOpacity="0.14"
            stroke="currentColor"
            strokeWidth="1.75"
            strokeLinejoin="round"
          />
          <path
            d="M9.5 19.8V13.5C9.5 12.12 10.62 11 12 11C13.38 11 14.5 12.12 14.5 13.5V19.8"
            stroke="currentColor"
            strokeWidth="1.65"
            strokeLinecap="round"
          />
        </svg>
      </div>

      <div className="flex items-center gap-2">
        <div className="flex items-center gap-1.5">
          <span className="font-bold text-[15px] leading-5 tracking-[-0.1px] text-on-surface whitespace-nowrap">
            GateGuard
          </span>
          <span className="inline-flex items-center px-1.5 py-0.5 rounded-[4px] bg-brand-badge-bg border border-brand-badge-border text-brand-badge-fg font-mono text-[11px] leading-4 font-medium whitespace-nowrap">
            MCP
          </span>
        </div>

        {showVersion && (
          <span className="hidden lg:inline-flex items-center px-2 py-0.5 rounded-full bg-surface-container-high dark:bg-surface-container border border-outline-variant text-on-surface-variant font-mono text-[12px] leading-4 whitespace-nowrap">
            {"v1.0 \u2022 0-Cost"}
          </span>
        )}
      </div>
    </Link>
  );
}