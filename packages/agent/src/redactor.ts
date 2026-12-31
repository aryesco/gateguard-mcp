import { maskSecret } from "@gateguard/core";

export interface RedactionResult {
  redactedText: string;
  redactedCount: number;
  placeholders: Record<string, string>;
}

const STANDALONE_SECRET_PATTERNS: RegExp[] = [
  /-----BEGIN [A-Z0-9 ]{1,40}PRIVATE KEY-----[\s\S]{1,8000}?-----END [A-Z0-9 ]{1,40}PRIVATE KEY-----/g,
  /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
  /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,255}\b/g,
  /\bgithub_pat_[A-Za-z0-9_]{20,255}\b/g,
  /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,120}\b/g,
  /\bAIza[0-9A-Za-z\-_]{30,45}\b/g,
  /\bsk-(?:proj-|ant-)?[A-Za-z0-9\-_]{20,160}\b/g,
  /\bxox[baprs]-[0-9A-Za-z-]{10,120}\b/g,
];

const ASSIGNMENT_SECRET_PATTERN =
  /((?:api[_-]?key|secret[_-]?key|client[_-]?secret|password|passwd|access[_-]?token|auth[_-]?token|private[_-]?key|jwt[_-]?secret)\s*[:=]\s*["'`])([^"'`\r\n]{8,200})(["'`])/gi;

function isPlaceholderLike(value: string): boolean {
  const lower = value.toLowerCase().trim();
  return (
    lower.startsWith("__gg_secret_") ||
    lower.includes("example") ||
    lower.includes("placeholder") ||
    lower.includes("changeme") ||
    lower.includes("your_") ||
    lower.includes("your-") ||
    lower.includes("dummy") ||
    lower.includes("xxxx") ||
    lower.startsWith("${") ||
    lower.startsWith("<")
  );
}

/**
 * Menyamarkan secret menggunakan placeholder reversibel (__GG_SECRET_n__)
 * agar secret asli tidak pernah dikirim ke API LLM eksternal.
 */
export function redactWithPlaceholders(text: string): RedactionResult {
  const valueToToken = new Map<string, string>();
  const placeholders: Record<string, string> = {};
  let counter = 0;

  const getToken = (raw: string): string => {
    const existing = valueToToken.get(raw);
    if (existing) return existing;
    counter += 1;
    const token = `__GG_SECRET_${counter}__`;
    valueToToken.set(raw, token);
    placeholders[token] = raw;
    return token;
  };

  let redacted = text;

  for (const pattern of STANDALONE_SECRET_PATTERNS) {
    pattern.lastIndex = 0;
    redacted = redacted.replace(pattern, (match) => {
      if (isPlaceholderLike(match)) return match;
      return getToken(match);
    });
  }

  ASSIGNMENT_SECRET_PATTERN.lastIndex = 0;
  redacted = redacted.replace(
    ASSIGNMENT_SECRET_PATTERN,
    (full, prefix: string, secretVal: string, suffix: string) => {
      if (isPlaceholderLike(secretVal)) return full;
      return `${prefix}${getToken(secretVal)}${suffix}`;
    }
  );

  return {
    redactedText: redacted,
    redactedCount: counter,
    placeholders,
  };
}

export function restorePlaceholders(
  text: string,
  placeholders: Record<string, string>
): string {
  let restored = text;
  for (const [token, rawValue] of Object.entries(placeholders)) {
    if (restored.includes(token)) {
      restored = restored.split(token).join(rawValue);
    }
  }
  return restored;
}

/**
 * Menyamarkan secret satu arah (untuk analisis/triage di mana nilai asli tidak dibutuhkan lagi).
 */
export function redactSecretsForLlm(text: string): string {
  const { redactedText, placeholders } = redactWithPlaceholders(text);
  let masked = redactedText;
  for (const [token, rawValue] of Object.entries(placeholders)) {
    const replacement = rawValue.includes("PRIVATE KEY")
      ? "[REDACTED_PRIVATE_KEY]"
      : maskSecret(rawValue);
    masked = masked.split(token).join(replacement);
  }
  return masked;
}

export interface CodeSlice {
  startLine: number;
  endLine: number;
  numberedContent: string;
  rawSlice: string;
}

export function sliceCodeContext(
  content: string,
  lineStart = 1,
  lineEnd = lineStart,
  paddingLines = 20,
  maxChars = 6000
): CodeSlice {
  const lines = content.replace(/\r\n/g, "\n").split("\n");
  const safeStart = Math.max(1, lineStart - paddingLines);
  const safeEnd = Math.min(lines.length, Math.max(lineStart, lineEnd) + paddingLines);

  const rawLines: string[] = [];
  const numberedLines: string[] = [];
  let charBudget = 0;
  let actualEnd = safeStart;

  for (let i = safeStart; i <= safeEnd; i += 1) {
    const line = lines[i - 1] ?? "";
    const formatted = `${String(i).padStart(4, " ")} | ${line}`;
    if (charBudget + formatted.length + 1 > maxChars && numberedLines.length > 0) {
      break;
    }
    rawLines.push(line);
    numberedLines.push(formatted);
    charBudget += formatted.length + 1;
    actualEnd = i;
  }

  return {
    startLine: safeStart,
    endLine: actualEnd,
    numberedContent: numberedLines.join("\n"),
    rawSlice: rawLines.join("\n"),
  };
}