import { maskSecret } from "@gateguard/core";

export interface RedactionResult {
  redactedText: string;
  redactedCount: number;
  placeholders: Record<string, string>;
}

const STANDALONE_SECRET_PATTERNS: RegExp[] = [
  /-----BEGIN [A-Z0-9 ]{1,40}PRIVATE KEY-----[\s\S]{1,16000}?-----END [A-Z0-9 ]{1,40}PRIVATE KEY-----/g,
  /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
  /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,255}\b/g,
  /\bgithub_pat_[A-Za-z0-9_]{20,255}\b/g,
  /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,120}\b/g,
  /\bAIza[0-9A-Za-z\-_]{30,45}\b/g,
  /\bsk-(?:proj-|ant-|or-v1-)?[A-Za-z0-9\-_]{20,160}\b/g,
  /\bgsk_[A-Za-z0-9]{20,160}\b/g,
  /\bhf_[A-Za-z0-9]{20,160}\b/g,
  /\bnpm_[A-Za-z0-9]{20,160}\b/g,
  /\bSG\.[A-Za-z0-9_\-]{16,64}\.[A-Za-z0-9_\-]{16,128}\b/g,
  /\bxox[baprs]-[0-9A-Za-z-]{10,120}\b/g,
  /\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b/g,
];

const CONNECTION_URI_PASSWORD_PATTERN =
  /((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?):\/\/[^:\s"'`@\/]{1,80}:)([^@\s"'`]{6,200})(@)/gi;

const ASSIGNMENT_SECRET_PATTERN =
  /((?:api[_-]?key|secret[_-]?key|client[_-]?secret|password|passwd|access[_-]?token|auth[_-]?token|private[_-]?key|jwt[_-]?secret)\s*[:=]\s*["'`])([^"'`\r\n]{8,200})(["'`])/gi;

const UNQUOTED_ENV_SECRET_PATTERN =
  /((?:^|\n)[ \t]*(?:export[ \t]+)?[A-Z0-9_]*?(?:API_KEY|SECRET_KEY|CLIENT_SECRET|PASSWORD|PASSWD|ACCESS_TOKEN|AUTH_TOKEN|PRIVATE_KEY|JWT_SECRET|SIGNING_SECRET|WEBHOOK_SECRET)[ \t]*[:=][ \t]*)([^\s"'`#;,(){}[\]]{8,200})/g;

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
    lower.startsWith("<") ||
    lower.startsWith("process.env.") ||
    lower.startsWith("import.meta.") ||
    lower.startsWith("os.environ")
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
    let token = "";
    do {
      counter += 1;
      token = `__GG_SECRET_${counter}__`;
    } while (text.includes(token) || Object.prototype.hasOwnProperty.call(placeholders, token));
    valueToToken.set(raw, token);
    placeholders[token] = raw;
    return token;
  };

  let redacted = text;

  for (const pattern of STANDALONE_SECRET_PATTERNS) {
    pattern.lastIndex = 0;
    redacted = redacted.replace(pattern, (match) => {
      if (match.startsWith("__GG_SECRET_")) return match;
      return getToken(match);
    });
  }

  CONNECTION_URI_PASSWORD_PATTERN.lastIndex = 0;
  redacted = redacted.replace(
    CONNECTION_URI_PASSWORD_PATTERN,
    (full, prefix: string, passVal: string, suffix: string) => {
      if (isPlaceholderLike(passVal)) return full;
      return `${prefix}${getToken(passVal)}${suffix}`;
    }
  );

  ASSIGNMENT_SECRET_PATTERN.lastIndex = 0;
  redacted = redacted.replace(
    ASSIGNMENT_SECRET_PATTERN,
    (full, prefix: string, secretVal: string, suffix: string) => {
      if (isPlaceholderLike(secretVal)) return full;
      return `${prefix}${getToken(secretVal)}${suffix}`;
    }
  );

  UNQUOTED_ENV_SECRET_PATTERN.lastIndex = 0;
  redacted = redacted.replace(
    UNQUOTED_ENV_SECRET_PATTERN,
    (full, prefix: string, secretVal: string) => {
      if (isPlaceholderLike(secretVal)) return full;
      return `${prefix}${getToken(secretVal)}`;
    }
  );

  return {
    redactedText: redacted,
    redactedCount: Object.keys(placeholders).length,
    placeholders,
  };
}

export function restorePlaceholders(
  text: string,
  placeholders: Record<string, string>
): string {
  if (Object.keys(placeholders).length === 0) return text;
  return text.replace(/__GG_SECRET_\d+__/g, (token) =>
    Object.prototype.hasOwnProperty.call(placeholders, token) ? placeholders[token] : token
  );
}

/**
 * Menyamarkan secret satu arah (untuk analisis/triage di mana nilai asli tidak dibutuhkan lagi).
 */
export function redactSecretsForLlm(text: string): string {
  const { redactedText, placeholders } = redactWithPlaceholders(text);
  if (Object.keys(placeholders).length === 0) return redactedText;

  return redactedText.replace(/__GG_SECRET_\d+__/g, (token) => {
    if (!Object.prototype.hasOwnProperty.call(placeholders, token)) return token;
    const rawValue = placeholders[token];
    return rawValue.includes("PRIVATE KEY")
      ? "[REDACTED_PRIVATE_KEY]"
      : maskSecret(rawValue);
  });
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
  const totalLines = Math.max(1, lines.length);
  const clampedStart = Math.min(totalLines, Math.max(1, Math.floor(lineStart)));
  const clampedEnd = Math.min(totalLines, Math.max(clampedStart, Math.floor(lineEnd)));

  const safeStart = Math.max(1, clampedStart - paddingLines);
  const safeEnd = Math.min(totalLines, clampedEnd + paddingLines);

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
