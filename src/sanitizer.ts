export interface SanitizerConfig {
  /** Quoted strings / base64 blobs longer than this are redacted. @default 300 */
  maxStringLength: number;
  /** Detect and redact JWT tokens (eyJ…). @default true */
  enableJwtDetection: boolean;
  /** Detect and redact bcrypt hashes ($2a$/$2b$/$2y$). @default true */
  enableBcryptDetection: boolean;
  /** Detect and redact base64 blobs longer than `maxStringLength`. @default true */
  enableBase64Detection: boolean;
  /** Detect and redact common secret tokens (API keys, GitHub/GitLab tokens, AWS keys, etc.). @default true */
  enableSecretDetection: boolean;
  /** Detect and redact passwords in key/value pairs and connection strings. @default true */
  enablePasswordDetection: boolean;
  /** Emit debug logs for plugin lifecycle and message sanitization. @default false */
  debug: boolean;
  /** File path for JSONL debug logs when debug is enabled. */
  debugLogFile: string;
}

export const DEFAULT_CONFIG: SanitizerConfig = {
  maxStringLength: 300,
  enableJwtDetection: true,
  enableBcryptDetection: true,
  enableBase64Detection: true,
  enableSecretDetection: true,
  enablePasswordDetection: true,
  debug: false,
  debugLogFile: '~/.local/share/opencode/opencode-log-sanitizer.debug.log',
};

export interface SanitizeResult {
  text: string;
  redactionCount: number;
  redactions: {
    jwt: number;
    bcrypt: number;
    base64: number;
    longString: number;
    secret: number;
    password: number;
  };
}

export function resolveConfig(config?: Partial<SanitizerConfig>): SanitizerConfig {
  if (!config) return DEFAULT_CONFIG;
  return { ...DEFAULT_CONFIG, ...config };
}

// JWT: three dot-separated base64url segments starting with `eyJ`.
// Word boundaries prevent re-matching already-redacted placeholders.
const JWT_PATTERN = /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g;

// bcrypt: fixed 60-char format, no variable quantifiers.
const BCRYPT_PATTERN = /\$2[aby]\$\d{2}\$[A-Za-z0-9./]{53}/g;

// Common secret tokens (API keys, access tokens, etc.). Matches well-known
// prefixes so short secrets are redacted even when they fall under
// maxStringLength. Conservative: only matches recognized prefixes to avoid
// false positives on ordinary identifiers.
const SECRET_PATTERN =
  /\b(?:sk-(?:proj-|ant-|live-|test-|or-)?[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{36,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|xox[baprs]-[0-9A-Za-z-]{10,}|sk_(?:live|test)_[A-Za-z0-9]{16,}|pk_(?:live|test)_[A-Za-z0-9]{16,}|rk_(?:live|test)_[A-Za-z0-9]{16,}|glpat-[A-Za-z0-9_-]{20,}|npm_[A-Za-z0-9]{36,})\b/g;

// Base64 at the default 300-char threshold. Lookahead requires at least one `+` or `/`
// to distinguish real base64 from hex strings, UUIDs, and long alphanumeric identifiers.
const BASE64_PATTERN_300 = /(?=[A-Za-z0-9+/]*[+/])[A-Za-z0-9+/]{300,}={0,2}/g;

function getBase64Pattern(minLength: number): RegExp {
  if (minLength === 300) return BASE64_PATTERN_300;
  return new RegExp(`(?=[A-Za-z0-9+/]*[+/])[A-Za-z0-9+/]{${minLength},}={0,2}`, 'g');
}

const NO_REDACT_OPEN = '<no-redact>';
const NO_REDACT_PATTERN = /<no-redact>([\s\S]*?)<\/no-redact>/g;

interface NoRedactBlock {
  placeholder: string;
  content: string;
}

export function extractNoRedactBlocks(text: string): { text: string; blocks: NoRedactBlock[] } {
  const blocks: NoRedactBlock[] = [];
  const result = text.replace(NO_REDACT_PATTERN, (match) => {
    const placeholder = `__NR${blocks.length}__`;
    blocks.push({ placeholder, content: match });
    return placeholder;
  });
  return { text: result, blocks };
}

export function restoreNoRedactBlocks(text: string, blocks: NoRedactBlock[]): string {
  if (blocks.length === 0) return text;
  const map: Record<string, string> = {};
  for (const b of blocks) map[b.placeholder] = b.content;
  return text.replace(/__NR\d+__/g, (ph) => map[ph] ?? ph);
}

export function redactJwt(text: string): { text: string; count: number } {
  let count = 0;
  JWT_PATTERN.lastIndex = 0;
  const result = text.replace(JWT_PATTERN, () => {
    count++;
    return '[redacted:jwt]';
  });
  return { text: result, count };
}

export function redactBcrypt(text: string): { text: string; count: number } {
  let count = 0;
  BCRYPT_PATTERN.lastIndex = 0;
  const result = text.replace(BCRYPT_PATTERN, () => {
    count++;
    return '[redacted:bcrypt]';
  });
  return { text: result, count };
}

export function redactSecrets(text: string): { text: string; count: number } {
  let count = 0;
  SECRET_PATTERN.lastIndex = 0;
  const result = text.replace(SECRET_PATTERN, () => {
    count++;
    return '[redacted:secret]';
  });
  return { text: result, count };
}

const PASSWORD_KV_PATTERN =
  /\b(password|passwd|pwd)(["']?\s*[:=]\s*)("(?:[^"]*)"|'(?:[^']*)'|[^\s,;]+)/gi;
// Password segment excludes `/` so `http://host:3000/path/@me` is not treated as credentials.
const CONN_STR_PATTERN = /(\/\/[^:/\s]+):([^@\s/]+)@/g;

export function redactPasswords(text: string): { text: string; count: number } {
  let count = 0;
  let result = text.replace(PASSWORD_KV_PATTERN, (_m, key, delim) => {
    count++;
    return `${key}${delim}[redacted:password]`;
  });
  result = result.replace(CONN_STR_PATTERN, (_m, prefix) => {
    count++;
    return `${prefix}:[redacted:password]@`;
  });
  return { text: result, count };
}

export function redactBase64(text: string, minLength: number): { text: string; count: number } {
  const pattern = getBase64Pattern(minLength);
  pattern.lastIndex = 0;
  let count = 0;
  const result = text.replace(pattern, (match) => {
    count++;
    return `[redacted:base64:${match.length}chars]`;
  });
  return { text: result, count };
}

/**
 * Redacts single/double-quoted string literals whose content exceeds `maxLength`.
 *
 * Linear O(n) scan — no regex, no catastrophic backtracking.
 * Escape sequences count as 1 logical character towards `contentLength`.
 * Unterminated strings are left as-is.
 */
export function redactLongStrings(
  text: string,
  maxLength: number
): { text: string; count: number } {
  const parts: string[] = [];
  let i = 0;
  let segStart = 0;
  let count = 0;
  const len = text.length;

  while (i < len) {
    const ch = text[i];

    if (ch !== '"' && ch !== "'") {
      i++;
      continue;
    }

    if (ch === "'" && i > 0 && /[A-Za-z0-9]/.test(text[i - 1])) {
      i++;
      continue;
    }

    const openQuote = ch;
    let j = i + 1;
    let contentLength = 0;
    let closed = false;

    while (j < len) {
      const c = text[j];
      if (c === '\\') {
        j += 2;
        contentLength++;
        continue;
      }
      if (c === openQuote) {
        closed = true;
        j++;
        break;
      }
      contentLength++;
      j++;
    }

    if (!closed) {
      i++;
      continue;
    }

    const attributePrefix = text.slice(Math.max(0, i - 16), i);
    const isHtmlClassAttribute = /(?:class|className)\s*=\s*$/u.test(attributePrefix);

    if (contentLength > maxLength && !isHtmlClassAttribute) {
      parts.push(text.slice(segStart, i));
      parts.push('"redacted"');
      count++;
      i = j;
      segStart = j;
    } else {
      i = j;
    }
  }

  if (segStart < len) parts.push(text.slice(segStart));

  return { text: parts.join(''), count };
}

/**
 * Internal pipeline — takes a pre-resolved config to avoid per-call resolution.
 * Use this on the hot path (plugin hook). For ad-hoc use, call `sanitize()`.
 */
export function _sanitize(text: string, cfg: SanitizerConfig): SanitizeResult {
  if (!text) {
    return {
      text,
      redactionCount: 0,
      redactions: { jwt: 0, bcrypt: 0, base64: 0, longString: 0, secret: 0, password: 0 },
    };
  }

  let totalRedactions = 0;
  const redactions = { jwt: 0, bcrypt: 0, base64: 0, longString: 0, secret: 0, password: 0 };
  const hasNoRedact = text.includes(NO_REDACT_OPEN);
  let current = text;
  let blocks: NoRedactBlock[] = [];

  if (hasNoRedact) {
    const extracted = extractNoRedactBlocks(text);
    current = extracted.text;
    blocks = extracted.blocks;
  }

  if (cfg.enableJwtDetection && current.includes('eyJ')) {
    const { text: t, count } = redactJwt(current);
    current = t;
    totalRedactions += count;
    redactions.jwt += count;
  }

  if (cfg.enableBcryptDetection && current.includes('$2')) {
    const { text: t, count } = redactBcrypt(current);
    current = t;
    totalRedactions += count;
    redactions.bcrypt += count;
  }

  if (cfg.enableSecretDetection) {
    const { text: t, count } = redactSecrets(current);
    current = t;
    totalRedactions += count;
    redactions.secret += count;
  }

  if (cfg.enablePasswordDetection) {
    const { text: t, count } = redactPasswords(current);
    current = t;
    totalRedactions += count;
    redactions.password += count;
  }

  if (cfg.enableBase64Detection && (current.includes('+') || current.includes('/'))) {
    const { text: t, count } = redactBase64(current, cfg.maxStringLength);
    current = t;
    totalRedactions += count;
    redactions.base64 += count;
  }

  const { text: t5, count: c5 } = redactLongStrings(current, cfg.maxStringLength);
  current = t5;
  totalRedactions += c5;
  redactions.longString += c5;

  if (hasNoRedact) {
    current = restoreNoRedactBlocks(current, blocks);
  }

  return { text: current, redactionCount: totalRedactions, redactions };
}

/** Sanitize `text` with an optional partial config. Resolves config on each call. */
export function sanitize(
  text: string,
  config?: Partial<SanitizerConfig> | SanitizerConfig
): SanitizeResult {
  return _sanitize(text, resolveConfig(config));
}
