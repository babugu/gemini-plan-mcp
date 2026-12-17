import { lstatSync, realpathSync } from "node:fs";
import { basename, dirname, isAbsolute, join, posix, relative, resolve, win32 } from "node:path";

export class SecurityError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "SecurityError";
  }
}

const WIN_RESERVED_RE = /^(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])$/i;
export const TASK_SLUG_RE = /^[a-z0-9][a-z0-9_-]{0,47}$/;
const SENSITIVE_NAME_RE =
  /^(?:\.git|\.logs|\.aws|\.ssh|git~\d+|\.env(?:\..+)?|.*\.pem|.*\.key|.*\.pfx|.*\.p12|.*\.p8|.*\.jks|.*\.keystore|.*\.ovpn|.*\.db|.*\.sqlite|.*\.sqlite3|.*\.kdbx|id_rsa(?:\..*)?|id_ed25519(?:\..*)?|id_ecdsa(?:\..*)?|credentials.*\.json|secrets\..+|daemon\.local\.json|state\.json|kubeconfig(?:\..+)?|\.npmrc|\.pypirc|\.netrc)$/i;

export function validateTaskSlug(raw: string): string {
  if (typeof raw !== "string") {
    throw new SecurityError("Task slug must be a string");
  }
  const trimmed = raw.trim();
  if (!TASK_SLUG_RE.test(trimmed)) {
    throw new SecurityError(
      `Invalid task slug "${raw}". Must match ^[a-z0-9][a-z0-9_-]{0,47}$ (lowercase alphanumeric, '-' or '_', 1-48 chars).`,
    );
  }
  if (WIN_RESERVED_RE.test(trimmed)) {
    throw new SecurityError(`Task slug cannot be a Windows reserved name: ${trimmed}`);
  }
  return trimmed;
}

export function isSensitiveSegment(segment: string): boolean {
  const clean = segment.replace(/:.*$/, "").replace(/[. ]+$/, "");
  return SENSITIVE_NAME_RE.test(clean);
}

/**
 * Pure string validation before ANY filesystem call (`lstatSync`/`realpathSync`).
 * Blocks UNC paths, extended `\\?\` / `\\.\`, drive-relative paths (`E:foo`),
 * NTFS Alternate Data Streams (`:stream`), and Windows reserved device names.
 */
export function validateRawPathInput(inputPath: string): void {
  if (!inputPath || typeof inputPath !== "string" || !inputPath.trim()) {
    throw new SecurityError("Path must be a non-empty string");
  }
  if (inputPath.includes("\0")) {
    throw new SecurityError("Path contains NUL byte");
  }
  const trimmed = inputPath.trim();
  if (trimmed.startsWith("\\\\") || trimmed.startsWith("//")) {
    throw new SecurityError("UNC and extended device paths are blocked");
  }
  if (/^[A-Za-z]:(?![\\/])/.test(trimmed)) {
    throw new SecurityError("Drive-relative Windows paths are blocked");
  }
  const withoutDrive = trimmed.replace(/^[A-Za-z]:/, "");
  if (withoutDrive.includes(":")) {
    throw new SecurityError("NTFS Alternate Data Streams or invalid colons are blocked");
  }
  for (const part of withoutDrive.split(/[/\\]+/).filter(Boolean)) {
    const base = part.replace(/[. ]+$/, "").split(".")[0] ?? "";
    if (WIN_RESERVED_RE.test(base)) {
      throw new SecurityError(`Windows reserved device name blocked: ${part}`);
    }
    if (isSensitiveSegment(part)) {
      throw new SecurityError(`Access denied to sensitive path segment: ${part}`);
    }
  }
}

export function isPathInside(
  candidate: string,
  parent: string,
  platform: string = process.platform,
): boolean {
  const pathImpl = platform === "win32" ? win32 : posix;
  let normC = pathImpl.resolve(candidate);
  let normP = pathImpl.resolve(parent);
  if (platform === "win32" || platform === "darwin") {
    normC = normC.toLowerCase();
    normP = normP.toLowerCase();
  }
  if (normC === normP) return true;
  const prefix = normP.endsWith(pathImpl.sep) ? normP : `${normP}${pathImpl.sep}`;
  return normC.startsWith(prefix);
}

export function canonicalizeExistingRoot(rootInput: string): string {
  validateRawPathInput(rootInput);
  const abs = resolve(rootInput);
  const st = lstatSync(abs, { throwIfNoEntry: false });
  if (!st || !st.isDirectory() || st.isSymbolicLink()) {
    throw new SecurityError(`Workspace root must be an existing real directory: ${abs}`);
  }
  return realpathSync.native(abs);
}

export function isDeniedRelativePath(relPath: string, denyPaths?: readonly string[]): boolean {
  if (!denyPaths || denyPaths.length === 0) return false;
  const normRel = relPath.replaceAll("\\", "/").replace(/^\/+|\/+$/g, "").toLowerCase();
  if (!normRel) return false;
  for (const raw of denyPaths) {
    const normDeny = raw.replaceAll("\\", "/").replace(/^\/+|\/+$/g, "").toLowerCase();
    if (!normDeny) continue;
    if (normRel === normDeny || normRel.startsWith(`${normDeny}/`)) {
      return true;
    }
  }
  return false;
}

export function resolveSafePath(
  inputPath: string,
  canonicalRoot: string,
  options: { allowMissingLeaf?: boolean; denyPaths?: readonly string[] } = {},
): string {
  validateRawPathInput(inputPath);
  const trimmed = inputPath.trim();
  const absTarget = isAbsolute(trimmed) ? resolve(trimmed) : resolve(canonicalRoot, trimmed);

  // Pre-check string containment BEFORE any fs.lstatSync/realpathSync call.
  if (!isPathInside(absTarget, canonicalRoot)) {
    throw new SecurityError(`Access denied: "${inputPath}" resolves outside workspace root`);
  }

  let cursor = absTarget;
  const trailing: string[] = [];
  while (true) {
    const st = lstatSync(cursor, { throwIfNoEntry: false });
    if (st) {
      if (st.isSymbolicLink()) {
        const relCursor = relative(canonicalRoot, cursor).replaceAll("\\", "/");
        throw new SecurityError(`Symbolic links and junctions are blocked: ${relCursor || inputPath}`);
      }
      const real = realpathSync.native(cursor);
      if (!isPathInside(real, canonicalRoot)) {
        throw new SecurityError(`Access denied: "${inputPath}" escapes workspace root`);
      }
      const finalPath = trailing.length > 0 ? join(real, ...trailing) : real;
      for (const seg of finalPath.replace(/^[A-Za-z]:/, "").split(/[/\\]+/).filter(Boolean)) {
        if (isSensitiveSegment(seg)) {
          throw new SecurityError(`Access denied to sensitive path: ${seg}`);
        }
      }
      const rel = relative(canonicalRoot, finalPath);
      if (isDeniedRelativePath(rel, options.denyPaths)) {
        throw new SecurityError(`Access denied by workspace denyPaths policy: ${rel.replaceAll("\\", "/")}`);
      }
      return finalPath;
    }
    if (!options.allowMissingLeaf) {
      throw new SecurityError(`Path does not exist: ${inputPath}`);
    }
    const parent = dirname(cursor);
    if (parent === cursor || !isPathInside(parent, canonicalRoot)) {
      throw new SecurityError(`Access denied: no approved ancestor for ${inputPath}`);
    }
    trailing.unshift(basename(cursor));
    cursor = parent;
  }
}

type SecretReplacer = string | ((m: string, p1: string, p2?: string, p3?: string, p4?: string) => string);

const SECRET_PATTERNS: ReadonlyArray<readonly [RegExp, SecretReplacer]> = [
  [/(-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY(?: BLOCK)?-----)[\s\S]*?(-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY(?: BLOCK)?-----)/gi, "$1\n[private key hidden]\n$2"],
  [/\bsk-ant-[A-Za-z0-9_-]{24,}/g, "[Anthropic key hidden]"],
  [/\bsk-(?!ant-)(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{24,}/g, "[OpenAI key hidden]"],
  [/\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})\b/g, "[GitHub token hidden]"],
  [/\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g, "[AWS key hidden]"],
  [/\b(?:AKID[A-Za-z0-9]{20,}|LTAI[A-Za-z0-9]{16,})\b/g, "[Cloud AK hidden]"],
  [/\bAIza[0-9A-Za-z_-]{35}\b/g, "[Google API key hidden]"],
  [/\bxox[abprs]-[A-Za-z0-9-]{10,}/g, "[Slack token hidden]"],
  [/\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g, "[JWT hidden]"],
  [/\b(?:gpm|gpms|gma|gmr)_[A-Za-z0-9_-]{16,}\b/g, "[MCP token hidden]"],
  [/\b(Bearer|Basic)[ \t]+[A-Za-z0-9._~+/=-]{8,}\b/gi, "$1 [token hidden]"],
  [/\bhttps?:\/\/[^:\s/@"']+:[^@\s/"']+@/gi, "https://[credentials hidden]@"],
  [/\b(__Secure-1PSID(?:TS)?|__Secure-3PSID|SAPISID|APISID|HSID|SSID)=([^;\s"']+)/gi, "$1=[cookie hidden]"],
  [/^([ \t]*(?:Set-)?Cookie[ \t]*:[ \t]*)(.+)$/gim, "$1[cookie header hidden]"],
  [
    /([ \t]*(?:export[ \t]+)?["']?(?:[A-Za-z0-9_.-]*(?:api_?key|secret|token|password|passwd|private_?key|client_secret|access_key|auth_token|credentials?))["']?[ \t]*[:=][ \t]*)(?:"([^"\r\n]+)"|'([^'\r\n]+)'|([^\s,;\r\n#"\\'][^\s,;\r\n#]*))/gi,
    (_m: string, prefix: string, dq?: string, sq?: string, bare?: string) => {
      const val = dq ?? sq ?? bare ?? "";
      if (/^(?:\\?"?\[.*hidden\]|\$\{[^}]+\}|<[^>]+>|null|true|false|undefined)$/i.test(val)) {
        return `${prefix}${dq !== undefined ? `"${val}"` : sq !== undefined ? `'${val}'` : val}`;
      }
      return `${prefix}${dq !== undefined ? '"[value hidden]"' : sq !== undefined ? "'[value hidden]'" : "[value hidden]"}`;
    },
  ],
];

export function maskSecrets(input: string): { text: string; maskedCount: number } {
  if (!input) return { text: input, maskedCount: 0 };
  let out = input;
  let maskedCount = 0;
  for (const [regex, replacer] of SECRET_PATTERNS) {
    regex.lastIndex = 0;
    const next = typeof replacer === "string"
      ? out.replace(regex, (...args) => {
          maskedCount += 1;
          return replacer
            .replace("$1", String(args[1] ?? ""))
            .replace("$2", String(args[2] ?? ""));
        })
      : out.replace(regex, (m, p1, p2, p3, p4) => {
          const res = replacer(m, p1, p2, p3, p4);
          if (res !== m) maskedCount += 1;
          return res;
        });
    out = next;
  }
  return { text: out, maskedCount };
}
