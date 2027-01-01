export interface WorkspaceFileEntry {
  /** Path relatif berformat POSIX (contoh: "src/app.ts") */
  path: string;
  size: number;
}

export interface WorkspaceListOptions {
  maxFiles?: number;
  maxFileSizeBytes?: number;
  ignoreDirs?: ReadonlySet<string> | readonly string[];
}

export interface WorkspaceFileChange {
  path: string;
  status: "added" | "modified" | "deleted";
  originalContent: string | null;
  currentContent: string | null;
}

export interface WorkspaceProvider {
  readonly kind: "local" | "memory";
  readonly rootLabel: string;
  listFiles(options?: WorkspaceListOptions): Promise<WorkspaceFileEntry[]>;
  readFile(relativePath: string): Promise<string>;
  writeFile(relativePath: string, content: string): Promise<void>;
  exists(relativePath: string): Promise<boolean>;
}

export const DEFAULT_IGNORED_DIRS: ReadonlySet<string> = new Set([
  ".git",
  "node_modules",
  "dist",
  "build",
  ".next",
  ".nuxt",
  "coverage",
  ".gateguard-backups",
  "target",
  ".turbo",
  ".cache",
  "__pycache__",
  ".venv",
  "venv",
]);

const textEncoder = new TextEncoder();

export function utf8ByteLength(text: string): number {
  return textEncoder.encode(text).byteLength;
}

export function normalizeWorkspacePath(rawPath: string): string {
  if (typeof rawPath !== "string" || /[\x00-\x1f\x7f]/.test(rawPath)) {
    throw new Error("Akses ditolak: path file tidak valid.");
  }

  const unified = rawPath.trim().replace(/\\/g, "/");
  if (!unified) {
    throw new Error("Akses ditolak: path file tidak boleh kosong.");
  }

  if (unified.startsWith("/") || /^[a-zA-Z]:/.test(unified)) {
    throw new Error(
      `Akses ditolak: path absolut "${rawPath}" tidak diizinkan di dalam workspace.`
    );
  }

  const rawSegments = unified.split("/");
  const cleanSegments: string[] = [];

  for (const segment of rawSegments) {
    if (segment === "" || segment === ".") {
      continue;
    }
    if (segment === "..") {
      throw new Error(
        `Akses ditolak: path traversal terdeteksi pada "${rawPath}".`
      );
    }
    cleanSegments.push(segment);
  }

  if (cleanSegments.length === 0) {
    throw new Error(`Akses ditolak: path "${rawPath}" tidak merujuk ke file yang valid.`);
  }

  return cleanSegments.join("/");
}

export function toIgnoredDirSet(
  ignoreDirs?: ReadonlySet<string> | readonly string[]
): ReadonlySet<string> {
  if (!ignoreDirs) {
    return DEFAULT_IGNORED_DIRS;
  }
  return ignoreDirs instanceof Set ? ignoreDirs : new Set(ignoreDirs);
}

export function isIgnoredDirName(
  dirName: string,
  ignoredDirs: ReadonlySet<string>
): boolean {
  return ignoredDirs.has(dirName) || ignoredDirs.has(dirName.toLowerCase());
}

export function hasIgnoredDirectory(
  normalizedPath: string,
  ignoredDirs: ReadonlySet<string>
): boolean {
  const parts = normalizedPath.split("/");
  for (let i = 0; i < parts.length - 1; i++) {
    if (isIgnoredDirName(parts[i], ignoredDirs)) {
      return true;
    }
  }
  return false;
}

export interface MemoryWorkspaceOptions {
  rootLabel?: string;
  maxFileSizeBytes?: number;
}

export class MemoryWorkspace implements WorkspaceProvider {
  readonly kind = "memory" as const;
  readonly rootLabel: string;
  private readonly maxFileSizeBytes?: number;
  private readonly files = new Map<string, string>();
  private readonly originals = new Map<string, string>();

  constructor(
    initialFiles: Record<string, string> | Iterable<[string, string]> = {},
    options: MemoryWorkspaceOptions = {}
  ) {
    this.rootLabel = options.rootLabel ?? "memory-workspace";
    this.maxFileSizeBytes = options.maxFileSizeBytes;

    const entries =
      typeof initialFiles === "object" &&
      initialFiles !== null &&
      Symbol.iterator in initialFiles
        ? (initialFiles as Iterable<[string, string]>)
        : Object.entries(initialFiles as Record<string, string>);

    for (const [rawPath, content] of entries) {
      const normalized = normalizeWorkspacePath(rawPath);
      this.assertSizeLimit(normalized, content);
      this.files.set(normalized, content);
      this.originals.set(normalized, content);
    }
  }

  private assertSizeLimit(normalizedPath: string, content: string): void {
    if (
      this.maxFileSizeBytes !== undefined &&
      utf8ByteLength(content) > this.maxFileSizeBytes
    ) {
      throw new Error(
        `Ukuran file "${normalizedPath}" melebihi batas maksimum (${this.maxFileSizeBytes} byte).`
      );
    }
  }

  async listFiles(options: WorkspaceListOptions = {}): Promise<WorkspaceFileEntry[]> {
    const ignoredDirs = toIgnoredDirSet(options.ignoreDirs);
    const maxFiles = options.maxFiles ?? Number.POSITIVE_INFINITY;
    const maxFileSizeBytes = options.maxFileSizeBytes ?? Number.POSITIVE_INFINITY;

    const sortedPaths = Array.from(this.files.keys()).sort((a, b) =>
      a.localeCompare(b)
    );

    const results: WorkspaceFileEntry[] = [];
    for (const filePath of sortedPaths) {
      if (results.length >= maxFiles) {
        break;
      }
      if (hasIgnoredDirectory(filePath, ignoredDirs)) {
        continue;
      }
      const content = this.files.get(filePath) ?? "";
      const size = utf8ByteLength(content);
      if (size > maxFileSizeBytes) {
        continue;
      }
      results.push({ path: filePath, size });
    }

    return results;
  }

  async readFile(relativePath: string): Promise<string> {
    const normalized = normalizeWorkspacePath(relativePath);
    const content = this.files.get(normalized);
    if (content === undefined) {
      throw new Error(`File tidak ditemukan di workspace: "${normalized}".`);
    }
    return content;
  }

  async writeFile(relativePath: string, content: string): Promise<void> {
    const normalized = normalizeWorkspacePath(relativePath);
    this.assertSizeLimit(normalized, content);
    this.files.set(normalized, content);
  }

  async deleteFile(relativePath: string): Promise<boolean> {
    const normalized = normalizeWorkspacePath(relativePath);
    return this.files.delete(normalized);
  }

  async exists(relativePath: string): Promise<boolean> {
    try {
      const normalized = normalizeWorkspacePath(relativePath);
      return this.files.has(normalized);
    } catch {
      return false;
    }
  }

  toRecord(): Record<string, string> {
    return Object.fromEntries(this.files.entries());
  }

  getChangedFiles(): WorkspaceFileChange[] {
    const allPaths = new Set<string>([
      ...this.originals.keys(),
      ...this.files.keys(),
    ]);
    const changes: WorkspaceFileChange[] = [];

    for (const filePath of Array.from(allPaths).sort((a, b) => a.localeCompare(b))) {
      const orig = this.originals.get(filePath);
      const curr = this.files.get(filePath);

      if (orig === undefined && curr !== undefined) {
        changes.push({
          path: filePath,
          status: "added",
          originalContent: null,
          currentContent: curr,
        });
      } else if (orig !== undefined && curr === undefined) {
        changes.push({
          path: filePath,
          status: "deleted",
          originalContent: orig,
          currentContent: null,
        });
      } else if (orig !== undefined && curr !== undefined && orig !== curr) {
        changes.push({
          path: filePath,
          status: "modified",
          originalContent: orig,
          currentContent: curr,
        });
      }
    }

    return changes;
  }
}
