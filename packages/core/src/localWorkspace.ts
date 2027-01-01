import fs from "node:fs/promises";
import path from "node:path";
import { assertWithinWorkspace } from "./guards.js";
import {
  isIgnoredDirName,
  normalizeWorkspacePath,
  toIgnoredDirSet,
  type WorkspaceFileEntry,
  type WorkspaceListOptions,
  type WorkspaceProvider,
} from "./workspace.js";

const PROTECTED_WRITE_SEGMENTS = new Set([".git", ".gateguard-backups"]);

function assertNotProtectedWritePath(normalizedPath: string): void {
  const parts = normalizedPath.split("/");
  if (parts.some((segment) => PROTECTED_WRITE_SEGMENTS.has(segment.toLowerCase()))) {
    throw new Error(
      `Akses ditolak: penulisan ke direktori internal "${normalizedPath}" tidak diizinkan.`
    );
  }
}

async function assertNoSymlinkSegments(rootPath: string, normalizedRelPath: string): Promise<void> {
  const segments = normalizedRelPath.split("/");
  let current = rootPath;
  for (const seg of segments) {
    current = path.join(current, seg);
    try {
      const lst = await fs.lstat(current);
      if (lst.isSymbolicLink()) {
        throw new Error(
          `Akses ditolak: symbolic link terdeteksi pada "${normalizedRelPath}".`
        );
      }
    } catch (err) {
      const code = (err as NodeJS.ErrnoException | undefined)?.code;
      if (code === "ENOENT") {
        // Sisa segmen belum ada di disk; aman untuk berhenti memeriksa
        break;
      }
      throw err;
    }
  }
}

export class LocalFsWorkspace implements WorkspaceProvider {
  readonly kind = "local" as const;
  readonly rootPath: string;
  readonly rootLabel: string;

  constructor(projectRoot: string) {
    this.rootPath = path.resolve(projectRoot);
    this.rootLabel = path.basename(this.rootPath) || this.rootPath;
  }

  resolveAbsolutePath(relativePath: string): string {
    const normalized = normalizeWorkspacePath(relativePath);
    return assertWithinWorkspace(this.rootPath, normalized);
  }

  async listFiles(options: WorkspaceListOptions = {}): Promise<WorkspaceFileEntry[]> {
    const ignoredDirs = toIgnoredDirSet(options.ignoreDirs);
    const maxFiles = options.maxFiles ?? Number.POSITIVE_INFINITY;
    const maxFileSizeBytes = options.maxFileSizeBytes ?? Number.POSITIVE_INFINITY;
    const results: WorkspaceFileEntry[] = [];

    const walk = async (currentDir: string): Promise<void> => {
      if (results.length >= maxFiles) {
        return;
      }

      let entries;
      try {
        entries = await fs.readdir(currentDir, { withFileTypes: true });
      } catch {
        return;
      }

      entries.sort((a, b) => a.name.localeCompare(b.name));

      for (const entry of entries) {
        if (results.length >= maxFiles) {
          break;
        }
        if (entry.isSymbolicLink()) {
          continue;
        }

        const fullPath = path.join(currentDir, entry.name);

        if (entry.isDirectory()) {
          if (isIgnoredDirName(entry.name, ignoredDirs)) {
            continue;
          }
          try {
            assertWithinWorkspace(this.rootPath, fullPath);
          } catch {
            continue;
          }
          await walk(fullPath);
          continue;
        }

        if (!entry.isFile()) {
          continue;
        }

        try {
          const safePath = assertWithinWorkspace(this.rootPath, fullPath);
          const stat = await fs.lstat(safePath);
          if (stat.isSymbolicLink() || !stat.isFile() || stat.size > maxFileSizeBytes) {
            continue;
          }
          const relPosix = path
            .relative(this.rootPath, safePath)
            .split(path.sep)
            .join("/");
          results.push({ path: relPosix, size: stat.size });
        } catch {
          // Lewati file yang tidak bisa diakses atau melanggar batas workspace
        }
      }
    };

    await walk(this.rootPath);
    return results;
  }

  async readFile(relativePath: string): Promise<string> {
    const normalized = normalizeWorkspacePath(relativePath);
    const absPath = assertWithinWorkspace(this.rootPath, normalized);
    await assertNoSymlinkSegments(this.rootPath, normalized);
    const stat = await fs.lstat(absPath);
    if (!stat.isFile()) {
      throw new Error(`Akses ditolak: "${normalized}" bukan file reguler.`);
    }
    return fs.readFile(absPath, "utf8");
  }

  async writeFile(relativePath: string, content: string): Promise<void> {
    const normalized = normalizeWorkspacePath(relativePath);
    assertNotProtectedWritePath(normalized);
    const absPath = assertWithinWorkspace(this.rootPath, normalized);
    await assertNoSymlinkSegments(this.rootPath, normalized);
    await fs.mkdir(path.dirname(absPath), { recursive: true });
    await assertNoSymlinkSegments(this.rootPath, normalized);
    await fs.writeFile(absPath, content, "utf8");
  }

  async exists(relativePath: string): Promise<boolean> {
    try {
      const normalized = normalizeWorkspacePath(relativePath);
      const absPath = assertWithinWorkspace(this.rootPath, normalized);
      await assertNoSymlinkSegments(this.rootPath, normalized);
      const stat = await fs.lstat(absPath);
      return stat.isFile() || stat.isDirectory();
    } catch {
      return false;
    }
  }
}

export function resolveWorkspace(
  input: string | WorkspaceProvider
): WorkspaceProvider {
  return typeof input === "string" ? new LocalFsWorkspace(input) : input;
}
