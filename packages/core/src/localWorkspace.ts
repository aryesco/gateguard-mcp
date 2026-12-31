import fs from "node:fs/promises";
import path from "node:path";
import { assertWithinWorkspace } from "./guards.js";
import {
  normalizeWorkspacePath,
  toIgnoredDirSet,
  type WorkspaceFileEntry,
  type WorkspaceListOptions,
  type WorkspaceProvider,
} from "./workspace.js";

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
          if (ignoredDirs.has(entry.name)) {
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
          const stat = await fs.stat(safePath);
          if (stat.size > maxFileSizeBytes) {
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
    const absPath = this.resolveAbsolutePath(relativePath);
    return fs.readFile(absPath, "utf8");
  }

  async writeFile(relativePath: string, content: string): Promise<void> {
    const absPath = this.resolveAbsolutePath(relativePath);
    await fs.mkdir(path.dirname(absPath), { recursive: true });
    await fs.writeFile(absPath, content, "utf8");
  }

  async exists(relativePath: string): Promise<boolean> {
    try {
      const absPath = this.resolveAbsolutePath(relativePath);
      await fs.access(absPath);
      return true;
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