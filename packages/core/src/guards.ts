import fs from "node:fs";
import path from "node:path";

const MAX_SYMLINK_HOPS = 16;

export function maskSecret(rawValue: string): string {
  const trimmed = rawValue.trim();
  if (trimmed.length <= 12) {
    return "****";
  }
  if (trimmed.length <= 15) {
    return `${trimmed.slice(0, 2)}****${trimmed.slice(-2)}`;
  }
  return `${trimmed.slice(0, 4)}****${trimmed.slice(-4)}`;
}

function isPathInside(rootDir: string, targetPath: string): boolean {
  const relative = path.relative(rootDir, targetPath);
  if (relative === "") {
    return true;
  }
  if (relative === ".." || relative.startsWith(`..${path.sep}`) || path.isAbsolute(relative)) {
    return false;
  }
  return true;
}

function resolveRealOrDeepest(targetPath: string, depth = 0): string | null {
  if (depth > MAX_SYMLINK_HOPS) {
    return null;
  }

  const suffix: string[] = [];
  let current = targetPath;

  while (true) {
    try {
      const real = fs.realpathSync(current);
      return suffix.length > 0 ? path.join(real, ...suffix.reverse()) : real;
    } catch (err) {
      const code = (err as NodeJS.ErrnoException | undefined)?.code;
      if (code !== "ENOENT") {
        throw err;
      }

      // Tangkap dangling symlink & telusuri rantai symlink hingga batas hop aman
      try {
        const stat = fs.lstatSync(current);
        if (stat.isSymbolicLink()) {
          const linkTarget = fs.readlinkSync(current);
          let linkBase = path.dirname(current);
          try {
            linkBase = fs.realpathSync(linkBase);
          } catch {
            // Gunakan linkBase leksikal jika parent belum ada
          }
          const resolvedLink = path.resolve(linkBase, linkTarget);
          const nextPath =
            suffix.length > 0 ? path.join(resolvedLink, ...suffix.reverse()) : resolvedLink;
          return resolveRealOrDeepest(nextPath, depth + 1);
        }
      } catch {
        // Path memang belum ada di disk
      }

      const parent = path.dirname(current);
      if (parent === current) {
        return null;
      }
      suffix.push(path.basename(current));
      current = parent;
    }
  }
}

export function assertWithinWorkspace(projectRoot: string, targetPath: string): string {
  if (
    typeof projectRoot !== "string" ||
    typeof targetPath !== "string" ||
    projectRoot.includes("\0") ||
    targetPath.includes("\0")
  ) {
    throw new Error("Akses ditolak: path mengandung karakter tidak valid.");
  }

  const resolvedRoot = path.resolve(projectRoot);
  const resolvedTarget = path.resolve(resolvedRoot, targetPath);

  if (!isPathInside(resolvedRoot, resolvedTarget)) {
    throw new Error(
      `Akses ditolak: path "${targetPath}" berada di luar workspace yang diizinkan ("${resolvedRoot}").`
    );
  }

  let realRoot: string | null = null;
  try {
    realRoot = fs.realpathSync(resolvedRoot);
  } catch {
    realRoot = null;
  }

  if (realRoot) {
    const realTarget = resolveRealOrDeepest(resolvedTarget);
    if (!realTarget || !isPathInside(realRoot, realTarget)) {
      throw new Error(
        `Akses ditolak: path "${targetPath}" (atau symlink-nya) mengarah ke luar workspace yang diizinkan ("${resolvedRoot}").`
      );
    }
  }

  return resolvedTarget;
}
