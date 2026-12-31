import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { LocalFsWorkspace, resolveWorkspace } from "../src/localWorkspace.js";
import { MemoryWorkspace, normalizeWorkspacePath } from "../src/workspace.js";

const tempDirs: string[] = [];

afterEach(async () => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) {
      await fs.rm(dir, { recursive: true, force: true });
    }
  }
});

describe("normalizeWorkspacePath", () => {
  it("menormalisasi slash Windows dan prefix ./ menjadi path POSIX", () => {
    expect(normalizeWorkspacePath(".\\src\\app\\page.tsx")).toBe("src/app/page.tsx");
    expect(normalizeWorkspacePath("./package.json")).toBe("package.json");
  });

  it("menolak path traversal, path absolut, drive letter, dan null byte", () => {
    expect(() => normalizeWorkspacePath("../secret.env")).toThrow();
    expect(() => normalizeWorkspacePath("src/../../etc/passwd")).toThrow();
    expect(() => normalizeWorkspacePath("/etc/passwd")).toThrow();
    expect(() => normalizeWorkspacePath("C:\\Windows\\System32\\cmd.exe")).toThrow();
    expect(() => normalizeWorkspacePath("src/app.ts\0.txt")).toThrow();
  });
});

describe("MemoryWorkspace", () => {
  it("membaca, memfilter direktori bawaan, dan melacak perubahan file", async () => {
    const ws = new MemoryWorkspace(
      {
        "src/index.ts": "export const x = 1;\n",
        "node_modules/pkg/index.js": "module.exports = 1;\n",
        ".git/config": "[core]\n",
      },
      { rootLabel: "demo-repo" }
    );

    const listed = await ws.listFiles();
    expect(listed.map((f) => f.path)).toEqual(["src/index.ts"]);
    expect(await ws.readFile("src/index.ts")).toContain("export const x = 1;");

    await ws.writeFile("src/index.ts", "export const x = 2;\n");
    await ws.writeFile("src/new.ts", "export const y = 3;\n");
    await ws.deleteFile(".git/config");

    const changes = ws.getChangedFiles();
    expect(changes.map((c) => `${c.status}:${c.path}`)).toEqual([
      "deleted:.git/config",
      "modified:src/index.ts",
      "added:src/new.ts",
    ]);
  });

  it("menghormati batas maxFileSizeBytes dan maxFiles", async () => {
    const ws = new MemoryWorkspace({
      "a.ts": "12345",
      "b.ts": "1234567890",
      "c.ts": "123",
    });

    const filtered = await ws.listFiles({ maxFileSizeBytes: 5, maxFiles: 1 });
    expect(filtered.map((f) => f.path)).toEqual(["a.ts"]);
  });
});

describe("LocalFsWorkspace", () => {
  it("memindai file lokal, mengabaikan node_modules, dan memblokir traversal", async () => {
    const root = await fs.mkdtemp(path.join(os.tmpdir(), "gateguard-ws-"));
    tempDirs.push(root);

    await fs.mkdir(path.join(root, "src"), { recursive: true });
    await fs.mkdir(path.join(root, "node_modules", "dep"), { recursive: true });
    await fs.writeFile(path.join(root, "src", "app.ts"), "const ok = true;\n", "utf8");
    await fs.writeFile(
      path.join(root, "node_modules", "dep", "index.js"),
      "module.exports = {};\n",
      "utf8"
    );

    const ws = resolveWorkspace(root);
    expect(ws).toBeInstanceOf(LocalFsWorkspace);

    const files = await ws.listFiles();
    expect(files.map((f) => f.path)).toEqual(["src/app.ts"]);
    expect(await ws.exists("src/app.ts")).toBe(true);
    expect(await ws.readFile("src/app.ts")).toBe("const ok = true;\n");

    await ws.writeFile("src/patched.ts", "const safe = true;\n");
    expect(await ws.readFile("src/patched.ts")).toBe("const safe = true;\n");

    await expect(ws.readFile("../outside.txt")).rejects.toThrow();
  });
});