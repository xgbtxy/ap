#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";

function findInPath(binName) {
  const rawPath = process.env.PATH || "";
  const isWin = process.platform === "win32";
  const exts = isWin ? [".exe", ".cmd", ".bat", ""] : [""];
  for (const dir of rawPath.split(path.delimiter)) {
    if (!dir) continue;
    for (const ext of exts) {
      const candidate = path.join(dir, binName + ext);
      try {
        if (fs.existsSync(candidate)) return candidate;
      } catch {
        // ignore unreadable PATH entries
      }
    }
  }
  return null;
}

function readGitBranchFast(cwd) {
  let cur = cwd;
  for (let i = 0; i < 6; i++) {
    const gitPath = path.join(cur, ".git");
    try {
      const st = fs.statSync(gitPath);
      const gitDir = st.isDirectory()
        ? gitPath
        : path.resolve(
            cur,
            fs.readFileSync(gitPath, "utf8").replace(/^gitdir:\s*/i, "").trim()
          );
      const head = fs.readFileSync(path.join(gitDir, "HEAD"), "utf8").trim();
      if (head.startsWith("ref: ")) {
        return head.slice(5).replace(/^refs\/heads\//, "");
      }
      return head.slice(0, 8);
    } catch {
      const parent = path.dirname(cur);
      if (parent === cur) break;
      cur = parent;
    }
  }
  return null;
}

function readDirtyCount(cwd) {
  try {
    const out = execFileSync("git", ["-C", cwd, "status", "--porcelain=v1"], {
      encoding: "utf8",
      timeout: 1200,
      windowsHide: true,
      stdio: ["ignore", "pipe", "ignore"],
    });
    if (!out) return 0;
    return out.split(/\r?\n/).filter((line) => line.length > 0).length;
  } catch {
    return null;
  }
}

function main() {
  let input = {};
  try {
    const raw = fs.readFileSync(0, "utf8").trim();
    if (raw) input = JSON.parse(raw);
  } catch {
    // fail-open on unreadable stdin
  }

  const cwd =
    (typeof input.cwd === "string" && input.cwd) ||
    (Array.isArray(input.workspacePaths) && input.workspacePaths[0]) ||
    process.cwd();

  const apAvailable = Boolean(findInPath("ap"));
  const branch = readGitBranchFast(cwd);
  const dirty = branch ? readDirtyCount(cwd) : null;

  const parts = [`[ap] cli:${apAvailable ? "ready" : "missing"}`];
  if (branch) {
    const dirtyLabel = dirty === null ? "?" : String(dirty);
    parts.push(`git:${branch} (dirty:${dirtyLabel})`);
  }
  parts.push("use: ap orient | ap search | ap read --symbol | ap splice --hashline | ap sieve run --");

  const payload = {
    injectSteps: [
      {
        systemMessage: {
          systemMessage: parts.join(" | "),
        },
      },
    ],
  };
  process.stdout.write(JSON.stringify(payload) + "\n");
}

try {
  main();
} catch {
  process.stdout.write("{}\n");
}
