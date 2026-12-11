#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";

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

function readStdin(firstByteMs = 600, idleMs = 400, maxWaitMs = 2000) {
  if (process.stdin.isTTY) {
    return Promise.resolve("");
  }
  return new Promise((resolve) => {
    let data = "";
    let settled = false;
    let idleTimer = null;
    const done = () => {
      if (settled) return;
      settled = true;
      clearTimeout(firstByteTimer);
      clearTimeout(maxTimer);
      if (idleTimer) clearTimeout(idleTimer);
      process.stdin.off("data", onData);
      process.stdin.off("end", done);
      process.stdin.off("error", done);
      try {
        process.stdin.pause();
        process.stdin.unref?.();
      } catch {}
      resolve(data);
    };
    const onData = (chunk) => {
      data += chunk;
      clearTimeout(firstByteTimer);
      if (idleTimer) clearTimeout(idleTimer);
      idleTimer = setTimeout(done, idleMs);
      idleTimer.unref();
    };
    const firstByteTimer = setTimeout(() => {
      if (data.length === 0) done();
    }, firstByteMs);
    firstByteTimer.unref();
    const maxTimer = setTimeout(done, maxWaitMs);
    maxTimer.unref();
    process.stdin.setEncoding("utf8");
    process.stdin.on("data", onData);
    process.stdin.on("end", done);
    process.stdin.on("error", done);
  });
}

function nonEmpty(val) {
  return typeof val === "string" && val.trim().length > 0 ? val.trim() : "";
}

function isSubagentPayload(input, env = process.env) {
  if (nonEmpty(env.ANTIGRAVITY_PARENT_CONVERSATION_ID)) return true;
  if (/^(?:1|true)$/i.test(nonEmpty(env.ANTIGRAVITY_SUBAGENT))) return true;
  if (/^(?:1|true)$/i.test(nonEmpty(env.ANTIGRAVITY_SWARM_WORKER))) return true;
  if (!input || typeof input !== "object") return false;
  if (input.subagent === true || input.isSubagent === true || input.is_subagent === true) {
    return true;
  }
  if (nonEmpty(input.parentConversationId) || nonEmpty(input.parent_conversation_id)) {
    return true;
  }
  const rootId = nonEmpty(input.rootConversationId) || nonEmpty(input.root_conversation_id);
  const convId = nonEmpty(input.conversationId) || nonEmpty(input.conversation_id);
  return Boolean(rootId && convId && rootId !== convId);
}

function sanitizeGitBranchName(rawHead) {
  const head = String(rawHead || "").trim();
  if (head.startsWith("ref: refs/heads/")) {
    const branch = head.slice("ref: refs/heads/".length).trim();
    if (
      /^[A-Za-z0-9._/-]{1,64}$/.test(branch) &&
      !branch.includes("..") &&
      !branch.startsWith("/") &&
      !branch.endsWith("/")
    ) {
      return branch;
    }
    return null;
  }
  if (/^[0-9a-fA-F]{7,64}$/.test(head)) {
    return head.slice(0, 8).toLowerCase();
  }
  return null;
}

function readGitBranchFast(cwd) {
  if (typeof cwd !== "string" || !cwd || cwd.includes("\0")) {
    return null;
  }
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
      const headPath = path.join(gitDir, "HEAD");
      const headStat = fs.statSync(headPath);
      if (!headStat.isFile() || headStat.size > 1024) {
        return null;
      }
      const head = fs.readFileSync(headPath, "utf8");
      return sanitizeGitBranchName(head);
    } catch {
      const parent = path.dirname(cur);
      if (parent === cur) break;
      cur = parent;
    }
  }
  return null;
}

async function main() {
  let input = {};
  try {
    const raw = (await readStdin()).trim();
    if (raw) input = JSON.parse(raw);
  } catch {
    // fail-open on unreadable stdin
  }

  const cwd =
    (typeof input.cwd === "string" && input.cwd) ||
    (Array.isArray(input.workspacePaths) && input.workspacePaths[0]) ||
    process.cwd();

  const apAvailable = Boolean(findInPath("ap"));
  const stableOnly =
    /^(?:1|true)$/i.test(nonEmpty(process.env.AP_STABLE_PREFIX_ONLY)) ||
    /^(?:1|true)$/i.test(nonEmpty(process.env.AGY_DART_STABLE_PREFIX_ONLY)) ||
    isSubagentPayload(input, process.env);

  // Deterministic static prefix first; zero volatile counters or timestamps.
  const parts = [
    `[ap] cli:${apAvailable ? "ready" : "missing"}`,
    "use: ap orient | ap search | ap read --symbol | ap splice --hashline | ap sieve run --",
  ];
  if (!stableOnly) {
    const branch = readGitBranchFast(cwd);
    if (branch) {
      parts.push(`git:${branch}`);
    }
  }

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

main().catch(() => {
  process.stdout.write("{}\n");
});
