use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, BufRead, Read, Write};
use std::path::PathBuf;
use std::process::Command;
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

// Some clients remove the middle of large text blocks even when they
// retain structuredContent intact. Preserve a parseable view of this
// response only. Never reopen the project or read a more recent receipt.
const RECALL_TEXT_LIMIT: usize = 20 * 1024;

fn recall_text(tool: &str, args: &Value, receipt: &Value, budget: usize) -> Option<String> {
    let arg = match tool {
        "ap_verify" => args,
        "ap_call" if args.get("tool")?.as_str()?.trim() == "ap_verify" => args.get("arguments")?,
        _ => return None,
    };
    if arg.get("last")? != true || arg.get("plans").is_some() || receipt.get("replayed")? != true {
        return None;
    }
    for key in [
        "accepted",
        "verified_now",
        "ok",
        "timed_out",
        "interrupted",
        "truncated",
    ] {
        if receipt.get(key)? != false {
            return None;
        }
    }
    for (key, size) in [("id", 32), ("project", 64)] {
        let s = receipt.get(key)?.as_str()?;
        if s.len() != size || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
    }
    let failures = receipt.get("failures")?.as_array()?;
    let omitted = receipt.get("omitted_failures")?.as_u64()?;
    if failures.len() > 6
        || omitted.checked_add(failures.len() as u64)? != receipt.get("failure_count")?.as_u64()?
        || receipt.get("failure")? != failures.first().unwrap_or(&Value::Null)
    {
        return None;
    }
    let mut view = json!({"display_only":true});
    for k in [
        "id",
        "project",
        "scope",
        "scope_id",
        "status",
        "recorded_status",
        "reason",
        "tests",
        "failure_count",
        "omitted_failures",
        "exit_code",
        "accepted",
        "verified_now",
        "replayed",
        "stale",
        "ok",
        "timed_out",
        "interrupted",
        "truncated",
    ] {
        view[k] = receipt.get(k)?.clone();
    }
    match (view["status"].as_str()?, view["stale"].as_bool()?) {
        ("stale", true) => {
            // The old assertions no longer describe the current inputs.
            view["next"] = "History only. This check is stale. See structuredContent for the previous receipt.".into();
        }
        ("failed", false)
            if view["recorded_status"] == "failed"
                && view["exit_code"].as_i64()? != 0
                && !failures.is_empty() =>
        {
            let mut seen = BTreeSet::new();
            let mut rows = Vec::with_capacity(failures.len());
            for item in failures {
                let mut row = json!({});
                for k in ["name", "location", "assertion"] {
                    let value = item.get(k)?.as_str()?;
                    if value.trim().is_empty() {
                        return None;
                    }
                    if k == "name" {
                        seen.insert(value);
                    }
                    row[k] = value.into();
                }
                rows.push(row);
            }
            // A single test can produce several entries. Keep their original
            // order and never infer which invocation owns a failure.
            view["next"] = if seen.len() < rows.len() {
                for (i, row) in rows.iter_mut().enumerate() {
                    row["detail_index"] = (i + 1).into();
                }
                "Recorded failures only. detail_index numbers receipt rows from 1. It cannot identify a run. See structuredContent for excerpts."
            } else {
                "Recorded failure only. See structuredContent for the full receipt and excerpts."
            }.into();
            if let Some(tails) = receipt.get("assertion_tails") {
                if omitted != 0 {
                    return None;
                }
                view["assertion_tails"] = tails.clone();
            }
            view["failure"] = rows[0].clone();
            view["failures"] = rows.into();
        }
        _ => return None,
    }
    let mut text = view.to_string();
    // Only project positions from this exact response. Existing endings
    // and the original failure rows have priority at the byte limit.
    if text.len() <= budget && omitted == 0 && view["status"] == "failed" {
        if let Some(lines) = receipt.get("complete_assertion_lines") {
            view["complete_assertion_lines"] = lines.clone();
            let extended = view.to_string();
            if extended.len() <= budget {
                return Some(extended);
            }
        }
    }
    // Extra endings must never crowd the original rows out of the text
    // budget. The full structured receipt still contains every ending.
    if text.len() > budget {
        if let Some(tails) = view.as_object_mut()?.remove("assertion_tails") {
            text = view.to_string();
            if text.len() <= budget {
                if let Some(shorter) = fit_receipt_tails(view, &tails, budget) {
                    return Some(shorter);
                }
            }
        }
    }
    (text.len() <= budget).then_some(text)
}

// This is a projection of one verified reply, never a second lookup.
// Keep the original names, locations and prefixes even at the byte limit.
fn fit_receipt_tails(mut view: Value, tails: &Value, budget: usize) -> Option<String> {
    let rows = view.get("failures")?.as_array()?;
    let ends = tails.as_array()?;
    if ends.is_empty() || ends.len() > rows.len() || rows.len() > 6 {
        return None;
    }
    let mut exact = Vec::new();
    let mut gaps = Vec::new();
    // Only a full-length prefix has a corresponding end. Validate the
    // complete ordered set before selecting a subset for the text channel.
    let mut remaining = ends.iter().enumerate();
    for (row_index, row) in rows.iter().enumerate() {
        let width = row.get("assertion")?.as_str()?.chars().count();
        if width == 0 || width > 440 {
            return None;
        }
        if width < 440 {
            continue;
        }
        let (tail_index, tail) = remaining.next()?;
        let n = tail.get("text")?.as_str()?.chars().count();
        if tail.get("detail_index")?.as_u64()? != (row_index + 1) as u64 || n > 96 {
            return None;
        }
        match tail.get("omitted_chars")?.as_u64()? {
            0 => exact.push((tail.to_string().len(), tail_index)),
            _ if n == 96 => gaps.push((row_index + 1).to_string()),
            _ => return None,
        }
    }
    if remaining.next().is_some() {
        return None;
    }
    view["next"] = "Receipt rows only. Check omitted_chars.".into();
    view["assertion_tails"] = tails.clone();
    let all = view.to_string();
    if all.len() <= budget {
        return Some(all);
    }

    // Spend the remaining space on as many complete lines as possible.
    // Select by serialized byte length, then restore the original row order.
    let mut note =
        String::from("Receipt rows only. All tails in structuredContent.assertion_tails.");
    if !gaps.is_empty() {
        note.push_str(&format!(
            " Read raw by ID for gaps in rows {}.",
            gaps.join(",")
        ));
    }
    view["next"] = note.into();
    view["assertion_tails"] = json!([]);
    let room = budget.checked_sub(view.to_string().len());
    let mut selected = Vec::new();
    if let Some(mut left) = room {
        exact.sort_unstable();
        for (size, i) in exact {
            let needed = size + usize::from(!selected.is_empty());
            if needed > left {
                break;
            }
            left -= needed;
            selected.push(i);
        }
    }
    if selected.is_empty() {
        view.as_object_mut()?.remove("assertion_tails");
    } else {
        selected.sort_unstable();
        view["assertion_tails"] =
            Value::Array(selected.into_iter().map(|i| ends[i].clone()).collect());
    }
    let text = view.to_string();
    (text.len() <= budget).then_some(text)
}

pub(crate) fn mcp_tools_schema() -> Value {
    let mut tools = json!([
        {
            "name": "ap_read",
            "description": "Read code by symbol, outline or targets. Docs, SQLite, archives, binaries, GBK, diffs and URLs.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target": { "type": "string", "description": "File/dir path or URL" },
                    "targets": { "type": "array", "description": "Up to 12 paths to read in 1 call", "items": { "type": "string" } },
                    "symbol": { "type": "string", "description": "Comma-separated AST symbol names" },
                    "outline": { "type": "boolean", "description": "Emit AST/config/heading outline only" },
                    "section": { "type": "string", "description": "Markdown heading substring" },
                    "lines": { "type": "string", "description": "Line range(s), e.g. '1-30,120-160'" },
                    "width": { "type": "integer", "description": "Max chars per line (UTF-8 safe)" },
                    "query": { "type": "string", "description": "Keyword/regex filter" },
                    "around": { "type": "integer", "description": "Context bytes/lines around query hits" },
                    "max_hits": { "type": "integer", "description": "Max query match windows" },
                    "sheet": { "type": "string", "description": ".xlsx sheet filter" },
                    "entry": { "type": "string", "description": "Archive entry path" },
                    "offset": { "type": "string", "description": "Byte offset(s) for minified bundles" },
                    "chars": { "type": "integer", "description": "Slice window length (default: 2400)" },
                    "pretty": { "type": "boolean", "description": "Pretty-format JS/JSON" },
                    "json_path": { "type": "string", "description": "JSON/XML/PLIST/YAML/TOML path query" },
                    "map_pos": { "type": "string", "description": "SourceMap v3 'line:col'" },
                    "decode": { "type": "boolean", "description": "Auto-decode JWT/Base64/URL strings" },
                    "render": { "type": "boolean", "description": "Render JS URL via headless browser" },
                    "hex": { "type": "boolean", "description": "Hex+ASCII dump with SHA-256 & entropy" },
                    "rva": { "type": "string", "description": "PE RVA / ELF offset to function/preview" },
                    "va": { "type": "string", "description": "PE/ELF virtual address to offset/XREFs" },
                    "find_bytes": { "type": "string", "description": "Wildcard hex pattern e.g. '48 8D ?? E8'" },
                    "xref": { "type": "boolean", "description": "PE64/ELF64 string & IAT XREFs" },
                    "surface": { "type": "boolean", "description": "Binary surface: mitigations, risk-bucketed imports & categorized pipes/RPC/URLs/registry/paths" },
                    "cert": { "type": "boolean", "description": "X.509 PEM/DER inspector" },
                    "proto": { "type": "boolean", "description": "Raw protobuf wire decoder" },
                    "routes": { "type": "boolean", "description": "Extract JS/TS/HTML routes, sinks & origins" },
                    "mutating_only": { "type": "boolean", "description": "Filter --routes to POST/PUT/PATCH/DELETE, mutations & WS emits with body_keys" },
                    "asar_surface": { "type": "boolean", "description": "Compact Electron .asar security surface extractor (minified flags, IPC channels, sinks & .unpacked)" },
                    "ipc_graph": { "type": "boolean", "description": "Build Tree-sitter cross-file Electron/JS/TS IPC bridge stitcher (bridge -> channel -> handler -> sink + guard)" },
                    "semantic": { "type": "boolean", "description": "With diff, run AST/CFG-normalized semantic patch-diff ignoring chunk hashes & mangled names" },
                    "rpc_com_alpc": { "type": "boolean", "description": "Extract PE MIDL RPC DispatchTable opnums, COM TypeLib, ALPC ports & .rdata dispatch tables" },
                    "fw_surface": { "type": "boolean", "description": "Scan firmware images for SquashFS/uImage/DTB/TRX/CPIO/ELF magic, entropy bands, CGI hints & TLV clusters" },
                    "ioctl": { "type": "boolean", "description": "Extract PE/driver Windows CTL_CODE IOCTLs, IAT XREFs & exports" },
                    "pipes": { "type": "boolean", "description": "Extract binary ASCII/UTF-16LE \\\\.\\pipe\\* and \\Device\\* / \\DosDevices\\* artifacts + XREFs" },
                    "candidates": { "type": "boolean", "description": "Spotlight synthesized --race/--flow probe candidates" },
                    "jwt": { "type": "boolean", "description": "Decode JWT header/claims & posture" },
                    "secrets": { "type": "boolean", "description": "Scan redacted hardcoded keys/tokens" },
                    "diff": { "type": "string", "description": "Older binary/archive/config path to diff" },
                    "scrub": { "type": "boolean", "description": "Redact secrets & defang prompt injection" },
                    "hashline": { "type": "boolean", "description": "Prefix lines with L:HH| content hashes" }
                }
            }
        },
        {
            "name": "ap_query",
            "description": "SQLite queries across XLSX, CSV/TSV (GBK/UTF-8) and JSON/JSONL.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "files": { "type": "array", "description": "Bindings like ['orders=sales.xlsx']", "items": { "type": "string" } },
                    "sql": { "type": "string", "description": "SQL query (omit or schema=true to inspect columns)" },
                    "schema": { "type": "boolean", "description": "List table names, counts & columns" },
                    "format": { "type": "string", "description": "'md' (default) or 'json' (structuredContent.records)" },
                    "out": { "type": "string", "description": "Optional output CSV path" }
                },
                "required": ["files"]
            }
        },
        {
            "name": "ap_search",
            "description": "Search code, docs or archives by regex or AST. Batch queries by path. Use related for imports or tests.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "pattern": { "type": "string", "description": "Regex or literal pattern" },
                    "ast": { "type": "string", "description": "AST query (`kind:call`, `fetch($URL, $$$)`)" },
                    "mode": { "type": "string", "description": "'search' (default) or 'related'" },
                    "queries": { "type": "array", "description": "Batch <=8: mode=search|regex|glob|fuzzy|ast|related", "items": { "type": "object", "properties": { "mode": { "type": "string" }, "pattern": { "type": "string" }, "glob": { "type": "string" }, "path": { "type": "string" }, "ext": { "type": "string" }, "ast": { "type": "string" }, "max_hits": { "type": "integer" } } } },
                    "patterns": { "type": "array", "description": "Extra patterns, same walk", "items": { "type": "string" } },
                    "path": { "type": "string", "description": "Target path (default: '.')" },
                    "paths": { "type": "array", "description": "Extra paths", "items": { "type": "string" } },
                    "ext": { "type": "string", "description": "Comma-separated extensions" },
                    "pretty": { "type": "boolean", "description": "Format minified hits" },
                    "multiline": { "type": "boolean", "description": "Cross-line regex" },
                    "block": { "type": "boolean", "description": "Enclosing AST block" },
                    "context": { "type": "integer", "description": "Lines before & after hit (-C)" },
                    "before_context": { "type": "integer", "description": "Lines before hit (-B)" },
                    "after_context": { "type": "integer", "description": "Lines after hit (-A)" },
                    "invert_match": { "type": "boolean", "description": "Non-matching lines (-v)" },
                    "files_only": { "type": "boolean", "description": "File paths only (-l)" },
                    "count": { "type": "boolean", "description": "Per-file hit counts (-c)" },
                    "only_matching": { "type": "boolean", "description": "Matched text only (-o)" },
                    "unique": { "type": "boolean", "description": "Dedupe + rank hits" },
                    "fixed_strings": { "type": "boolean", "description": "Literal string mode (-F)" },
                    "ignore_case": { "type": "boolean", "description": "Case-insensitive (-i)" },
                    "include": { "type": "array", "description": "Include globs", "items": { "type": "string" } },
                    "code_only": { "type": "boolean", "description": "Code only (skip comments/strings)" },
                    "no_tests": { "type": "boolean", "description": "Skip tests" },
                    "exclude": { "type": "array", "description": "Exclude path filters", "items": { "type": "string" } },
                    "around": { "type": "integer", "description": "Minified slice chars" },
                    "max_hits": { "type": "integer", "description": "Max total hits (default: 50)" },
                    "per_pattern": { "type": "integer", "description": "Hits/pattern (0=auto)" },
                    "width": { "type": "integer", "description": "Max snippet chars (UTF-8 safe)" },
                    "json": { "type": "boolean", "description": "Structured JSON output" }
                }
            }
        },
        {
            "name": "ap_undo",
            "description": "Named checkpoints, diff-before-restore & atomic restore (in/outside Git): `action`='restore'|'list'|'save' (`label`,`files`,`cwd`)|'diff', plus `keep`.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": { "type": "string", "description": "Action: 'restore' (default), 'list', 'save', or 'diff'" },
                    "list": { "type": "boolean", "description": "Legacy alias for action='list'" },
                    "label": { "type": "string", "description": "Checkpoint label when saving (`action='save'`)" },
                    "id": { "type": "string", "description": "Checkpoint ID prefix or exact label for `diff` / `restore`" },
                    "cwd": { "type": "string", "description": "Workspace directory for `save` (default: '.')" },
                    "files": { "type": "array", "items": { "type": "string" }, "description": "Files to include when `action='save'` (defaults to git dirty files in `cwd`)" },
                    "keep": { "type": "boolean", "description": "Keep checkpoint instead of deleting it after `restore`" }
                }
            }
        },
        {
            "name": "ap_orient",
            "description": "Find source and tests by task, function or saved unittest failure. Suggest Windows test argv. Read only. 定位源码和测试。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "task": { "type": "string", "description": "Task, symbol or error (1024 bytes max)." },
                    "failure": {"type":"integer","minimum":1,"description":"Last check index. Omit task."},
                    "if_id": {"type":"string","description":"Pin failure to check ID."},
                    "path": { "type": "string", "description": "Workspace root directory (default: '.')" }
                }
            }
        },
        {
            "name": "ap_impact",
            "description": "Find callers by symbol, or imports, exports and cycles by file.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Workspace root directory (default: '.')" },
                    "symbol": { "type": "string", "description": "Symbol name or comma-separated symbols (e.g. 'computeTotal,OrderItem')" },
                    "file": { "type": "string", "description": "File path (or '.') to inspect cross-file module dependency graph, reverse blast radius & circular imports" },
                    "depth": { "type": "integer", "description": "Traversal hops 1..5 when `file` is given (default: 2)" },
                    "dead": { "type": "boolean", "description": "When `file` is set (e.g. '.' or a file path), also audit orphan source modules and unused/ghost exports" }
                },
                "required": []
            }
        },
        {
            "name": "ap_edit",
            "description": "Atomic AST-checked edits. To preview without writing, wrap the entire request in preview alone. Omit run_tests.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "preview": { "type": "object" },
                    "cwd": { "type": "string", "description": "Workspace directory (default: '.')" },
                    "writes": {
                        "type": "array",
                        "description": "Full file writes [{path, content}]",
                        "items": {
                            "type": "object",
                            "properties": {
                                "path": { "type": "string" },
                                "content": { "type": "string" }
                            },
                            "required": ["path", "content"]
                        }
                    },
                    "edits": {
                        "type": "array",
                        "description": "Substring/indent-resilient or L:HH| Hashline replacements [{path, old?, anchor?, new, line_hint?, all?}]",
                        "items": {
                            "type": "object",
                            "properties": {
                                "path": { "type": "string" },
                                "old": { "type": "string" },
                                "anchor": { "type": "string" },
                                "new": { "type": "string" },
                                "line_hint": { "type": "string", "description": "Optional line window (e.g. '40-70' or '52') to disambiguate duplicate blocks" },
                                "all": { "type": "boolean", "description": "Replace all matching occurrences in the file" }
                            },
                            "required": ["path", "new"]
                        }
                    },
                    "appends": {
                        "type": "array",
                        "description": "Zero-truncation appends to end of files [{path, content}]",
                        "items": {
                            "type": "object",
                            "properties": {
                                "path": { "type": "string" },
                                "content": { "type": "string" }
                            },
                            "required": ["path", "content"]
                        }
                    },
                    "symbols": {
                        "type": "array",
                        "description": "Tree-sitter AST-exact function/class/struct symbol operations [{path, symbol, mode?, content}]",
                        "items": {
                            "type": "object",
                            "properties": {
                                "path": { "type": "string" },
                                "symbol": { "type": "string" },
                                "mode": { "type": "string", "description": "Operation: 'replace' (default), 'insert_after', 'insert_before', or 'delete' (content optional when mode='delete')" },
                                "content": { "type": "string" }
                            },
                            "required": ["path", "symbol"]
                        }
                    },
                    "diff": { "type": "string", "description": "Optional standard Git unified diff (`--- a/...`, `+++ b/...`, `@@ ... @@`) or Codex `*** Begin Patch` envelope (`*** Update File:` / `*** Add File:`)" },
                    "run_tests": { "type": "boolean", "description": "Run auto-detected test suite after applying" }
                }
            }
        },
        {
            "name": "ap_smoke",
            "description": "Verify web/API apps cleanly: auto-starts server on free PORT, drives headless Edge/Chrome CDP (OPEN/FILL/SELECT/CLICK/EVAL) + HTTP, checks 0 JS/stderr crashes & kills process trees.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "cwd": { "type": "string", "description": "Workspace directory (default: '.')" },
                    "start": { "type": "string", "description": "Optional start command (auto-detected from package.json if omitted)" },
                    "steps": {
                        "type": "array",
                        "description": "Smoke DSL lines, e.g. ['OPEN /', 'FILL #name Alice', 'CLICK #add-btn', 'EXPECT CONTAINS Alice', 'GET /api/items', 'EXPECT STATUS 200']",
                        "items": { "type": "string" }
                    }
                },
                "required": ["steps"]
            }
        },
        {
            "name": "ap_fuzz",
            "description": "Torture-test any created web/API server or CLI against malformed JSON, negative/zero/NaN boundary inputs, CJK/XSS/SQLi payloads, 404 paths, and simultaneous multi-threaded concurrency bursts in <1s.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "cwd": { "type": "string", "description": "Workspace directory (default: '.')" },
                    "start": { "type": "string", "description": "Optional server start command (auto-detected if omitted)" },
                    "cli": { "type": "string", "description": "Optional CLI command to fuzz instead of an HTTP server" },
                    "concurrency": { "type": "integer", "description": "Parallel race-condition threads (default: 8)" }
                }
            }
        },
        {
            "name": "ap_mutate",
            "description": "Test the quality of your unit tests in <2s via Tree-sitter AST fault-seeding (`>=`->`>`, `===`->`!==`, `+`->`-`, `&&`->`||`). Reports exact surviving mutants where your tests missed boundary or logic cases.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "cwd": { "type": "string", "description": "Workspace directory (default: '.')" },
                    "target": { "type": "string", "description": "Source file to mutate (e.g. 'src/wallet.ts')" },
                    "test_cmd": { "type": "string", "description": "Optional test command (auto-detected if omitted)" },
                    "max_mutants": { "type": "integer", "description": "Max mutants to evaluate (default: 8)" }
                },
            "required": ["target"]
        }
    },
    {
        "name": "ap_ui",
        "description": "Check desktop/mobile pages in Edge or Chrome for layout and loading errors.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "cwd": { "type": "string", "description": "Workspace directory (default: '.')" },
                "start": { "type": "string", "description": "Optional server start command (auto-detected if omitted)" },
                "path": { "type": "string", "description": "Page path (default: '/')" },
                "screenshot": { "type": "string", "description": "Optional PNG screenshot output path" }
            }
        }
    },
    {
        "name": "ap_locate",
        "description": "Rank functions by symptom. Returns numbered excerpts.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": { "type": "string", "description": "Bug description, error message, or symptom keywords" },
                "path": { "type": "string", "description": "Workspace root directory (default: '.')" },
                "top_k": { "type": "integer", "description": "Number of suspect functions to return (default: 5)" }
            },
            "required": ["query"]
        }
    },
    {
        "name": "ap_trace",
        "description": "Multi-hop AST call-chain, reachability, guard-asymmetry (`variants_sink`) & smart-contract cross-contract/storage/inter-procedural CEI (`cross_contract`) tracer across Py/TS/JS/Go/Rust/C/C++/Solidity/Vyper/Move/Anchor.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "symbol": { "type": "string" },
                "path": { "type": "string" },
                "depth": { "type": "integer" },
                "to": { "type": "string" },
                "sinks": { "type": "boolean" },
                "variants_sink": { "type": "string" },
                "guard": { "type": "string" },
                "tainted_only": { "type": "boolean" },
                "cross_contract": { "type": "boolean" },
                "contract": { "type": "string" },
                "unguarded_only": { "type": "boolean" }
            }
        }
    },
    {
        "name": "ap_cdp",
        "description": "Attach directly to ALREADY-RUNNING Chrome/Edge/Electron/WebView CDP debugging port(s) (--list targets, --target filter, --eval async JS, --diff-ports concurrent dual-port diff, --watch-ms non-blocking console/network capture, --audit layout, --screenshot PNG) without killing host apps.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "host": { "type": "string", "description": "CDP host (default: '127.0.0.1')" },
                "port": { "type": "integer", "description": "CDP debugging port (default: 9222)" },
                "diff_ports": { "type": "string", "description": "Optional 'portA,portB' pair to run `--eval` concurrently on two CDP ports and compute structured JSON diff" },
                "target_ids": { "type": "string", "description": "Optional 'targetA,targetB' filters paired with `diff_ports`" },
                "list": { "type": "boolean", "description": "List all live debuggable targets" },
                "target": { "type": "string", "description": "Substring matching target title, url, or id" },
                "eval": { "type": "string", "description": "JavaScript expression to evaluate (awaits Promises)" },
                "watch_ms": { "type": "integer", "description": "Optional non-blocking bounded event watch window in ms (captures async console logs & network responses)" },
                "audit": { "type": "boolean", "description": "Run live DOM layout/overflow/overlap check" },
                "screenshot": { "type": "string", "description": "Optional PNG screenshot output path" },
                "export_role": { "description": "Export cookies + localStorage/sessionStorage auth/CSRF headers into ap_http roles_matrix schema (boolean or port integer)" },
                "role_name": { "type": "string", "description": "Role name for export_role (default: 'role1')" },
                "origin": { "type": "string", "description": "Origin filter for export_role" },
                "redact": { "type": "boolean", "description": "Redact exported secret values for logs" }
            }
        }
    },
    {
        "name": "ap_http",
        "description": "HTTP/API diagnostic probe: single, batch, single-field boundary (`vary_field`), AuthZ/IDOR matrix with deep JSON diff & sentinel checks (`principals`/`principal_cdps`/`sentinels`), CORS audit, header security audit, and barrier TOCTOU race.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": { "type": "string", "description": "Target HTTP(S) URL" },
                "method": { "type": "string", "description": "HTTP method (default: 'GET')" },
                "headers": { "type": "array", "description": "Request headers", "items": { "type": "string" } },
                "body": { "type": "string", "description": "Raw request body" },
                "batch_requests": { "type": "array", "description": "'METHOD URL [BODY]' lines", "items": { "type": "string" } },
                "vary_request": { "type": "string", "description": "Saved request file for vary_field" },
                "vary_field": { "type": "string", "description": "JSON/query/header field to vary" },
                "alt_value": { "type": "string", "description": "Alternate vary_field value" },
                "rate_ms": { "type": "integer", "description": "Serial vary_field delay ms" },
                "max_variants": { "type": "integer", "description": "Max vary_field variants (default: 20)" },
                "dry_run": { "type": "boolean", "description": "Preview vary_field without sending" },
                "principals": { "type": "array", "description": "AuthZ matrix specs e.g. ['owner=Authorization: Bearer A','anon=']", "items": { "type": "string" } },
                "cdp_cookies": { "type": "integer", "description": "In-memory cookies from 127.0.0.1 CDP port" },
                "principal_cdps": { "type": "array", "description": "AuthZ matrix via CDP ports e.g. ['owner=9451','other=9470']", "items": { "type": "string" } },
                "cors_origin": { "type": "string", "description": "Origin header for CORS reflection audit" },
                "select": { "type": "string", "description": "Dot-path JSON extractor e.g. 'data.items[*].id'" },
                "audit_headers": { "type": "boolean", "description": "Audit security/CORS/CSP/cookie headers" },
                "race": { "type": "integer", "description": "Barrier TOCTOU burst threads (2..=32)" },
                "flow": { "type": "string", "description": "Stateful multi-step HTTP flow JSON file or '-' stdin with {{var}} extraction" },
                "mutate_matrix": { "type": "boolean", "description": "Run bounded semantic mutation & parser diff matrix vs baseline" },
                "roles_matrix": { "type": "string", "description": "Multi-role AuthZ/IDOR matrix JSON string or file path" },
                "role_vars": { "type": "array", "description": "Per-role vars e.g. ['owner:id=101','other:id=102']", "items": { "type": "string" } },
                "methods": { "type": "string", "description": "Comma-separated methods for roles_matrix (e.g. 'GET,POST,DELETE')" },
                "cross_id": { "type": "boolean", "description": "Expand cross-tenant (actor, target_owner) matrix cells" },
                "vary_json_field": { "type": "string", "description": "JSON body key name(s) rewritten via target owner role_vars in roles_matrix" },
                "from_har": { "type": "string", "description": "Ingest a .har or JSONL HTTP trace, cluster endpoints, infer JSON schemas & replay" },
                "fuzz_schema": { "type": "boolean", "description": "With from_har, run bounded nested-key, HPP, mass-assignment & cross-principal differential probes" },
                "sentinels": { "type": "array", "description": "Sentinel strings flagged if leaked", "items": { "type": "string" } },
                "timeout": { "type": "integer", "description": "Timeout sec (default: 15)" },
                "insecure": { "type": "boolean", "description": "Skip TLS verify (-k)" },
                "follow": { "type": "boolean", "description": "Follow redirects (-L)" }
            }
        }
    },
    {
        "name": "ap_ports",
        "description": "Cross-platform listening TCP port, process PID & live CDP DevTools radar: lists local listening ports and auto-badges `[CDP READY]` Chrome/Electron debugging ports.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "port": { "type": "integer", "description": "Optional specific TCP port to inspect" }
            }
        }
    },
    {
        "name": "ap_ps",
        "description": "Cross-platform running process tree, exact command-line arguments & listening TCP ports inspector (replaces wmic/tasklist/ps).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "filter": { "type": "string", "description": "Optional case-insensitive substring matching process name, exe path, or command line" },
                "pid": { "type": "integer", "description": "Optional PID (matches process & its direct children)" },
                "limit": { "type": "integer", "description": "Max processes to return (default: 40)" }
            }
        }
    },
    {
        "name": "ap_win",
        "description": "Zero-subprocess Windows diagnostics inspector (Named Pipes + PID/IL + SDDL DACLs, Registry, file/dir ACLs, Win32 services, process ILs, COM/RPC, and single-shot `--all` combined mode).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "pipes": { "type": "boolean", "description": "Enumerate \\\\.\\pipe\\* with server PID/IL and SDDL non-admin write ACEs" },
                "reg": { "type": "string", "description": "Registry key to inspect, e.g. HKLM\\\\SOFTWARE\\\\Microsoft\\\\Windows NT\\\\CurrentVersion" },
                "acl": { "type": "string", "description": "File or directory path whose owner, SDDL DACL & non-admin writability to inspect" },
                "services": { "type": "boolean", "description": "Enumerate Windows services (state, PID, start_type, bin_path, account)" },
                "procs": { "type": "boolean", "description": "Enumerate running processes with PID, PPID, exe, session_id & Win32 Integrity Level" },
                "all": { "type": "boolean", "description": "Run combined weak_acl+com+rpc+procs sweep in 1 call (includes weak pipes, services & unquoted paths)" },
                "whoami": { "type": "boolean", "description": "Inspect current process token user, SID, elevation, integrity level & privileges" },
                "sig": { "type": "string", "description": "Inspect PE Authenticode signature & Windows catalog trust (signed, valid, subject, issuer, sha256)" },
                "weak_acl": { "type": "string", "description": "Audit non-admin writable pipes/services/dirs (pass '' for OS sweep or a path)" },
                "unquoted": { "type": "boolean", "description": "Audit services for unquoted space paths + writable hop dirs" },
                "com": { "type": "boolean", "description": "Audit HKLM\\SOFTWARE\\Classes\\CLSID COM hijacks & AutoElevation" },
                "rpc": { "type": "boolean", "description": "Enumerate live Windows RPC Endpoint Mapper bindings" },
                "non_ms": { "type": "boolean", "description": "Filter out standard Microsoft / Windows OS baseline pipes, System32 services, core COM DLLs & OS RPC bindings" },
                "filter": { "type": "string", "description": "Optional case-insensitive substring filter for pipes/reg/services/procs/COM/RPC" },
                "max": { "type": "integer", "description": "Max entries to return (default: 60)" }
            }
        }
    },
    {
        "name": "ap_fs_diff",
        "description": "Atomic before/after directory snapshot diff (`run`, `snapshot`, `diff`) and recent-files radar (`recent` seconds).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "dir": { "type": "string", "description": "Directory to inspect (default: '.')" },
                "recent": { "type": "integer", "description": "Filter files modified in the last N seconds" },
                "snapshot": { "type": "string", "description": "Save named snapshot for later diff" },
                "diff": { "type": "string", "description": "Diff current directory against saved snapshot name" },
                "run": { "type": "string", "description": "Execute shell command and atomically report added/modified/deleted files" }
            }
        }
    },
    {
        "name": "ap_tcp",
        "description": "Deadline-bounded raw TCP banner & text/hex send-recv probe (zero hanging Python sockets).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "addr": { "type": "string", "description": "Target host:port (e.g. '127.0.0.1:6379')" },
                "send": { "type": "string", "description": "Optional text payload (supports \\r\\n)" },
                "send_hex": { "type": "string", "description": "Optional hex bytes payload (e.g. '050100')" },
                "wait_ms": { "type": "integer", "description": "Max read wait window in ms (default: 800)" }
            },
            "required": ["addr"]
        }
    },
    {
        "name": "ap_listen",
        "description": "Bounded ephemeral HTTP webhook/callback capture server (auto-exits after max_reqs or wait_ms; substitutes {{PORT}} in `run`).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "port": { "type": "integer", "description": "Local TCP port to bind (0 = free ephemeral port)" },
                "wait_ms": { "type": "integer", "description": "Max listen duration in ms (default: 5000)" },
                "max_reqs": { "type": "integer", "description": "Stop cleanly after N requests (default: 1)" },
                "run": { "type": "string", "description": "Optional command to execute while listening (replaces {{PORT}})" }
            }
        }
    },
    {
        "name": "ap_ws",
        "description": "Deadline-bounded RFC 6455 non-CDP WebSocket (`ws://`) send/recv probe (never hangs on recv).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": { "type": "string", "description": "Target ws://host:port/path URL (omit when using replay_har)" },
                "send": { "type": "array", "items": { "type": "string" }, "description": "Text frames to send after handshake" },
                "headers": { "type": "array", "items": { "type": "string" }, "description": "Optional extra HTTP upgrade headers" },
                "origin_matrix": { "type": "boolean", "description": "Run CSWSH cross-origin WebSocket handshake matrix (omitted / https://evil.example / null / localhost)" },
                "origins": { "type": "array", "items": { "type": "string" }, "description": "Custom Origin values for origin_matrix" },
                "replay_har": { "type": "string", "description": "Replay recorded WebSocket URLs, headers & frames from a .har or JSONL file" },
                "wait_ms": { "type": "integer", "description": "Max receive window in ms (default: 1000)" }
            }
        }
    },
    {
        "name": "ap_tls",
        "description": "Cross-platform TLS protocol & X.509 certificate Subject/Issuer/Expiry/SHA-256 inspector.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "addr": { "type": "string", "description": "Target host:port (e.g. 'example.com:443')" },
                "sni": { "type": "string", "description": "Optional SNI hostname override" },
                "timeout": { "type": "integer", "description": "Timeout in seconds (default: 6)" }
            },
            "required": ["addr"]
        }
    },
    {
        "name": "ap_baton_claim",
        "description": "Atomic multi-agent resource lease manager (claim/release/list shared VMs, servers, ports with TTL expiry; exit 2 if actively held by another agent).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": { "type": "string", "description": "'claim', 'release', or 'list'" },
                "resource": { "type": "string", "description": "Resource key (e.g. 'win10-vm', 'cdp-9222')" },
                "owner": { "type": "string", "description": "Agent/workspace owner identifier" },
                "ttl": { "type": "integer", "description": "Lease TTL in seconds (default: 900)" },
                "note": { "type": "string", "description": "Optional short lease note" }
            },
            "required": ["action"]
        }
    },
    {
        "name": "ap_baton_dedup",
        "description": "Sub-15ms hybrid BM25 + CJK bigram + camelCase semantic near-duplicate finder across Markdown ledgers, notes & JSON/JSONL indexes.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": { "type": "string", "description": "Candidate title, component, or effect summary to check" },
                "files": { "type": "array", "items": { "type": "string" }, "description": "Paths to ledger/index/markdown files" },
                "top_k": { "type": "integer", "description": "Max near-duplicate hits (default: 8)" }
            },
            "required": ["query", "files"]
        }
    },
    {
        "name": "ap_guard_pack",
        "description": "Bundle verifier: 64-hex SHA-256 manifests, secret/path leak scan, header checks, and AI surface audit.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "dir": { "type": "string", "description": "Bundle dir" },
                "max_lines": { "type": "integer", "description": "Max narrative lines" },
                "require_headers": { "type": "array", "items": { "type": "string" }, "description": "Required headers" },
                "ai_surface": { "type": "boolean", "description": "Audit AI/MCP surfaces" }
            }
        }
    },
    {
        "name": "ap_diff_audit",
        "description": "Git diff self-audit: detects deleted test assertions, debug leftovers (`dbg!`/`debugger`), and mass deletions.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "cwd": { "type": "string", "description": "Workspace dir (default: '.')" }
            }
        }
    },
    {
        "name": "ap_verify",
            "description": "Verify. last=true reads checks or matches ap_orient plans.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "cwd": { "type": "string" },
                    "last": { "type": "boolean" },
                    "plans": {"type":"array","items":{"type":"object"}},
                    "deep": { "type": "boolean", "description": "Run linker, fuzzer & AST mutation audit" }
                }
            }
        },
        {
            "name": "ap_exec",
            "description": "Run argv + stdin, command, base64 or compat. Windows py-auto checks py_modules.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "cwd": { "type": "string", "description": "Workspace dir (default: '.')" },
                    "argv": { "type": "array", "items":{"type":"string"}, "minItems":1, "description":"Program followed by literal arguments. Review cwd first." },
                    "command": { "type": "string", "description": "Command string (or script when `lang` set)" },
                    "compat": { "type": "string", "enum": ["powershell-json"], "description":"Fixed local test. Only expect may accompany it." },
                    "expect": { "type": "string", "description":"Previous compat fingerprint. Refuse changed evidence." },
                    "stdin": { "type": "string", "description": "UTF-8 data for argv. No added newline." },
                    "lang": { "type": "string", "description": "'py'|'py-auto' (Windows)|'js'|'mjs'|'pwsh'|'bash' via stdin" },
                    "py_modules": { "type": "string", "description": "Windows py-auto only. Comma-separated top-level imports." },

                    "base64": { "type": "string", "description": "Base64 UTF-8 payload" },
                    "timeout": { "type": "integer", "description": "Timeout seconds (default: 120)" },
                    "free_port": { "type": "integer", "description": "TCP port to free first" },
                    "scrub": { "type": "boolean", "description": "Redact secrets & defang prompt injections" }
                }
            }
        },
        {
            "name": "ap_probe",
            "description": "Execute Py/TS/JS/Rust probe snippet OR run noisy command through lossless log compression.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "cwd": { "type": "string", "description": "Workspace dir (default: '.')" },
                    "code": { "type": "string", "description": "Snippet for `ap probe run`" },
                    "sieve_cmd": { "type": "string", "description": "Command for `ap sieve`" }
                }
            }
        }
    ]);
    let mut extra = vec![
        json!({
            "name": "ap_rename",
            "description": "AST symbol rename (`old_name`+`new_name`) or pattern codemod (`pattern`+`replacement`), with syntax check, checkpoint & rollback.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "old_name": { "type": "string", "description": "Old symbol name" },
                    "new_name": { "type": "string", "description": "New symbol name" },
                    "pattern": { "type": "string", "description": "AST rewrite pattern ($VAR/$$$ARGS)" },
                    "replacement": { "type": "string", "description": "Rewrite replacement template" },
                    "ext": { "type": "string", "description": "Extensions filter (e.g. ts,tsx)" },
                    "no_tests": { "type": "boolean", "description": "Skip tests in rewrite mode" },
                    "path": { "type": "string", "description": "Workspace root (default: '.')" },
                    "dry_run": { "type": "boolean", "description": "Preview without writing" },
                    "run_tests": { "type": "boolean", "description": "Run tests after apply" },
                    "rollback_on_test_fail": { "type": "boolean", "description": "Restore all on test fail" }
                },
                "required": []
            }
        }),
        json!({
            "name": "ap_sieve",
            "description": "Peek, search or prune saved ap sieve output by id. Includes --compare logs. No execution.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": { "type": "string", "description": "'peek'|'search'|'prune'" },
                    "cwd": { "type": "string", "description": "Workspace dir (default: '.')" },
                    "id": { "type": "string", "description": "Archive ID prefix" },
                    "lines": { "type": "string", "description": "'START-END' line range" },
                    "grep": { "type": "string", "description": "Regex filter" },
                    "json_path": { "type": "string", "description": "JSON dot path" },
                    "max_chars": { "type": "integer", "description": "Max output chars" },
                    "char_offset": { "type": "integer", "description": "Start char offset" },
                    "raw": { "type": "boolean", "description": "Omit L<n>: prefixes" },
                    "pretty": { "type": "boolean", "description": "Pretty-print JSON" },
                    "query": { "type": "string", "description": "FTS5 query" },
                    "limit": { "type": "integer", "description": "Max hits (default: 8)" },
                    "max_mb": { "type": "integer", "description": "Size cap MiB (default: 64)" },
                    "max_age_hours": { "type": "integer", "description": "Max age hours" },
                    "vacuum": { "type": "boolean", "description": "VACUUM after prune" }
                },
                "required": ["action"]
            }
        }),
        json!({
            "name": "ap_baton",
            "description": "Compaction-proof task state & investigation graph (<500 tok): resume|set|fact|deadend|checkpoint|clear|observe|hypothesis|revise|graph|promote.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": { "type": "string" },
                    "cwd": { "type": "string" },
                    "goal": { "type": "string" },
                    "constraints": { "type": "array", "items": { "type": "string" } },
                    "next": { "type": "string" },
                    "text": { "type": "string" },
                    "ref": { "type": "string" },
                    "reason": { "type": "string" },
                    "note": { "type": "string" },
                    "id": { "type": "string" },
                    "kind": { "type": "string" },
                    "status": { "type": "string" },
                    "evidence": { "type": "string" },
                    "constraint": { "type": "string" },
                    "check_drift": { "type": "boolean" },
                    "with_graph": { "type": "boolean" },
                    "max_tokens": { "type": "integer" },
                    "store": { "type": "string" },
                    "scope": { "type": "string" },
                    "only": { "type": "string" }
                },
                "required": ["action"]
            }
        }),
        json!({
            "name": "ap_recall",
            "description": "Sub-ms SQLite FTS5 micro-memory vault & co-read associative graph: match|query|get|add|link|unlink|sync|feedback|sync_baton|stats|verify.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": { "type": "string" },
                    "cwd": { "type": "string" },
                    "store": { "type": "string" },
                    "scope": { "type": "string" },
                    "weight": { "type": "number" },
                    "section": { "type": "string" },
                    "cue": { "type": "string" },
                    "path": { "type": "string" },
                    "glob": { "type": "string" },
                    "prune": { "type": "boolean" },
                    "query": { "type": "string" },
                    "files": { "type": "string" },
                    "top": { "type": "integer" },
                    "related": { "type": "boolean" },
                    "session": { "type": "string" },
                    "triggers": { "type": "string" },
                    "rule": { "type": "string" },
                    "kind": { "type": "string" },
                    "max_chars": { "type": "integer" },
                    "file": { "type": "string" },
                    "evidence": { "type": "string" },
                    "constraint": { "type": "string" },
                    "id": { "type": "string" },
                    "from_id": { "type": "string" },
                    "to_id": { "type": "string" },
                    "bidirectional": { "type": "boolean" },
                    "outcome": { "type": "string" },
                    "only": { "type": "string" },
                    "prune_stale": { "type": "boolean" }
                },
                "required": ["action"]
            }
        }),
        json!({
            "name": "ap_changes",
            "description": "Git-diff & history brief (<35ms): modified symbols/callers/tests, or file commit history, blame & co-change.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Repo root (default: '.')" },
                    "base": { "type": "string", "description": "Diff base ref (default: 'HEAD')" },
                    "history_file": { "type": "string", "description": "File path for git history/blame/co-change" },
                    "symbol": { "type": "string", "description": "AST symbol in history_file" },
                    "lines": { "type": "string", "description": "Line range in history_file" },
                    "limit": { "type": "integer", "description": "Max commits (default: 8, max: 25)" }
                }
            }
        }),
        json!({
            "name": "ap_surface",
            "description": "AST surface, 19-rule CWE/MCP scanner & PQC CBOM mapper (<150ms): source, archives & binaries.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Target path (default: '.')" },
                    "max_files": { "type": "integer", "description": "Max files (default: 1500)" },
                    "max_per_axis": { "type": "integer", "description": "Max items/axis (default: 12)" },
                    "include_vendor": { "type": "boolean", "description": "Include gitignored/vendor" },
                    "include_binaries": { "type": "boolean", "description": "Scan native binaries" },
                    "exclude": { "type": "array", "items": { "type": "string" }, "description": "Exclude globs/re:" },
                    "exclude_file": { "type": "string", "description": "Exclude pattern file" },
                    "diff_days": { "type": "integer", "description": "Diff days + Guard-Regression" },
                    "diff_ref": { "type": "string", "description": "Diff ref + Guard-Regression" },
                    "rules": { "type": "boolean", "description": "Run 19 CWE + MCP rules" },
                    "rulepack": { "type": "string", "description": "JSON rulepack path" },
                    "pqc": { "type": "boolean", "description": "Run PQC CBOM scan" },
                    "cbom_file": { "type": "string", "description": "Output CycloneDX JSON" }
                }
            }
        }),
        json!({
            "name": "ap_frontier",
            "description": "Exploration frontier tracker: `seed`|`next`|`mark`|`status`|`sync_stopped`|`coverage`|`challenge`|`ingest`.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": { "type": "string", "description": "'seed'|'next'|'mark'|'status'|'sync_stopped'|'coverage'|'challenge'|'ingest'" },
                    "cwd": { "type": "string", "description": "Workspace dir (default: '.')" },
                    "store": { "type": "string", "description": "Frontier JSON path" },
                    "scan_path": { "type": "string", "description": "Path to scan on seed" },
                    "from_file": { "type": "string", "description": "JSON file for ingest" },
                    "payload_json": { "type": "string", "description": "Inline JSON for ingest" },
                    "kind": { "type": "string", "description": "auto|variants|surface|routes" },
                    "axis": { "type": "string", "description": "Seed axis" },
                    "target": { "type": "string", "description": "Seed target" },
                    "module": { "type": "string", "description": "Seed module" },
                    "note": { "type": "string", "description": "Seed note" },
                    "query": { "type": "string", "description": "Mark id/target" },
                    "status": { "type": "string", "description": "unvisited|probed|stopped|confirmed|deferred" },
                    "reason": { "type": "string", "description": "Mark reason" },
                    "ref": { "type": "string", "description": "Evidence ref" },
                    "top_k": { "type": "integer", "description": "Max items (default: 5)" },
                    "exclude_axes": { "type": "array", "items": { "type": "string" }, "description": "Deprioritized axes" },
                    "exclude": { "type": "array", "items": { "type": "string" }, "description": "Exclude globs" },
                    "exclude_file": { "type": "string", "description": "Exclude file" },
                    "text_files": { "type": "array", "items": { "type": "string" }, "description": "Sync note paths" }
                },
                "required": ["action"]
            }
        }),
        json!({
            "name": "ap_audit",
            "description": "Cross-contract inter-procedural CEI reentrancy auditor (`cross_contract=true`) or session telemetry auditor.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "cross_contract": { "type": "boolean" },
                    "path": { "type": "string" },
                    "cwd": { "type": "string" },
                    "contract": { "type": "string" },
                    "symbol": { "type": "string" },
                    "depth": { "type": "integer" },
                    "unguarded_only": { "type": "boolean" },
                    "json": { "type": "boolean" },
                    "home": { "type": "string" },
                    "max_sessions": { "type": "integer" },
                    "compare": { "type": "boolean" },
                    "no_cache": { "type": "boolean" }
                }
            }
        }),
        json!({
            "name": "ap_run_batch",
            "description": "Run a checked DAG. In-process reads or ap exec. Long output gets a sieve ID.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "steps": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "id": { "type": "string" },
                                "cmd": { "type": "string" },
                                "cwd": { "type": "string" },
                                "depends_on": { "type": "array", "items": { "type": "string" } },
                                "timeout_sec": { "type": "integer" },
                                "allow_fail": { "type": "boolean" }
                            },
                            "required": ["id", "cmd"]
                        }
                    },
                    "max_concurrency": { "type": "integer" },
                    "fail_fast": { "type": "boolean" },
                    "inline_budget": { "type": "integer" },
                    "cwd": { "type": "string" }
                },
                "required": ["steps"]
            }
        }),
    ];
    if let Value::Array(ref mut arr) = tools {
        arr.append(&mut extra);
    }
    annotate_mcp_tools(tools)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McpProfile {
    Full,
    Core,
    Scoped,
    Audit,
    Deferred,
}

impl McpProfile {
    pub fn resolve(cli_profile: &str) -> Self {
        let raw = if !cli_profile.trim().is_empty() {
            cli_profile.trim().to_ascii_lowercase()
        } else {
            std::env::var("AP_MCP_PROFILE")
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase()
        };
        match raw.as_str() {
            "core" => Self::Core,
            "scoped" | "slim" | "subagent" => Self::Scoped,
            "audit" | "security" => Self::Audit,
            "deferred" | "minimal" | "lazy" => Self::Deferred,
            _ => Self::Full,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Core => "core",
            Self::Scoped => "scoped",
            Self::Audit => "audit",
            Self::Deferred => "deferred",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpFilterConfig {
    pub profile: McpProfile,
    pub custom_tools: Option<Vec<String>>,
}

impl McpFilterConfig {
    pub fn from_profile(profile: McpProfile) -> Self {
        Self {
            profile,
            custom_tools: None,
        }
    }

    pub fn resolve(cli_profile: &str, cli_tools: &str) -> Result<Self, String> {
        let profile = McpProfile::resolve(cli_profile);
        let raw_tools = if !cli_tools.trim().is_empty() {
            cli_tools.trim().to_string()
        } else {
            std::env::var("AP_MCP_TOOLS")
                .unwrap_or_default()
                .trim()
                .to_string()
        };
        if raw_tools.is_empty() {
            return Ok(Self {
                profile,
                custom_tools: None,
            });
        }
        let mut valid_names: BTreeSet<String> = BTreeSet::new();
        if let Some(arr) = mcp_tools_schema().as_array() {
            for t in arr {
                if let Some(n) = t.get("name").and_then(Value::as_str) {
                    valid_names.insert(n.to_string());
                }
            }
        }
        for mt in meta_tools_schema() {
            if let Some(n) = mt.get("name").and_then(Value::as_str) {
                valid_names.insert(n.to_string());
            }
        }
        let mut picked: BTreeSet<String> = BTreeSet::new();
        let mut unknown: Vec<String> = Vec::new();
        for tok in raw_tools.split(',') {
            let clean = tok.trim().to_ascii_lowercase();
            if clean.is_empty() {
                continue;
            }
            if valid_names.contains(&clean) {
                picked.insert(clean);
            } else {
                unknown.push(tok.trim().to_string());
            }
        }
        if !unknown.is_empty() {
            return Err(format!(
                "Unknown MCP tool name(s): {}. Run `ap mcp --list-tools` to see valid names.",
                unknown.join(", ")
            ));
        }
        if picked.is_empty() {
            return Err(
                "Empty `--tools` allowlist after trimming. Pass comma-separated names (e.g. `ap_read,ap_search,ap_edit,ap_verify`)."
                    .to_string(),
            );
        }
        Ok(Self {
            profile,
            custom_tools: Some(picked.into_iter().collect()),
        })
    }

    pub fn label(&self) -> String {
        if self.custom_tools.is_some() {
            "custom".to_string()
        } else {
            self.profile.as_str().to_string()
        }
    }
}

fn meta_tools_schema() -> Vec<Value> {
    vec![
        json!({
            "name": "ap_discover",
            "description": "Find tools by name, keyword or category. For implementation, related tests and a test command, search ap_orient. 定位源码、相关测试和运行命令。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": { "type": "string", "description": "Task keyword(s), e.g. 'http authz', 'binary xref', 'rename', 'websocket'" },
                    "category": { "type": "string", "description": "Optional filter: 'read', 'orient', 'edit', 'probe', 'guard', 'baton', or 'all'" },
                    "include_schema": { "type": "boolean", "description": "Include full JSON inputSchema for matching tools (auto-enabled on exact tool name)" },
                    "limit": { "type": "integer", "description": "Max tools to return (default: 8)" }
                }
            }
        }),
        json!({
            "name": "ap_call",
            "description": "Invoke any specialist `ap_*` tool discovered via `ap_discover` (e.g. tool='ap_http', arguments={...}). Preserves full structuredContent output.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "tool": { "type": "string", "description": "Target tool name (e.g. 'ap_http', 'ap_rename', 'ap_locate', 'ap_ws')" },
                    "arguments": { "type": "object", "description": "Arguments forwarded directly to that tool" }
                },
                "required": ["tool"]
            }
        }),
    ]
}

fn sort_tools_by_name(tools: &mut [Value]) {
    tools.sort_by(|a, b| {
        let an = a.get("name").and_then(Value::as_str).unwrap_or("");
        let bn = b.get("name").and_then(Value::as_str).unwrap_or("");
        an.cmp(bn)
    });
}

fn canonical_json_value(v: &Value) -> Value {
    match v {
        Value::Object(map) => {
            let mut entries: Vec<(&String, Value)> = map
                .iter()
                .map(|(k, val)| (k, canonical_json_value(val)))
                .collect();
            entries.sort_by(|a, b| a.0.cmp(b.0));
            let mut out = serde_json::Map::with_capacity(entries.len());
            for (k, val) in entries {
                out.insert(k.clone(), val);
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(canonical_json_value).collect()),
        other => other.clone(),
    }
}

fn compute_tools_prefix_sha256(tools: &Value) -> String {
    let canonical = canonical_json_value(tools);
    let bytes = serde_json::to_vec(&canonical).unwrap_or_default();
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn mcp_tools_for_profile(profile: McpProfile) -> Value {
    let all = mcp_tools_schema();
    match profile {
        McpProfile::Full => all,
        McpProfile::Deferred => annotate_mcp_tools(Value::Array(meta_tools_schema())),
        McpProfile::Scoped => {
            // Empirically optimal 6-tool subagent profile (minimal schema tax + zero discovery roundtrips,
            // deterministically sorted for stable LLM prompt-cache prefixes).
            const SCOPED_NAMES: &[&str] = &[
                "ap_edit",
                "ap_exec",
                "ap_orient",
                "ap_read",
                "ap_search",
                "ap_verify",
            ];
            let mut picked: Vec<Value> = all
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .filter(|t| {
                            t.get("name")
                                .and_then(Value::as_str)
                                .map(|n| SCOPED_NAMES.contains(&n))
                                .unwrap_or(false)
                        })
                        .cloned()
                        .collect()
                })
                .unwrap_or_default();
            sort_tools_by_name(&mut picked);
            Value::Array(picked)
        }
        McpProfile::Audit => {
            // 6-tool security & smart-contract audit profile (deterministically sorted for cache stability).
            const AUDIT_NAMES: &[&str] = &[
                "ap_audit",
                "ap_orient",
                "ap_read",
                "ap_search",
                "ap_sieve",
                "ap_trace",
            ];
            let mut picked: Vec<Value> = all
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .filter(|t| {
                            t.get("name")
                                .and_then(Value::as_str)
                                .map(|n| AUDIT_NAMES.contains(&n))
                                .unwrap_or(false)
                        })
                        .cloned()
                        .collect()
                })
                .unwrap_or_default();
            sort_tools_by_name(&mut picked);
            Value::Array(picked)
        }
        McpProfile::Core => {
            const CORE_NAMES: &[&str] = CORE_PROFILE_NAMES;
            let mut picked: Vec<Value> = all
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .filter(|t| {
                            t.get("name")
                                .and_then(Value::as_str)
                                .map(|n| CORE_NAMES.contains(&n))
                                .unwrap_or(false)
                        })
                        .cloned()
                        .collect()
                })
                .unwrap_or_default();
            let meta = annotate_mcp_tools(Value::Array(meta_tools_schema()));
            if let Value::Array(m_arr) = meta {
                picked.extend(m_arr);
            }
            Value::Array(picked)
        }
    }
}

fn mcp_tools_for_config(cfg: &McpFilterConfig) -> Value {
    let Some(ref allow) = cfg.custom_tools else {
        return mcp_tools_for_profile(cfg.profile);
    };
    let all = mcp_tools_schema();
    let meta = annotate_mcp_tools(Value::Array(meta_tools_schema()));
    let mut picked: Vec<Value> = Vec::with_capacity(allow.len());
    if let Some(arr) = all.as_array() {
        for t in arr {
            if let Some(n) = t.get("name").and_then(Value::as_str) {
                if allow.iter().any(|x| x == n) {
                    picked.push(t.clone());
                }
            }
        }
    }
    if let Some(arr) = meta.as_array() {
        for t in arr {
            if let Some(n) = t.get("name").and_then(Value::as_str) {
                if allow.iter().any(|x| x == n) {
                    picked.push(t.clone());
                }
            }
        }
    }
    sort_tools_by_name(&mut picked);
    Value::Array(picked)
}

fn tool_annotations_for(name: &str) -> (&'static str, bool, bool, bool, bool) {
    // (title, readOnlyHint, destructiveHint, idempotentHint, openWorldHint)
    match name {
        "ap_discover" => ("Discover ap Specialist Tools", true, false, true, false),
        "ap_call" => ("Invoke Any ap Tool", false, false, false, true),
        "ap_read" => ("Universal File & URL Reader", true, false, true, true),
        "ap_query" => (
            "Exact SQLite/Office/CSV SQL Query",
            true,
            false,
            true,
            false,
        ),
        "ap_search" => (
            "Multi-Pattern AST & Archive Search",
            true,
            false,
            true,
            false,
        ),
        "ap_undo" => ("Restore Pre-Edit Checkpoint", false, false, false, false),
        "ap_orient" => ("Workspace X-Ray & Product Map", true, false, true, false),
        "ap_impact" => ("Tree-Sitter Symbol Impact Graph", true, false, true, false),
        "ap_edit" => (
            "Atomic AST-Verified Multi-File Edit",
            false,
            false,
            false,
            false,
        ),
        "ap_rename" => (
            "AST-Exact Workspace Symbol Rename",
            false,
            false,
            false,
            false,
        ),
        "ap_smoke" => (
            "Headless Browser & API Smoke Test",
            false,
            false,
            false,
            true,
        ),
        "ap_fuzz" => ("API & CLI Boundary Fuzzer", false, false, false, true),
        "ap_mutate" => ("AST Mutation Test Auditor", false, false, false, false),
        "ap_ui" => (
            "Headless Desktop/Mobile UI Auditor",
            true,
            false,
            true,
            true,
        ),
        "ap_locate" => ("Hierarchical Fault Localizer", true, false, true, false),
        "ap_trace" => ("Multi-Hop AST Call-Chain Tracer", true, false, true, false),
        "ap_cdp" => ("Live Browser CDP Probe", false, false, false, true),
        "ap_http" => ("HTTP/API Diagnostic Probe", false, false, false, true),
        "ap_ports" => ("Listening TCP Port & CDP Radar", true, false, true, false),
        "ap_ps" => ("Process Tree & Command Inspector", true, false, true, false),
        "ap_win" => ("Windows Native OS Inspector", true, false, true, false),
        "ap_fs_diff" => ("Filesystem Snapshot & Diff", false, false, false, false),
        "ap_tcp" => ("Bounded Raw TCP Probe", false, false, false, true),
        "ap_listen" => (
            "Ephemeral Webhook Capture Server",
            false,
            false,
            false,
            true,
        ),
        "ap_ws" => ("Bounded WebSocket Probe", false, false, false, true),
        "ap_tls" => ("TLS & X.509 Certificate Inspector", true, false, true, true),
        "ap_baton_claim" => (
            "Multi-Agent Resource Lease Manager",
            false,
            false,
            false,
            false,
        ),
        "ap_baton_dedup" => (
            "BM25+CJK Semantic Near-Duplicate Finder",
            true,
            false,
            true,
            false,
        ),
        "ap_guard_pack" => (
            "Deliverable Bundle & SHA-256 Gate",
            true,
            false,
            true,
            false,
        ),
        "ap_diff_audit" => ("Semantic Git Diff Self-Audit", true, false, true, false),
        "ap_verify" => ("Quality Gate & Test Verifier", true, false, true, false),
        "ap_exec" => ("Shell and JSON checks", false, true, false, true),
        "ap_probe" => ("Runtime Microscope & Log Sieve", false, false, false, false),
        "ap_sieve" => (
            "Lossless Archive Peek & FTS5 Search",
            true,
            false,
            true,
            false,
        ),
        "ap_baton" => (
            "Compaction-Proof Task State Capsule",
            false,
            false,
            false,
            false,
        ),
        "ap_recall" => (
            "Sub-ms Triggered Micro-Memory Vault",
            false,
            false,
            false,
            false,
        ),
        "ap_changes" => ("Git-Diff AST Change Impact Brief", true, false, true, false),
        "ap_surface" => (
            "Multi-Axis Entrypoint & Sink Surface Map",
            true,
            false,
            true,
            false,
        ),
        "ap_frontier" => (
            "Orthogonal Exploration Frontier Tracker",
            false,
            false,
            false,
            false,
        ),
        "ap_audit" => (
            "Telemetry & Cross-Contract CEI Auditor",
            true,
            false,
            true,
            false,
        ),
        "ap_run_batch" => ("Redline-Gated DAG Batch Runner", false, false, false, true),
        _ => ("Agent Primitive Tool", false, false, false, false),
    }
}

fn tool_output_schema_for(name: &str) -> Value {
    match name {
        "ap_discover" => json!({
            "type": "object",
            "properties": {
                "ok": { "type": "boolean" },
                "profile": { "type": "string" },
                "total_tools": { "type": "integer" },
                "matched": { "type": "integer" },
                "tools": { "type": "array" },
                "text": { "type": "string" }
            },
            "additionalProperties": true
        }),
        "ap_call" => json!({
            "type": "object",
            "properties": {
                "ok": { "type": "boolean" },
                "tool": { "type": "string" },
                "text": { "type": "string" }
            },
            "additionalProperties": true
        }),
        "ap_search" => json!({
            "type": "object",
            "properties": {
                "ok": { "type": "boolean" },
                "elapsed_ms": { "type": "number" },
                "scanned_files": { "type": "integer" },
                "filtered_non_code": { "type": "integer" },
                "filtered_tests": { "type": "integer" },
                "total_matches": { "type": "integer" },
                "matches": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "file": { "type": "string" },
                            "line": { "type": "integer" },
                            "symbol": { "type": "string" },
                            "snippet": { "type": "string" }
                        },
                        "additionalProperties": true
                    }
                },
                "files": { "type": "array", "items": { "type": "string" } },
                "counts": { "type": "object", "additionalProperties": { "type": "integer" } },
                "text": { "type": "string" }
            },
            "additionalProperties": true
        }),
        "ap_query" => json!({
            "type": "object",
            "properties": {
                "ok": { "type": "boolean" },
                "elapsed_ms": { "type": "number" },
                "row_count": { "type": "integer" },
                "columns": { "type": "array", "items": { "type": "string" } },
                "rows": { "type": "array", "items": { "type": "array" } },
                "records": { "type": "array", "items": { "type": "object", "additionalProperties": true } },
                "tables": { "type": "array", "items": { "type": "object", "additionalProperties": true } },
                "text": { "type": "string" }
            },
            "additionalProperties": true
        }),
        "ap_diff_audit" => json!({
            "type": "object",
            "properties": {
                "ok": { "type": "boolean" },
                "is_git_repo": { "type": "boolean" },
                "files_scanned": { "type": "integer" },
                "added_lines": { "type": "integer" },
                "findings": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "kind": { "type": "string" },
                            "file": { "type": "string" },
                            "line": { "type": "integer" },
                            "detail": { "type": "string" }
                        },
                        "additionalProperties": true
                    }
                },
                "text": { "type": "string" }
            },
            "additionalProperties": true
        }),
        "ap_edit" | "ap_rename" => json!({
            "type": "object",
            "properties": {
                "ok": { "type": "boolean" },
                "modified_files": { "type": "array", "items": { "type": "string" } },
                "replacements": { "type": "integer" },
                "rolled_back": { "type": "boolean" },
                "issues": { "type": "array" },
                "text": { "type": "string" }
            },
            "additionalProperties": true
        }),
        "ap_verify" => json!({
            "type": "object",
            "properties": {
                "ok": { "type": "boolean" },
                "passed": { "type": "boolean" },
                "findings": { "type": "array" },
                "issues": { "type": "array" },
                "text": { "type": "string" }
            },
            "additionalProperties": true
        }),
        "ap_locate" | "ap_trace" | "ap_changes" | "ap_impact" => json!({
            "type": "object",
            "properties": {
                "ok": { "type": "boolean" },
                "files": { "type": "array", "items": { "type": "string" } },
                "symbols": { "type": "array" },
                "callers": { "type": "array" },
                "text": { "type": "string" }
            },
            "additionalProperties": true
        }),
        "ap_run_batch" => json!({
            "type": "object",
            "properties": {
                "ok": { "type": "boolean" },
                "text": { "type": "string" },
                "error": { "type": "string" }
            },
            "additionalProperties": true
        }),
        "ap_exec" => json!({
            "type": "object",
            "properties": {
                "ok": {"type":"boolean"}, "text":{"type":"string"}, "id":{"type":"string"},
                "exit_code":{"type":"integer"}, "timed_out":{"type":"boolean"}, "output":{"type":"string"},
                "task":{"type":"string"}, "fingerprint":{"type":"string"}, "stale":{"type":"boolean"},
                "items":{"type":"array"}
            },
            "additionalProperties":true
        }),
        "ap_orient" => json!({
            "type":"object",
            "properties":{
                "ok":{"type":"boolean"}, "text":{"type":"string"}, "error":{"type":"string"},
                "scanned":{"type":"integer"}, "limited":{"type":"boolean"},"ambiguous":{"type":"boolean"}, "executed":{"type":"boolean"},
                "matches":{"type":"array","items":{"type":"object","properties":{
                    "path":{"type":"string"},"line":{"type":"integer"},"excerpt":{"type":"string"},"is_test":{"type":"boolean"}
                }}},
                "plans":{"type":"array","items":{"type":"object","properties":{
                    "cwd":{"type":"string"},"argv":{"type":"array","items":{"type":"string"}},"basis":{"type":"string"}
                }}},
                "previous":{"type":"object"},"failure":{"type":"object"},
                "next":{"type":"string"}
            },
            "additionalProperties":true
        }),
        "ap_sieve" | "ap_baton" | "ap_recall" | "ap_read" | "ap_audit" => json!({
            "type": "object",
            "properties": {
                "ok": { "type": "boolean" },
                "id": { "type": "string" },
                "items": { "type": "array" },
                "text": { "type": "string" }
            },
            "additionalProperties": true
        }),
        _ => json!({
            "type": "object",
            "properties": {
                "ok": { "type": "boolean" },
                "items": { "type": "array" },
                "text": { "type": "string" }
            },
            "additionalProperties": true
        }),
    }
}

fn compact_input_schema_props(val: &mut Value) {
    let Some(obj) = val.as_object_mut() else {
        return;
    };
    if let Some(Value::Object(props)) = obj.get_mut("properties") {
        for prop_val in props.values_mut() {
            if let Some(p_obj) = prop_val.as_object_mut() {
                // Keep Pi codemode TypeScript declarations single-line by stripping verbose per-property prose
                p_obj.remove("description");
                if let Some(items) = p_obj.get_mut("items") {
                    compact_input_schema_props(items);
                }
                if p_obj.contains_key("properties") {
                    let mut nested = Value::Object(p_obj.clone());
                    compact_input_schema_props(&mut nested);
                    if let Value::Object(nm) = nested {
                        *p_obj = nm;
                    }
                }
            }
        }
    }
}

const CORE_PROFILE_NAMES: &[&str] = &[
    "ap_orient",
    "ap_read",
    "ap_search",
    "ap_edit",
    "ap_verify",
    "ap_smoke",
    "ap_exec",
    "ap_sieve",
    "ap_run_batch",
];

fn is_core_profile_tool(name: &str) -> bool {
    CORE_PROFILE_NAMES.contains(&name)
}

fn annotate_mcp_tools(mut tools: Value) -> Value {
    if let Value::Array(ref mut arr) = tools {
        for item in arr.iter_mut() {
            if let Some(obj) = item.as_object_mut() {
                let name = obj
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let (title, ro, destr, idemp, open) = tool_annotations_for(&name);
                obj.entry("title".to_string())
                    .or_insert_with(|| Value::String(title.to_string()));
                obj.insert(
                    "annotations".to_string(),
                    json!({
                        "title": title,
                        "readOnlyHint": ro,
                        "destructiveHint": destr,
                        "idempotentHint": idemp,
                        "openWorldHint": open
                    }),
                );
                if let Some(input_schema) = obj.get_mut("inputSchema") {
                    compact_input_schema_props(input_schema);
                }
                obj.insert("outputSchema".to_string(), tool_output_schema_for(&name));
                if is_core_profile_tool(&name) {
                    obj.insert("_meta".to_string(), json!({ "anthropic/alwaysLoad": true }));
                }
            }
        }
    }
    tools
}

/// Default MCP inline payload budget (bytes) for `ap_exec` / `ap_sieve peek` / `ap_run_batch`;
/// override via `AP_MCP_INLINE_BUDGET`.
fn mcp_inline_budget() -> usize {
    std::env::var("AP_MCP_INLINE_BUDGET")
        .ok()
        .and_then(|s| s.trim().parse::<usize>().ok())
        .filter(|n| *n >= 256)
        .unwrap_or(crate::batch::DEFAULT_INLINE_BUDGET)
}

fn mcp_spill_or_inline(text: &str, label: &str, budget: usize) -> String {
    if text.len() <= budget {
        return text.to_string();
    }
    let dir = ap_sieve::spill::default_spill_dir(None);
    let outcome = ap_sieve::spill::fold_or_inline(text, &dir, label, budget);
    if outcome.text.len() <= budget {
        outcome.text
    } else {
        crate::batch::cap_inline_text(&outcome.text, budget)
    }
}

fn run_self_captured(args: &[String], stdin_data: Option<&str>) -> (bool, String) {
    run_self_captured_in(None, args, stdin_data)
}

fn run_self_captured_in(
    cwd: Option<&str>,
    args: &[String],
    stdin_data: Option<&str>,
) -> (bool, String) {
    let Ok(exe) = std::env::current_exe() else {
        return (false, "Failed to locate ap binary".to_string());
    };
    let mut cmd = Command::new(exe);
    cmd.args(args).env("AP_MCP_CHILD", "1");
    if let Some(dir) = cwd.filter(|s| !s.trim().is_empty()) {
        cmd.current_dir(dir);
    }
    cmd.stdin(if stdin_data.is_some() {
        std::process::Stdio::piped()
    } else {
        std::process::Stdio::null()
    });
    cmd.stdout(std::process::Stdio::piped());
    cmd.stderr(std::process::Stdio::piped());
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => return (false, format!("spawn error: {e}")),
    };
    let _job = crate::win_job::WinJobGuard::attach(&child);
    // A program may stop reading early. Drain its response while sending input,
    // even if both the input and the response exceed the OS pipe capacity.
    let captured = std::thread::scope(|scope| {
        let sender = stdin_data
            .zip(child.stdin.take())
            .map(|(data, mut pipe)| scope.spawn(move || pipe.write_all(data.as_bytes())));
        let out = child.wait_with_output()?;
        if let Some(writer) = sender {
            if let Err(e) = writer
                .join()
                .map_err(|_| io::Error::other("stdin writer stopped"))?
            {
                // Closing stdin early is a normal child decision, e.g. reading one line.
                if e.kind() != io::ErrorKind::BrokenPipe {
                    return Err(e);
                }
            }
        }
        Ok(out)
    });
    match captured {
        Ok(o) => {
            let mut txt = String::from_utf8_lossy(&o.stdout).to_string();
            let err = String::from_utf8_lossy(&o.stderr);
            if !err.trim().is_empty() {
                if !txt.is_empty() && !txt.ends_with('\n') {
                    txt.push('\n');
                }
                txt.push_str(&err);
            }
            (o.status.success(), txt)
        }
        Err(e) => (false, format!("wait error: {e}")),
    }
}

// Resolve relative programs against the requested directory before spawning a
// child. Windows can otherwise look in the server's working directory instead.
fn direct_arguments(args: &Value, values: &Value, cwd: &str) -> Result<Vec<String>, &'static str> {
    if ["command", "base64", "lang", "free_port"]
        .iter()
        .any(|k| args.get(k).is_some())
    {
        return Err("Use argv by itself, without command, base64, lang or free_port.");
    }
    if cwd.trim().is_empty()
        || cwd.contains('\0')
        || args.get("cwd").is_some_and(|v| !v.is_string())
    {
        return Err("Expected a non-empty working directory.");
    }
    let mut v: Vec<String> = values
        .as_array()
        .and_then(|a| {
            a.iter()
                .map(|s| s.as_str().filter(|t| !t.contains('\0')).map(str::to_owned))
                .collect()
        })
        .ok_or("argv must be an array of strings.")?;
    let exe = v
        .first_mut()
        .filter(|s| !s.trim().is_empty() && !s.starts_with('-'))
        .ok_or("argv must start with a program.")?;
    let path = std::path::Path::new(exe);
    if path
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("bat") || ext.eq_ignore_ascii_case("cmd"))
    {
        return Err("Batch scripts require explicit shell mode.");
    }
    if !path.is_absolute() && path.components().count() > 1 {
        *exe = std::path::absolute(std::path::Path::new(cwd).join(path))
            .map_err(|_| "Cannot resolve program relative to cwd.")?
            .into_os_string()
            .into_string()
            .map_err(|_| "Program path is not valid UTF-8.")?;
    }
    Ok(v)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProgramRequest<'a> {
    #[serde(rename = "argv")]
    _argv: serde::de::IgnoredAny,
    stdin: Option<&'a str>,
    cwd: Option<&'a str>,
    timeout: Option<u64>,
    #[serde(default)]
    scrub: bool,
}

fn run_program_request(args: &Value) -> (bool, String) {
    if args.get("stdin").is_some_and(Value::is_null) {
        return (false, "stdin must be a string.".into());
    }
    let cwd = args.get("cwd").and_then(Value::as_str).unwrap_or(".");
    let argv = match direct_arguments(args, &args["argv"], cwd) {
        Ok(v) => v,
        Err(error) => return (false, error.to_owned()),
    };
    let Ok(request) = ProgramRequest::deserialize(args) else {
        return (
            false,
            "Use argv with optional stdin, cwd, timeout and scrub only.".into(),
        );
    };
    let mut cli = vec!["exec".into(), "--json".into()];
    if let Some(dir) = request.cwd {
        cli.push(format!("--cwd={dir}"));
    }
    if let Some(seconds) = request.timeout {
        cli.push(format!("--timeout={seconds}"));
    }
    if request.scrub {
        cli.push("--scrub".into());
    }
    if request.stdin.is_some() {
        cli.push("--stdin".into());
    }
    cli.push("--".into());
    cli.extend(argv);
    // Keep all execution, validation, timeout and output handling in ap exec.
    run_exec_receipt(&cli, request.stdin)
}

fn auto_python(args: &Value) -> bool {
    args.get("lang")
        .and_then(Value::as_str)
        .is_some_and(|l| l.trim().eq_ignore_ascii_case("py-auto"))
}

fn run_exec_receipt(cli: &[String], stdin: Option<&str>) -> (bool, String) {
    let (ok, body) = run_self_captured(cli, stdin);
    let budget = mcp_inline_budget();
    let Ok(receipt) = serde_json::from_str::<Value>(&body) else {
        return (false, mcp_spill_or_inline(&body, "ap_exec", budget));
    };
    let Some(output) = receipt["output"].as_str() else {
        return (false, mcp_spill_or_inline(&body, "ap_exec", budget));
    };
    let success = ok && receipt["ok"] == true;
    let mut response = json!({
        "ok": success,
        "exit_code": receipt["exit_code"],
        "timed_out": receipt["timed_out"],
        "output": ""
    });
    if let Some(choice) = receipt.get("interpreter") {
        response["interpreter"] = choice.clone();
    }
    // Reserve the status first. Escaping quotes and controls also costs bytes.
    let room = budget.saturating_sub(response.to_string().len());
    let fold_at = if output.len() <= room && receipt["output"].to_string().len() > room + 2 {
        // A quote-heavy output can fit as text but exceed the JSON budget.
        // Preserve it through the same spill path as long, unescaped output.
        output.len().saturating_sub(1)
    } else {
        room
    };
    let inline = mcp_spill_or_inline(output, "ap_exec", fold_at);
    let mut limit = inline.len();
    loop {
        response["output"] = Value::String(crate::batch::cap_inline_text(&inline, limit));
        let encoded = response.to_string();
        if encoded.len() <= budget || limit == 0 {
            return (success, encoded);
        }
        limit /= 2;
    }
}

fn dispatch_tool_call(name: &str, args: &Value) -> (bool, String) {
    let res = dispatch_tool_call_inner(name, args);
    if matches!(name, "ap_rename" | "ap_rewrite") {
        // Rename/rewrite touch an unknown file set: purge the whole root synchronously.
        let root = args.get("path").and_then(Value::as_str).unwrap_or(".");
        crate::workspace_cache::invalidate_root(std::path::Path::new(root));
    }
    res
}

// Distinguish locating tests for a task from executing or verifying a suite.
// A Chinese query often has no ASCII word boundary, even around a verb.
fn asks_for_test_location(query: &str, words: &[&str]) -> bool {
    let has = |terms: &[&str]| words.iter().any(|w| terms.contains(w));
    let contains = |terms: &[&str]| terms.iter().any(|term| query.contains(term));
    if has(&["verify", "execute", "rerun", "edit", "regex"])
        || contains(&["立即执行", "重新运行", "验收", "正则"])
    {
        return false;
    }
    let test =
        has(&["test", "tests", "unittest", "pytest"]) || contains(&["测试", "单测", "怎么测"]);
    let target = has(&[
        "implementation",
        "source",
        "symbol",
        "function",
        "code",
        "runner",
        "cover",
        "module",
    ]) || contains(&[
        "实现",
        "源代码",
        "源码",
        "代码",
        "函数",
        "入口",
        "定位",
        "哪个",
        "怎么测",
    ]);
    test && (target || (has(&["command"]) && has(&["which", "where", "find"])))
}

fn dispatch_tool_call_inner(name: &str, args: &Value) -> (bool, String) {
    let tool_t0 = std::time::Instant::now();
    let record_sub = |kind: &str, raw: u64, out: u64, wh: u32, g: u32, note: &str| {
        crate::stats::record_event_ex(
            kind,
            raw,
            out,
            wh,
            g,
            note,
            true,
            tool_t0.elapsed().as_millis() as u64,
            None,
        );
    };
    match name {
        "ap_read" => {
            let budget = mcp_inline_budget();
            if let Some((ok, out)) = crate::read::try_fast_read_mcp(args) {
                return (ok, mcp_spill_or_inline(&out, "ap_read", budget));
            }
            let mut all_targets: Vec<String> = Vec::new();
            if let Some(t) = args
                .get("target")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                all_targets.push(t.to_string());
            }
            if let Some(arr) = args.get("targets").and_then(Value::as_array) {
                for v in arr {
                    if let Some(s) = v.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                        if !all_targets.iter().any(|x| x == s) {
                            all_targets.push(s.to_string());
                        }
                    }
                }
            }
            if all_targets.is_empty() {
                return (
                    false,
                    "Pass non-empty `target` or `targets` to `ap_read`.".to_string(),
                );
            }
            let mut cli = vec!["read".to_string()];
            cli.extend(all_targets);
            if let Some(sym) = args
                .get("symbol")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
            {
                cli.push("--symbol".to_string());
                cli.push(sym.trim().to_string());
            }
            if args
                .get("outline")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                cli.push("--outline".to_string());
            }
            if args
                .get("hashline")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                cli.push("--hashline".to_string());
            }
            if args
                .get("surface")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                cli.push("--surface".to_string());
            }
            if let Some(l) = args
                .get("lines")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                cli.push("--lines".to_string());
                cli.push(l.to_string());
            }
            if let Some(w) = args
                .get("width")
                .or_else(|| args.get("max_line_len"))
                .and_then(Value::as_u64)
            {
                if w > 0 {
                    cli.push("--width".to_string());
                    cli.push(w.to_string());
                }
            }
            if let Some(q) = args
                .get("query")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                cli.push("--query".to_string());
                cli.push(q.to_string());
            }
            if let Some(sec) = args
                .get("section")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
            {
                cli.push("--section".to_string());
                cli.push(sec.trim().to_string());
            }
            if let Some(ar) = args.get("around").and_then(Value::as_u64) {
                if ar > 0 {
                    cli.push("--around".to_string());
                    cli.push(ar.to_string());
                }
            }
            if let Some(mh) = args.get("max_hits").and_then(Value::as_u64) {
                if mh > 0 {
                    cli.push("--max-hits".to_string());
                    cli.push(mh.to_string());
                }
            }
            if let Some(sh) = args
                .get("sheet")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                cli.push("--sheet".to_string());
                cli.push(sh.to_string());
            }
            if let Some(ent) = args
                .get("entry")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                cli.push("--entry".to_string());
                cli.push(ent.to_string());
            }
            if let Some(off_val) = args.get("offset") {
                if let Some(s) = off_val.as_str().filter(|x| !x.trim().is_empty()) {
                    cli.push("--offset".to_string());
                    cli.push(s.to_string());
                } else if let Some(n) = off_val.as_u64() {
                    cli.push("--offset".to_string());
                    cli.push(n.to_string());
                }
            }
            if let Some(ch) = args.get("chars").and_then(Value::as_u64) {
                cli.push("--chars".to_string());
                cli.push(ch.to_string());
            }
            if args.get("pretty").and_then(Value::as_bool).unwrap_or(false) {
                cli.push("--pretty".to_string());
            }
            if let Some(jp) = args
                .get("json_path")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                cli.push("--json-path".to_string());
                cli.push(jp.to_string());
            }
            if let Some(mp) = args
                .get("map_pos")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                cli.push("--map-pos".to_string());
                cli.push(mp.to_string());
            }
            if args.get("decode").and_then(Value::as_bool).unwrap_or(false) {
                cli.push("--decode".to_string());
            }
            if args.get("render").and_then(Value::as_bool).unwrap_or(false) {
                cli.push("--render".to_string());
            }
            if args.get("hex").and_then(Value::as_bool).unwrap_or(false) {
                cli.push("--hex".to_string());
            }
            if let Some(rv) = args
                .get("rva")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
            {
                cli.push("--rva".to_string());
                cli.push(rv.trim().to_string());
            }
            if let Some(va) = args
                .get("va")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
            {
                cli.push("--va".to_string());
                cli.push(va.trim().to_string());
            }
            if let Some(fb) = args
                .get("find_bytes")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
            {
                cli.push("--find-bytes".to_string());
                cli.push(fb.trim().to_string());
            }
            if args.get("xref").and_then(Value::as_bool).unwrap_or(false) {
                cli.push("--xref".to_string());
            }
            if args.get("cert").and_then(Value::as_bool).unwrap_or(false) {
                cli.push("--cert".to_string());
            }
            if args.get("proto").and_then(Value::as_bool).unwrap_or(false) {
                cli.push("--proto".to_string());
            }
            if args.get("routes").and_then(Value::as_bool).unwrap_or(false) {
                cli.push("--routes".to_string());
            }
            if args
                .get("mutating_only")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                cli.push("--mutating-only".to_string());
            }
            if args
                .get("asar_surface")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                cli.push("--asar-surface".to_string());
            }
            if args
                .get("ipc_graph")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                cli.push("--ipc-graph".to_string());
            }
            if args
                .get("semantic")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                cli.push("--semantic".to_string());
            }
            if args
                .get("rpc_com_alpc")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                cli.push("--rpc-com-alpc".to_string());
            }
            if args
                .get("fw_surface")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                cli.push("--fw-surface".to_string());
            }
            if args.get("ioctl").and_then(Value::as_bool).unwrap_or(false) {
                cli.push("--ioctl".to_string());
            }
            if args.get("pipes").and_then(Value::as_bool).unwrap_or(false) {
                cli.push("--pipes".to_string());
            }
            if args
                .get("candidates")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                cli.push("--candidates".to_string());
            }
            if args.get("jwt").and_then(Value::as_bool).unwrap_or(false) {
                cli.push("--jwt".to_string());
            }
            if args
                .get("secrets")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                cli.push("--secrets".to_string());
            }
            if let Some(df) = args
                .get("diff")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
            {
                cli.push("--diff".to_string());
                cli.push(df.trim().to_string());
            }
            if args.get("scrub").and_then(Value::as_bool).unwrap_or(false) {
                cli.push("--scrub".to_string());
            }
            run_self_captured(&cli, None)
        }
        "ap_query" => {
            let files: Vec<&str> = args
                .get("files")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
            if files.is_empty() {
                return (
                    false,
                    "Pass non-empty `files` array (e.g. ['t=data.xlsx']) to `ap_query`."
                        .to_string(),
                );
            }
            let mut cli = vec!["query".to_string()];
            for f in files {
                cli.push("-f".to_string());
                cli.push(f.to_string());
            }
            if args.get("schema").and_then(Value::as_bool).unwrap_or(false) {
                cli.push("--schema".to_string());
            }
            if args
                .get("format")
                .and_then(Value::as_str)
                .map(|s| s.eq_ignore_ascii_case("json"))
                .unwrap_or(false)
            {
                cli.push("--json".to_string());
            }
            if let Some(out_p) = args
                .get("out")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                cli.push("--out".to_string());
                cli.push(out_p.to_string());
            }
            if let Some(sql) = args
                .get("sql")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
            {
                cli.push(sql.to_string());
            }
            run_self_captured(&cli, None)
        }
        "ap_search" => {
            if crate::search::mcp_in_process_eligible(args) {
                let (ok, out) = crate::search::run_search_mcp_in_process(args);
                let capped = mcp_spill_or_inline(&out, "ap_search", mcp_inline_budget());
                record_sub("search", 0, capped.len() as u64, 0, 1, "mcp-search-inproc");
                return (ok, capped);
            }
            let ast_expr = args
                .get("ast")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let mut all_pats: Vec<String> = Vec::new();
            if let Some(p) = args
                .get("pattern")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                all_pats.push(p.to_string());
            }
            if let Some(arr) = args.get("patterns").and_then(Value::as_array) {
                for item in arr {
                    if let Some(s) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                        all_pats.push(s.to_string());
                    }
                }
            }
            if all_pats.is_empty() && ast_expr.is_none() {
                return (
                    false,
                    "Pass non-empty `pattern`, `patterns`, or `ast` to `ap_search`.".to_string(),
                );
            }
            let path = args.get("path").and_then(Value::as_str).unwrap_or(".");
            let first_pat = all_pats.first().cloned().unwrap_or_default();
            let mut cli = vec!["search".to_string()];
            if let Some(ae) = ast_expr {
                cli.push("--ast".to_string());
                cli.push(ae.to_string());
            }
            cli.push(first_pat);
            cli.push(path.to_string());
            if let Some(extra_paths) = args.get("paths").and_then(Value::as_array) {
                for item in extra_paths {
                    if let Some(p) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                        cli.push(p.to_string());
                    }
                }
            }
            for extra in all_pats.iter().skip(1) {
                cli.push("--pat".to_string());
                cli.push(extra.clone());
            }
            if let Some(ext) = args
                .get("ext")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                cli.push("--ext".to_string());
                cli.push(ext.to_string());
            }
            if args.get("pretty").and_then(Value::as_bool).unwrap_or(false) {
                cli.push("--pretty".to_string());
            }
            if args
                .get("multiline")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                cli.push("--multiline".to_string());
            }
            if args.get("block").and_then(Value::as_bool).unwrap_or(false) {
                cli.push("--block".to_string());
            }
            if let Some(ctx) = args.get("context").and_then(Value::as_u64) {
                if ctx > 0 {
                    cli.push("--context".to_string());
                    cli.push(ctx.to_string());
                }
            }
            if let Some(bc) = args.get("before_context").and_then(Value::as_u64) {
                if bc > 0 {
                    cli.push("--before-context".to_string());
                    cli.push(bc.to_string());
                }
            }
            if let Some(ac) = args.get("after_context").and_then(Value::as_u64) {
                if ac > 0 {
                    cli.push("--after-context".to_string());
                    cli.push(ac.to_string());
                }
            }
            if args
                .get("invert_match")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                cli.push("--invert-match".to_string());
            }
            if args
                .get("files_only")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                cli.push("--files-only".to_string());
            }
            if args.get("count").and_then(Value::as_bool).unwrap_or(false) {
                cli.push("--count".to_string());
            }
            if args
                .get("only_matching")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                cli.push("--only-matching".to_string());
            }
            if args.get("unique").and_then(Value::as_bool).unwrap_or(false) {
                cli.push("--unique".to_string());
            }
            if args
                .get("fixed_strings")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                cli.push("--fixed-strings".to_string());
            }
            if args
                .get("ignore_case")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                cli.push("--ignore-case".to_string());
            }
            if let Some(inc_arr) = args.get("include").and_then(Value::as_array) {
                for item in inc_arr {
                    if let Some(inc) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                        cli.push("--include".to_string());
                        cli.push(inc.to_string());
                    }
                }
            }
            if args
                .get("code_only")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                cli.push("--code-only".to_string());
            }
            if args
                .get("no_tests")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                cli.push("--no-tests".to_string());
            }
            if let Some(ex_arr) = args.get("exclude").and_then(Value::as_array) {
                for item in ex_arr {
                    if let Some(ex) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                        cli.push("--exclude".to_string());
                        cli.push(ex.to_string());
                    }
                }
            }
            if let Some(w) = args
                .get("width")
                .or_else(|| args.get("max_line_len"))
                .and_then(Value::as_u64)
            {
                if w > 0 {
                    cli.push("--width".to_string());
                    cli.push(w.to_string());
                }
            }
            if let Some(ar) = args.get("around").and_then(Value::as_u64) {
                if ar > 0 {
                    cli.push("--around".to_string());
                    cli.push(ar.to_string());
                }
            }
            if let Some(mh) = args
                .get("max_hits")
                .or_else(|| args.get("max"))
                .and_then(Value::as_u64)
            {
                if mh > 0 {
                    cli.push("--max-hits".to_string());
                    cli.push(mh.to_string());
                }
            }
            if let Some(pp) = args.get("per_pattern").and_then(Value::as_u64) {
                if pp > 0 {
                    cli.push("--per-pattern".to_string());
                    cli.push(pp.to_string());
                }
            }
            if args.get("json").and_then(Value::as_bool).unwrap_or(false) {
                cli.push("--json".to_string());
            }
            run_self_captured(&cli, None)
        }
        "ap_undo" => {
            let action = args
                .get("action")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            let mut cli = vec!["undo".to_string()];
            if action == "list" || args.get("list").and_then(Value::as_bool).unwrap_or(false) {
                cli.push("--list".to_string());
                cli.push("--json".to_string());
            } else if action == "save" {
                let lbl = args
                    .get("label")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim();
                if lbl.is_empty() {
                    return (
                        false,
                        "Pass non-empty `label` for `ap_undo(action='save')`.".to_string(),
                    );
                }
                cli.push("--save".to_string());
                cli.push(lbl.to_string());
                if let Some(cwd) = args.get("cwd").and_then(Value::as_str) {
                    if !cwd.trim().is_empty() {
                        cli.push("--cwd".to_string());
                        cli.push(cwd.to_string());
                    }
                }
                cli.push("--json".to_string());
                if let Some(arr) = args.get("files").and_then(Value::as_array) {
                    for f in arr {
                        if let Some(s) = f.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                            cli.push(s.to_string());
                        }
                    }
                }
            } else if action == "diff" {
                cli.push("--diff".to_string());
                if let Some(id_s) = args
                    .get("id")
                    .and_then(Value::as_str)
                    .or_else(|| args.get("label").and_then(Value::as_str))
                {
                    if !id_s.trim().is_empty() {
                        cli.push("--id".to_string());
                        cli.push(id_s.trim().to_string());
                    }
                }
                cli.push("--json".to_string());
            } else {
                if let Some(id_s) = args
                    .get("id")
                    .and_then(Value::as_str)
                    .or_else(|| args.get("label").and_then(Value::as_str))
                {
                    if !id_s.trim().is_empty() {
                        cli.push("--id".to_string());
                        cli.push(id_s.trim().to_string());
                    }
                }
                if args.get("keep").and_then(Value::as_bool).unwrap_or(false) {
                    cli.push("--keep".to_string());
                }
                cli.push("--json".to_string());
            }
            run_self_captured(&cli, None)
        }
        "ap_orient"
            if args.get("task").is_some()
                || args.get("failure").is_some()
                || args.get("if_id").is_some() =>
        {
            crate::focus::for_mcp(args)
        }
        "ap_orient" => {
            let root = args.get("path").and_then(Value::as_str).unwrap_or(".");
            let root_p = std::path::Path::new(root);
            if !root_p.exists() {
                return (false, format!("[atlas] path not found: {root}"));
            }
            let data = ap_atlas::scan_workspace(root_p, "", 35, 14);
            let raw_b = data.raw_bytes as u64;
            let map_txt = ap_atlas::render_atlas_md(&data);
            let pm = ap_atlas::product::build_product_map(root_p, ap_atlas::SKIP_DIRS);
            let prod_txt = ap_atlas::product::render_product_map(&pm);
            let out = format!("{map_txt}\n{prod_txt}");
            record_sub(
                "orient",
                raw_b.max(out.len() as u64),
                out.len() as u64,
                0,
                1,
                "mcp-orient",
            );
            (true, out)
        }
        "ap_edit" => {
            // The wrapper leaves no top-level writes for an older server to apply.
            let preview = args.get("preview").is_some();
            let args = if let Some(inner) = args.get("preview") {
                if args.as_object().map_or(0, |m| m.len()) != 1
                    || !inner.is_object()
                    || inner.get("preview").is_some()
                    || inner.get("run_tests").is_some()
                {
                    return (
                        false,
                        "Use preview alone with one edit request and no run_tests.".into(),
                    );
                }
                inner
            } else {
                args
            };
            if args.get("dry_run").is_some() {
                return (
                    false,
                    "Use the preview object alone for a read-only edit preview.".into(),
                );
            }
            let cwd = args.get("cwd").and_then(Value::as_str).unwrap_or(".");
            let run_tests = args
                .get("run_tests")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let mut ops = Vec::new();
            if let Some(writes) = args.get("writes").and_then(Value::as_array) {
                for w in writes {
                    if let (Some(p), Some(c)) = (
                        w.get("path").and_then(Value::as_str),
                        w.get("content").and_then(Value::as_str),
                    ) {
                        ops.push(json!({ "op": "write", "path": p, "content": c }));
                    }
                }
            }
            if let Some(edits) = args.get("edits").and_then(Value::as_array) {
                for e in edits {
                    let Some(p) = e.get("path").and_then(Value::as_str) else {
                        continue;
                    };
                    let Some(n) = e.get("new").and_then(Value::as_str) else {
                        continue;
                    };
                    if let Some(a) = e
                        .get("anchor")
                        .and_then(Value::as_str)
                        .filter(|s| !s.trim().is_empty())
                    {
                        ops.push(json!({ "op": "hashline", "path": p, "anchor": a, "new": n }));
                    } else if let Some(o) = e.get("old").and_then(Value::as_str) {
                        let mut op = json!({ "op": "replace", "path": p, "old": o, "new": n });
                        if let Some(lh) = e.get("line_hint").and_then(Value::as_str) {
                            if !lh.trim().is_empty() {
                                op["line_hint"] = Value::String(lh.trim().to_string());
                            }
                        }
                        if e.get("all").and_then(Value::as_bool).unwrap_or(false) {
                            op["all"] = Value::Bool(true);
                        }
                        ops.push(op);
                    }
                }
            }
            if let Some(appends) = args.get("appends").and_then(Value::as_array) {
                for a in appends {
                    if let (Some(p), Some(c)) = (
                        a.get("path").and_then(Value::as_str),
                        a.get("content").and_then(Value::as_str),
                    ) {
                        ops.push(json!({ "op": "append", "path": p, "content": c }));
                    }
                }
            }
            if let Some(symbols) = args.get("symbols").and_then(Value::as_array) {
                for s in symbols {
                    if let (Some(p), Some(sym)) = (
                        s.get("path").and_then(Value::as_str),
                        s.get("symbol").and_then(Value::as_str),
                    ) {
                        let mode = s
                            .get("mode")
                            .and_then(Value::as_str)
                            .unwrap_or("replace")
                            .trim()
                            .to_ascii_lowercase();
                        let op_name = match mode.as_str() {
                            "insert_after" | "insert-after" | "after" => "insert_after_symbol",
                            "insert_before" | "insert-before" | "before" => "insert_before_symbol",
                            "delete" | "remove" => "delete_symbol",
                            _ => "replace_symbol",
                        };
                        let c = s.get("content").and_then(Value::as_str).unwrap_or("");
                        if op_name != "delete_symbol"
                            && s.get("content").and_then(Value::as_str).is_none()
                        {
                            continue;
                        }
                        ops.push(json!({
                            "op": op_name,
                            "path": p,
                            "symbol": sym,
                            "new": c
                        }));
                    }
                }
            }
            if let Some(diff_raw) = args
                .get("diff")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
            {
                match ap_splice::patch::parse_edit_spec(diff_raw) {
                    Ok(parsed) => {
                        for p_op in parsed {
                            if let Ok(v) = serde_json::to_value(p_op) {
                                ops.push(v);
                            }
                        }
                    }
                    Err(e) => {
                        return (false, format!("[ap_edit] invalid `diff` patch: {e}"));
                    }
                }
            }
            if ops.is_empty() {
                return (
                    false,
                    "Provide at least one entry in `writes`, `edits`, `appends`, `symbols`, or `diff`."
                        .to_string(),
                );
            }
            let mut touched_for_undo = Vec::new();
            for item in &ops {
                if let Some(p) = item.get("path").and_then(Value::as_str) {
                    touched_for_undo.push(p.to_string());
                }
            }
            let n_ops = ops.len() as u32;
            let spec = json!({ "edits": ops }).to_string();
            let mut cli = vec![
                "splice".to_string(),
                "apply".to_string(),
                "--cwd".to_string(),
                cwd.to_string(),
                "--stdin".to_string(),
            ];
            if args
                .get("hashline")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                cli.push("--hashline".to_string());
            }
            if preview {
                cli.extend(["--dry-run".into(), "--json".into()]);
                return run_self_captured(&cli, Some(&spec));
            }
            let undo_snap =
                crate::undo::record_pre_edit_snapshot(std::path::Path::new(cwd), &touched_for_undo);
            if run_tests {
                cli.push("--test".to_string());
            }
            let (ok, mut out) = run_self_captured(&cli, Some(&spec));
            crate::workspace_cache::invalidate_paths(std::path::Path::new(cwd), &touched_for_undo);
            if ok {
                record_sub("edit", 0, 0, 0, n_ops, "mcp-edit");
                if let Some(ref snap) = undo_snap {
                    let warns = crate::undo::check_truncation_warnings(snap);
                    if !warns.is_empty() {
                        out.push('\n');
                        out.push_str(&warns.join("\n"));
                    }
                }
            } else if !out.contains(ap_sieve::error_hydrate::HYDRATE_HEADER) {
                let budget = mcp_inline_budget();
                let room = budget.saturating_sub(out.len());
                if room >= 120 {
                    let cache_reader =
                        |p: &std::path::Path| crate::workspace_cache::read_cached_bytes(p).ok();
                    if let Some(hyd) = ap_sieve::error_hydrate::hydrate_errors(
                        &out,
                        std::path::Path::new(cwd),
                        room.min(ap_sieve::error_hydrate::HYDRATE_BUDGET_BYTES),
                        Some(&cache_reader),
                    ) {
                        if !out.is_empty() && !out.ends_with('\n') {
                            out.push('\n');
                        }
                        out.push_str(&hyd);
                    }
                }
                out = mcp_spill_or_inline(&out, "ap_edit", budget);
            }
            (ok, out)
        }
        "ap_impact" => {
            let root = args.get("path").and_then(Value::as_str).unwrap_or(".");
            let root_p = std::path::Path::new(root);
            if !root_p.exists() {
                return (false, format!("[atlas] path not found: {root}"));
            }
            let file_arg = args
                .get("file")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            if !file_arg.is_empty() {
                let depth = args
                    .get("depth")
                    .and_then(Value::as_u64)
                    .map(|n| n as usize)
                    .unwrap_or(2);
                let dead = args.get("dead").and_then(Value::as_bool).unwrap_or(false);
                let rep = ap_atlas::deps::analyze_module_deps_with_opts(
                    root_p,
                    file_arg,
                    depth,
                    dead,
                    ap_atlas::SKIP_DIRS,
                );
                let out = ap_atlas::deps::render_deps_md(&rep);
                record_sub("impact", 0, out.len() as u64, 0, 1, "mcp-deps");
                return (true, out);
            }
            let sym = args
                .get("symbol")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            if sym.is_empty() {
                return (
                    false,
                    "Pass non-empty `symbol` or `file` to `ap_impact`.".to_string(),
                );
            }
            let rep = ap_atlas::impact::analyze_symbol_impact(
                root_p,
                &[sym.to_string()],
                ap_atlas::SKIP_DIRS,
            );
            let out = ap_atlas::impact::render_impact_md(&rep);
            record_sub("impact", 0, out.len() as u64, 0, 1, "mcp-impact");
            (true, out)
        }
        "ap_fuzz" => {
            let cwd = args.get("cwd").and_then(Value::as_str).unwrap_or(".");
            let mut cli = vec![
                "probe".to_string(),
                "fuzz".to_string(),
                "--cwd".to_string(),
                cwd.to_string(),
            ];
            if let Some(st) = args
                .get("start")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                cli.push("--start".to_string());
                cli.push(st.to_string());
            }
            if let Some(cc) = args
                .get("cli")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                cli.push("--cli".to_string());
                cli.push(cc.to_string());
            }
            if let Some(conc) = args.get("concurrency").and_then(Value::as_u64) {
                cli.push("--concurrency".to_string());
                cli.push(conc.to_string());
            }
            let (ok, out) = run_self_captured(&cli, None);
            record_sub("fuzz", 0, out.len() as u64, 0, 1, "mcp-fuzz");
            (ok, out)
        }
        "ap_mutate" => {
            let cwd = args.get("cwd").and_then(Value::as_str).unwrap_or(".");
            let target = args
                .get("target")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            if target.is_empty() {
                return (false, "Pass `target` file path to `ap_mutate`.".to_string());
            }
            let mut cli = vec![
                "probe".to_string(),
                "mutate".to_string(),
                target.to_string(),
                "--cwd".to_string(),
                cwd.to_string(),
            ];
            if let Some(tc) = args
                .get("test_cmd")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                cli.push("--test-cmd".to_string());
                cli.push(tc.to_string());
            }
            if let Some(mm) = args.get("max_mutants").and_then(Value::as_u64) {
                cli.push("--max-mutants".to_string());
                cli.push(mm.to_string());
            }
            let (ok, out) = run_self_captured(&cli, None);
            record_sub("mutate", 0, out.len() as u64, 0, 1, "mcp-mutate");
            (ok, out)
        }
        "ap_ui" => {
            let cwd = args.get("cwd").and_then(Value::as_str).unwrap_or(".");
            let mut cli = vec![
                "probe".to_string(),
                "ui".to_string(),
                "--cwd".to_string(),
                cwd.to_string(),
            ];
            if let Some(st) = args
                .get("start")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                cli.push("--start".to_string());
                cli.push(st.to_string());
            }
            if let Some(p) = args
                .get("path")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                cli.push("--path".to_string());
                cli.push(p.to_string());
            }
            if let Some(sc) = args
                .get("screenshot")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                cli.push("--screenshot".to_string());
                cli.push(sc.to_string());
            }
            let (ok, out) = run_self_captured(&cli, None);
            record_sub("ui", 0, out.len() as u64, 0, 1, "mcp-ui");
            (ok, out)
        }
        "ap_locate" => {
            let q = args
                .get("query")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            if q.is_empty() {
                return (false, "Pass non-empty `query` to `ap_locate`.".to_string());
            }
            let root = args.get("path").and_then(Value::as_str).unwrap_or(".");
            let root_p = std::path::Path::new(root);
            if !root_p.exists() {
                return (false, format!("[atlas] path not found: {root}"));
            }
            let top_k = args.get("top_k").and_then(Value::as_u64).unwrap_or(5) as usize;
            let rep = ap_atlas::locate::locate_faults(root_p, q, top_k);
            let out = ap_atlas::locate::render_locate_md(&rep);
            record_sub("locate", 0, out.len() as u64, 0, 1, "mcp-locate");
            (true, out)
        }
        "ap_exec" => {
            if args.get("compat").is_some() || args.get("expect").is_some() {
                if args["compat"] != "powershell-json"
                    || args.get("expect").is_some_and(|v| !v.is_string())
                    || args.as_object().is_some_and(|obj| {
                        obj.keys()
                            .any(|key| !matches!(key.as_str(), "compat" | "expect"))
                    })
                {
                    return (
                        false,
                        "Use compat=powershell-json with only an optional expect fingerprint."
                            .to_owned(),
                    );
                }
                let report = crate::compat::report(args["expect"].as_str());
                return (report["ok"] == true, report.to_string());
            }
            if args.get("argv").is_some() || args.get("stdin").is_some() {
                return run_program_request(args);
            }
            let cwd = args.get("cwd").and_then(Value::as_str).unwrap_or(".");
            let auto = auto_python(args);
            if let Some(names) = args.get("py_modules") {
                if !cfg!(windows) || !auto || !names.is_string() {
                    return (
                        false,
                        "py_modules needs Windows lang=py-auto and comma-separated import names."
                            .into(),
                    );
                }
            }
            if auto
                && (args.get("free_port").is_some()
                    || (args.get("base64").is_some() && args.get("command").is_some())
                    || args.get("timeout").is_some_and(|t| !t.is_u64()))
            {
                return (false, "py-auto takes one script (command or base64), optional cwd, timeout in seconds and scrub.".into());
            }
            let source = args.get("command").and_then(Value::as_str).unwrap_or("");
            let cmd = source.trim();
            let b64 = args
                .get("base64")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let lang = args
                .get("lang")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            if cmd.is_empty() && b64.is_none() {
                return (
                    false,
                    "Pass non-empty `command` or `base64` to `ap_exec`.".to_string(),
                );
            }
            let mut cli = vec!["exec".to_string(), "--cwd".to_string(), cwd.to_string()];
            let mut stdin_payload: Option<&str> = None;
            if let Some(l) = lang {
                cli.push("--lang".to_string());
                cli.push(l.to_string());
                if let Some(b) = b64 {
                    cli.push("--base64".to_string());
                    cli.push(b.to_string());
                } else {
                    cli.push("--run-stdin".to_string());
                    stdin_payload = Some(if auto { source } else { cmd });
                }
            } else if let Some(b) = b64 {
                cli.push("--base64".to_string());
                cli.push(b.to_string());
            } else {
                cli.push("-c".to_string());
                cli.push(cmd.to_string());
            }
            if let Some(t) = args.get("timeout").and_then(Value::as_u64) {
                cli.push("--timeout".to_string());
                cli.push(t.to_string());
            }
            if let Some(fp) = args.get("free_port").and_then(Value::as_u64) {
                cli.push("--free-port".to_string());
                cli.push(fp.to_string());
            }
            if args.get("scrub").and_then(Value::as_bool).unwrap_or(false) {
                cli.push("--scrub".to_string());
            }
            if auto {
                if let Some(names) = args.get("py_modules").and_then(Value::as_str) {
                    cli.push(format!("--py-modules={names}"));
                }
                cli.push("--json".into());
                return run_exec_receipt(&cli, stdin_payload);
            }
            let (ok, out) = run_self_captured(&cli, stdin_payload);
            (
                ok,
                mcp_spill_or_inline(&out, "ap_exec", mcp_inline_budget()),
            )
        }
        "ap_run_batch" => {
            let mut a = args.clone();
            if a.get("inline_budget").and_then(Value::as_u64).is_none() {
                a["inline_budget"] = json!(mcp_inline_budget());
            }
            let (ok, out) = crate::batch::run_batch_mcp(&a);
            record_sub("batch", 0, out.len() as u64, 0, 1, "mcp-run-batch");
            (ok, out)
        }
        "ap_smoke" => {
            let cwd = args.get("cwd").and_then(Value::as_str).unwrap_or(".");
            let steps: Vec<&str> = args
                .get("steps")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
            let spec_txt = steps.join("\n");
            let mut cli = vec![
                "probe".to_string(),
                "smoke".to_string(),
                "--cwd".to_string(),
                cwd.to_string(),
                "--stdin".to_string(),
            ];
            if let Some(st) = args
                .get("start")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
            {
                cli.push("--start".to_string());
                cli.push(st.to_string());
            }
            let (ok, out) = run_self_captured(&cli, Some(&spec_txt));
            record_sub("smoke", 0, 0, 1, 1, "mcp-smoke");
            (ok, out)
        }
        "ap_trace" => {
            let sym = args
                .get("symbol")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            let variants_sink = args
                .get("variants_sink")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let guard = args
                .get("guard")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let tainted_only = args
                .get("tainted_only")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let cross_contract = args
                .get("cross_contract")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let unguarded_only = args
                .get("unguarded_only")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let contract = args
                .get("contract")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let to_sink = args
                .get("to")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let include_sinks = args.get("sinks").and_then(Value::as_bool).unwrap_or(false);
            let path = args.get("path").and_then(Value::as_str).unwrap_or(".");
            let root_p = std::path::Path::new(path);
            if !root_p.exists() {
                return (false, format!("[atlas] path not found: {path}"));
            }
            if cross_contract {
                if variants_sink.is_some()
                    || to_sink.is_some()
                    || include_sinks
                    || guard.is_some()
                    || tainted_only
                {
                    return (
                        false,
                        "`cross_contract: true` cannot be combined with `variants_sink`, `to`, `sinks`, `guard`, or `tainted_only` in `ap_trace`.".to_string(),
                    );
                }
                let depth = args.get("depth").and_then(Value::as_u64).unwrap_or(4) as usize;
                let mut rep = ap_atlas::cross_contract::analyze_cross_contract(
                    root_p,
                    (!sym.is_empty()).then_some(sym),
                    contract,
                    depth,
                );
                if unguarded_only {
                    rep.cei_hazards.retain(|h| !h.reentrancy_guarded);
                }
                let out = ap_atlas::cross_contract::render_cross_contract_md(&rep);
                record_sub("trace", 0, out.len() as u64, 0, 1, "mcp-xcontract");
                return (true, out);
            }
            if variants_sink.is_some() {
                let rep = ap_atlas::variants::analyze_variants_with_opts(
                    root_p,
                    variants_sink,
                    (!sym.is_empty()).then_some(sym),
                    guard,
                    tainted_only,
                );
                let out = ap_atlas::variants::render_variants_md(&rep);
                record_sub("trace", 0, out.len() as u64, 0, 1, "mcp-variants");
                return (true, out);
            }
            if sym.is_empty() {
                return (
                    false,
                    "Pass non-empty `symbol`, `variants_sink`, or `cross_contract: true` to `ap_trace`.".to_string(),
                );
            }
            let depth = args.get("depth").and_then(Value::as_u64).unwrap_or(3) as usize;
            let rep = ap_atlas::trace::trace_symbol_chain_to_opts(
                root_p,
                sym,
                to_sink,
                include_sinks,
                tainted_only,
                depth,
            );
            let out = ap_atlas::trace::render_trace_md(&rep);
            record_sub("trace", 0, out.len() as u64, 0, 1, "mcp-trace");
            (true, out)
        }
        "ap_cdp" => {
            let host = args
                .get("host")
                .and_then(Value::as_str)
                .unwrap_or("127.0.0.1");
            let port = args.get("port").and_then(Value::as_u64).unwrap_or(9222);
            let mut cli = vec![
                "probe".into(),
                "cdp".into(),
                "--host".into(),
                host.into(),
                "--port".into(),
                port.to_string(),
            ];
            if let Some(dp) = args
                .get("diff_ports")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
            {
                cli.push("--diff-ports".into());
                cli.push(dp.trim().to_string());
            }
            if let Some(tids) = args
                .get("target_ids")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
            {
                cli.push("--target-ids".into());
                cli.push(tids.trim().to_string());
            }
            if args.get("list").and_then(Value::as_bool).unwrap_or(false) {
                cli.push("--list".into());
            }
            if let Some(t) = args
                .get("target")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                cli.push("--target".into());
                cli.push(t.into());
            }
            let mut eval_stdin_payload: Option<&str> = None;
            if let Some(ev) = args
                .get("eval")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                cli.push("--eval-stdin".into());
                eval_stdin_payload = Some(ev);
            }
            if args.get("audit").and_then(Value::as_bool).unwrap_or(false) {
                cli.push("--audit".into());
            }
            if let Some(sp) = args
                .get("screenshot")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                cli.push("--screenshot".into());
                cli.push(sp.into());
            }
            if let Some(wm) = args.get("watch_ms").and_then(Value::as_u64) {
                if wm > 0 {
                    cli.push("--watch-ms".into());
                    cli.push(wm.to_string());
                }
            }
            if let Some(er) = args.get("export_role") {
                if let Some(p) = er.as_u64() {
                    cli.push("--export-role".into());
                    cli.push(p.to_string());
                } else if er.as_bool() == Some(true) {
                    cli.push("--export-role".into());
                } else if let Some(s) = er.as_str().filter(|s| !s.trim().is_empty()) {
                    cli.push("--export-role".into());
                    cli.push(s.trim().to_string());
                }
            }
            if let Some(rn) = args
                .get("role_name")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
            {
                cli.push("--role-name".into());
                cli.push(rn.trim().to_string());
            }
            if let Some(org) = args
                .get("origin")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
            {
                cli.push("--origin".into());
                cli.push(org.trim().to_string());
            }
            if args.get("redact").and_then(Value::as_bool).unwrap_or(false) {
                cli.push("--redact".into());
            }
            run_self_captured(&cli, eval_stdin_payload)
        }
        "ap_http" => {
            let mut cli = vec!["probe".into(), "http".into()];
            if let Some(u) = args
                .get("url")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
            {
                cli.push(u.trim().to_string());
            }
            if let Some(m) = args
                .get("method")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
            {
                cli.push("-X".into());
                cli.push(m.trim().to_string());
            }
            if let Some(hdrs) = args.get("headers").and_then(Value::as_array) {
                for h in hdrs.iter().filter_map(Value::as_str) {
                    cli.push("-H".into());
                    cli.push(h.to_string());
                }
            }
            if let Some(b) = args
                .get("body")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                cli.push("-d".into());
                cli.push(b.to_string());
            }
            if let Some(t) = args.get("timeout").and_then(Value::as_u64) {
                cli.push("--timeout".into());
                cli.push(t.to_string());
            }
            if args
                .get("insecure")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                cli.push("--insecure".into());
            }
            if args.get("follow").and_then(Value::as_bool).unwrap_or(false) {
                cli.push("--follow".into());
            }
            if let Some(vr) = args
                .get("vary_request")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
            {
                cli.push("--vary-request".into());
                cli.push(vr.trim().to_string());
            }
            if let Some(vf) = args
                .get("vary_field")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
            {
                cli.push("--vary-field".into());
                cli.push(vf.trim().to_string());
            }
            if let Some(av) = args
                .get("alt_value")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                cli.push("--alt-value".into());
                cli.push(av.to_string());
            }
            if let Some(rm) = args.get("rate_ms").and_then(Value::as_u64) {
                cli.push("--rate-ms".into());
                cli.push(rm.to_string());
            }
            if let Some(mv) = args.get("max_variants").and_then(Value::as_u64) {
                cli.push("--max-variants".into());
                cli.push(mv.to_string());
            }
            if args
                .get("dry_run")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                cli.push("--dry-run".into());
            }
            if let Some(ps) = args.get("principals").and_then(Value::as_array) {
                for p in ps.iter().filter_map(Value::as_str) {
                    cli.push("--principal".into());
                    cli.push(p.to_string());
                }
            }
            if let Some(cp) = args.get("cdp_cookies").and_then(Value::as_u64) {
                if cp > 0 && cp <= 65535 {
                    cli.push("--cdp-cookies".into());
                    cli.push(cp.to_string());
                }
            }
            if let Some(pcp) = args.get("principal_cdps").and_then(Value::as_array) {
                for p in pcp.iter().filter_map(Value::as_str) {
                    cli.push("--principal-cdp".into());
                    cli.push(p.to_string());
                }
            }
            if let Some(co) = args
                .get("cors_origin")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
            {
                cli.push("--cors-origin".into());
                cli.push(co.trim().to_string());
            }
            if let Some(sel) = args
                .get("select")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
            {
                cli.push("--select".into());
                cli.push(sel.trim().to_string());
            }
            if args
                .get("audit_headers")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                cli.push("--audit-headers".into());
            }
            if let Some(rc) = args.get("race").and_then(Value::as_u64) {
                if rc >= 2 {
                    cli.push("--race".into());
                    cli.push(rc.to_string());
                }
            }
            if args
                .get("mutate_matrix")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                cli.push("--mutate-matrix".into());
            }
            if let Some(ss) = args.get("sentinels").and_then(Value::as_array) {
                for s in ss.iter().filter_map(Value::as_str) {
                    if !s.trim().is_empty() {
                        cli.push("--sentinel".into());
                        cli.push(s.trim().to_string());
                    }
                }
            }
            if let Some(rvs) = args.get("role_vars").and_then(Value::as_array) {
                for rv in rvs.iter().filter_map(Value::as_str) {
                    if !rv.trim().is_empty() {
                        cli.push("--role-var".into());
                        cli.push(rv.trim().to_string());
                    }
                }
            }
            if let Some(ms) = args
                .get("methods")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                cli.push("--methods".into());
                cli.push(ms.to_string());
            }
            if args
                .get("cross_id")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                cli.push("--cross-id".into());
            }
            if let Some(vjf) = args
                .get("vary_json_field")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                cli.push("--vary-json-field".into());
                cli.push(vjf.to_string());
            }
            if let Some(fh) = args
                .get("from_har")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                cli.push("--from-har".into());
                cli.push(fh.to_string());
                if args
                    .get("fuzz_schema")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
                {
                    cli.push("--fuzz-schema".into());
                }
                return run_self_captured(&cli, None);
            }
            if let Some(rm) = args
                .get("roles_matrix")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                if rm.starts_with('{') {
                    cli.push("--roles-matrix".into());
                    cli.push("-".into());
                    return run_self_captured(&cli, Some(rm));
                }
                cli.push("--roles-matrix".into());
                cli.push(rm.to_string());
                return run_self_captured(&cli, None);
            }
            if let Some(fl) = args
                .get("flow")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                if fl.starts_with('[') || fl.starts_with('{') {
                    cli.push("--flow".into());
                    cli.push("-".into());
                    return run_self_captured(&cli, Some(fl));
                }
                cli.push("--flow".into());
                cli.push(fl.to_string());
                return run_self_captured(&cli, None);
            }
            let batch_lines: Vec<&str> = args
                .get("batch_requests")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
            if !batch_lines.is_empty() {
                cli.push("--batch-stdin".into());
                let payload = batch_lines.join("\n");
                run_self_captured(&cli, Some(&payload))
            } else {
                run_self_captured(&cli, None)
            }
        }
        "ap_ports" => {
            let mut cli = vec!["probe".into(), "ports".into()];
            if let Some(p) = args.get("port").and_then(Value::as_u64) {
                cli.push("--port".into());
                cli.push(p.to_string());
            }
            run_self_captured(&cli, None)
        }
        "ap_ps" => {
            let mut cli = vec!["probe".into(), "ps".into()];
            if let Some(f) = args
                .get("filter")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
            {
                cli.push("--filter".into());
                cli.push(f.to_string());
            }
            if let Some(pid) = args.get("pid").and_then(Value::as_u64) {
                cli.push("--pid".into());
                cli.push(pid.to_string());
            }
            if let Some(lim) = args.get("limit").and_then(Value::as_u64) {
                cli.push("--limit".into());
                cli.push(lim.to_string());
            }
            run_self_captured(&cli, None)
        }
        "ap_win" => {
            let mut cli = vec!["probe".into(), "win".into(), "--json".into()];
            if args.get("pipes").and_then(Value::as_bool) == Some(true) {
                cli.push("--pipes".into());
            }
            if let Some(rg) = args
                .get("reg")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
            {
                cli.push("--reg".into());
                cli.push(rg.to_string());
            }
            if let Some(ac) = args
                .get("acl")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
            {
                cli.push("--acl".into());
                cli.push(ac.to_string());
            }
            if args.get("services").and_then(Value::as_bool) == Some(true) {
                cli.push("--services".into());
            }
            if args.get("procs").and_then(Value::as_bool) == Some(true) {
                cli.push("--procs".into());
            }
            if args.get("all").and_then(Value::as_bool) == Some(true) {
                cli.push("--all".into());
            }
            if args.get("whoami").and_then(Value::as_bool) == Some(true) {
                cli.push("--whoami".into());
            }
            if let Some(sg) = args
                .get("sig")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
            {
                cli.push("--sig".into());
                cli.push(sg.to_string());
            }
            if let Some(wa) = args.get("weak_acl").and_then(Value::as_str) {
                cli.push("--weak-acl".into());
                if !wa.trim().is_empty() {
                    cli.push(wa.trim().to_string());
                }
            } else if args.get("weak_acl").and_then(Value::as_bool) == Some(true) {
                cli.push("--weak-acl".into());
            }
            if args.get("unquoted").and_then(Value::as_bool) == Some(true) {
                cli.push("--unquoted".into());
            }
            if args.get("com").and_then(Value::as_bool) == Some(true) {
                cli.push("--com".into());
            }
            if args.get("rpc").and_then(Value::as_bool) == Some(true) {
                cli.push("--rpc".into());
            }
            if args.get("non_ms").and_then(Value::as_bool) == Some(true) {
                cli.push("--non-ms".into());
            }
            if let Some(fl) = args
                .get("filter")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
            {
                cli.push("--filter".into());
                cli.push(fl.to_string());
            }
            if let Some(mx) = args.get("max").and_then(Value::as_u64) {
                cli.push("--max".into());
                cli.push(mx.to_string());
            }
            run_self_captured(&cli, None)
        }
        "ap_fs_diff" => {
            let dir = args.get("dir").and_then(Value::as_str).unwrap_or(".");
            let mut cli = vec!["probe".into(), "fs".into(), dir.into()];
            if let Some(r) = args.get("recent").and_then(Value::as_u64) {
                if r > 0 {
                    cli.push("--recent".into());
                    cli.push(r.to_string());
                }
            }
            if let Some(sn) = args
                .get("snapshot")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
            {
                cli.push("--snapshot".into());
                cli.push(sn.to_string());
            }
            if let Some(df) = args
                .get("diff")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
            {
                cli.push("--diff".into());
                cli.push(df.to_string());
            }
            if let Some(rc) = args
                .get("run")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
            {
                cli.push("--run".into());
                cli.push(rc.to_string());
            }
            run_self_captured(&cli, None)
        }
        "ap_tcp" => {
            let addr = args
                .get("addr")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            if addr.is_empty() {
                return (
                    false,
                    "Pass non-empty `addr` (host:port) to `ap_tcp`.".to_string(),
                );
            }
            let mut cli = vec!["probe".into(), "tcp".into(), addr.to_string()];
            if let Some(s) = args.get("send").and_then(Value::as_str) {
                cli.push("--send".into());
                cli.push(s.to_string());
            }
            if let Some(hx) = args
                .get("send_hex")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
            {
                cli.push("--send-hex".into());
                cli.push(hx.to_string());
            }
            if let Some(wm) = args.get("wait_ms").and_then(Value::as_u64) {
                cli.push("--wait-ms".into());
                cli.push(wm.to_string());
            }
            run_self_captured(&cli, None)
        }
        "ap_listen" => {
            let mut cli = vec!["probe".into(), "listen".into()];
            if let Some(p) = args.get("port").and_then(Value::as_u64) {
                cli.push("--port".into());
                cli.push(p.to_string());
            }
            if let Some(wm) = args.get("wait_ms").and_then(Value::as_u64) {
                cli.push("--wait-ms".into());
                cli.push(wm.to_string());
            }
            if let Some(mr) = args.get("max_reqs").and_then(Value::as_u64) {
                cli.push("--max-reqs".into());
                cli.push(mr.to_string());
            }
            if let Some(rc) = args
                .get("run")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
            {
                cli.push("--run".into());
                cli.push(rc.to_string());
            }
            run_self_captured(&cli, None)
        }
        "ap_ws" => {
            let url = args.get("url").and_then(Value::as_str).unwrap_or("").trim();
            let replay_har = args
                .get("replay_har")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            if url.is_empty() && replay_har.is_empty() {
                return (
                    false,
                    "Pass non-empty `url` (ws://...) or `replay_har` to `ap_ws`.".to_string(),
                );
            }
            let mut cli = vec!["probe".into(), "ws".into()];
            if !url.is_empty() {
                cli.push(url.to_string());
            }
            if !replay_har.is_empty() {
                cli.push("--replay-har".into());
                cli.push(replay_har.to_string());
            }
            if let Some(arr) = args.get("send").and_then(Value::as_array) {
                for m in arr.iter().filter_map(Value::as_str) {
                    cli.push("--send".into());
                    cli.push(m.to_string());
                }
            }
            if let Some(hdrs) = args.get("headers").and_then(Value::as_array) {
                for h in hdrs.iter().filter_map(Value::as_str) {
                    cli.push("-H".into());
                    cli.push(h.to_string());
                }
            }
            if let Some(wm) = args.get("wait_ms").and_then(Value::as_u64) {
                cli.push("--wait-ms".into());
                cli.push(wm.to_string());
            }
            if args
                .get("origin_matrix")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                cli.push("--origin-matrix".into());
            }
            if let Some(origs) = args.get("origins").and_then(Value::as_array) {
                for o in origs.iter().filter_map(Value::as_str) {
                    cli.push("--origin".into());
                    cli.push(o.to_string());
                }
            }
            run_self_captured(&cli, None)
        }
        "ap_tls" => {
            let addr = args
                .get("addr")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            if addr.is_empty() {
                return (
                    false,
                    "Pass non-empty `addr` (host:port) to `ap_tls`.".to_string(),
                );
            }
            let mut cli = vec!["probe".into(), "tls".into(), addr.to_string()];
            if let Some(s) = args
                .get("sni")
                .and_then(Value::as_str)
                .filter(|x| !x.is_empty())
            {
                cli.push("--sni".into());
                cli.push(s.to_string());
            }
            if let Some(t) = args.get("timeout").and_then(Value::as_u64) {
                cli.push("--timeout".into());
                cli.push(t.to_string());
            }
            run_self_captured(&cli, None)
        }
        "ap_baton_claim" => {
            let act = args
                .get("action")
                .and_then(Value::as_str)
                .unwrap_or("list")
                .to_ascii_lowercase();
            let mut cli = vec!["baton".into()];
            match act.as_str() {
                "claim" => {
                    let res = args.get("resource").and_then(Value::as_str).unwrap_or("");
                    let own = args.get("owner").and_then(Value::as_str).unwrap_or("");
                    if res.is_empty() || own.is_empty() {
                        return (
                            false,
                            "Pass `resource` and `owner` for action='claim'.".into(),
                        );
                    }
                    cli.extend(["claim".into(), res.into(), "--owner".into(), own.into()]);
                    if let Some(ttl) = args.get("ttl").and_then(Value::as_u64) {
                        cli.extend(["--ttl".into(), ttl.to_string()]);
                    }
                    if let Some(note) = args.get("note").and_then(Value::as_str) {
                        cli.extend(["--note".into(), note.into()]);
                    }
                }
                "release" => {
                    let res = args.get("resource").and_then(Value::as_str).unwrap_or("");
                    if res.is_empty() {
                        return (false, "Pass `resource` for action='release'.".into());
                    }
                    cli.extend(["release".into(), res.into()]);
                    if let Some(own) = args.get("owner").and_then(Value::as_str) {
                        cli.extend(["--owner".into(), own.into()]);
                    }
                }
                _ => cli.push("claims".into()),
            }
            run_self_captured(&cli, None)
        }
        "ap_baton_dedup" => {
            let q = args
                .get("query")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            let files: Vec<&str> = args
                .get("files")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
            if q.is_empty() || files.is_empty() {
                return (false, "Pass non-empty `query` and `files` array.".into());
            }
            let mut cli = vec!["baton".into(), "dedup".into(), q.to_string()];
            for f in files {
                cli.push(f.to_string());
            }
            if let Some(k) = args.get("top_k").and_then(Value::as_u64) {
                cli.extend(["-k".into(), k.to_string()]);
            }
            run_self_captured(&cli, None)
        }
        "ap_guard_pack" => {
            let raw_dir = args
                .get("dir")
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or("");
            if args
                .get("ai_surface")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                let dir = if raw_dir.is_empty() { "." } else { raw_dir };
                let cli = vec![
                    "guard".into(),
                    "ai-surface".into(),
                    dir.to_string(),
                    "--json".into(),
                ];
                return run_self_captured(&cli, None);
            }
            if raw_dir.is_empty() {
                return (
                    false,
                    "Pass non-empty `dir` to `ap_guard_pack` (or set `ai_surface: true`).".into(),
                );
            }
            let mut cli = vec!["guard".into(), "pack".into(), raw_dir.to_string()];
            if let Some(ml) = args.get("max_lines").and_then(Value::as_u64) {
                cli.extend(["--max-lines".into(), ml.to_string()]);
            }
            if let Some(hdrs) = args.get("require_headers").and_then(Value::as_array) {
                for h in hdrs.iter().filter_map(Value::as_str) {
                    cli.extend(["--require-header".into(), h.to_string()]);
                }
            }
            run_self_captured(&cli, None)
        }
        "ap_diff_audit" => {
            let cwd = args.get("cwd").and_then(Value::as_str).unwrap_or(".");
            let rep = ap_guard::diff_audit::audit_git_diff(std::path::Path::new(cwd));
            let ok = rep.findings.is_empty();
            let js = serde_json::to_string_pretty(&json!({
                "ok": ok,
                "is_git_repo": rep.is_git_repo,
                "files_changed": rep.files_changed,
                "lines_added": rep.lines_added,
                "lines_deleted": rep.lines_deleted,
                "findings": rep.findings,
            }))
            .unwrap_or_default();
            record_sub("diff-audit", 0, js.len() as u64, 0, 1, "mcp-diff-audit");
            (ok, js)
        }
        "ap_verify" => {
            let cwd = args.get("cwd").and_then(Value::as_str).unwrap_or(".");
            if args.get("plans").is_some()
                && args.get("last").and_then(Value::as_bool) != Some(true)
            {
                return (
                    false,
                    "Use last=true to match test plans without running them.".into(),
                );
            }
            if let Some(last) = args.get("last") {
                if !last.is_boolean()
                    || (last == true
                        && (args.get("deep").is_some_and(|v| v != false)
                            || args
                                .get("cwd")
                                .is_some_and(|v| v.as_str().map_or(true, |s| s.trim().is_empty()))))
                {
                    return (
                        false,
                        "Use last=true with only a valid project directory".into(),
                    );
                }
                if last == true {
                    return crate::check::last_for_mcp(cwd, args.get("plans"));
                }
            }
            let (_, prod_json) = run_self_captured(
                &[
                    "atlas".into(),
                    "product".into(),
                    cwd.into(),
                    "--json".into(),
                ],
                None,
            );
            let mut mismatch_lines = Vec::new();
            if let Ok(pj) = serde_json::from_str::<Value>(&prod_json) {
                if let Some(arr) = pj.get("contract_mismatches").and_then(Value::as_array) {
                    for m in arr {
                        if let Some(s) = m.as_str() {
                            mismatch_lines.push(format!("- [CONTRACT MISMATCH] {s}"));
                        }
                    }
                }
            }
            let mut v_args = vec!["guard".into(), "verify".into(), "--cwd".into(), cwd.into()];
            if args.get("deep").and_then(Value::as_bool).unwrap_or(false) {
                v_args.push("--deep".into());
            }
            let (g_ok, g_txt) = run_self_captured(&v_args, None);
            let ok = g_ok && mismatch_lines.is_empty();
            record_sub("verify", 0, 0, 0, 1, "mcp-verify");
            let combined = if mismatch_lines.is_empty() {
                g_txt
            } else {
                format!(
                    "Contract mismatches detected:\n{}\n{g_txt}",
                    mismatch_lines.join("\n")
                )
            };
            (ok, combined)
        }
        "ap_probe" => {
            let cwd = args.get("cwd").and_then(Value::as_str).unwrap_or(".");
            if let Some(code) = args
                .get("code")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
            {
                return run_self_captured(
                    &[
                        "probe".into(),
                        "run".into(),
                        "--cwd".into(),
                        cwd.into(),
                        "--stdin".into(),
                    ],
                    Some(code),
                );
            }
            if let Some(scmd) = args
                .get("sieve_cmd")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
            {
                return run_self_captured(
                    &[
                        "exec".into(),
                        "--cwd".into(),
                        cwd.into(),
                        "-c".into(),
                        scmd.into(),
                    ],
                    None,
                );
            }
            (
                false,
                "Pass `code` or `sieve_cmd` to `ap_probe`.".to_string(),
            )
        }
        "ap_rename" => {
            let root = args.get("path").and_then(Value::as_str).unwrap_or(".");
            let root_p = std::path::Path::new(root);
            let dry_run = args
                .get("dry_run")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let run_tests = args
                .get("run_tests")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let rollback = args
                .get("rollback_on_test_fail")
                .and_then(Value::as_bool)
                .unwrap_or(false);

            let pattern = args
                .get("pattern")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            if !pattern.is_empty() {
                let Some(replacement) = args.get("replacement").and_then(Value::as_str) else {
                    return (
                        false,
                        "Pass `replacement` when using `pattern` in `ap_rename`.".to_string(),
                    );
                };
                let ext = args.get("ext").and_then(Value::as_str).unwrap_or("");
                let no_tests = args
                    .get("no_tests")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                if !dry_run {
                    let preview = ap_splice::rewrite::rewrite_pattern_workspace(
                        root_p,
                        pattern,
                        replacement,
                        ext,
                        no_tests,
                        true,
                        false,
                        "",
                        false,
                    );
                    if preview.ok && !preview.changes.is_empty() {
                        let touched: Vec<String> =
                            preview.changes.iter().map(|c| c.path.clone()).collect();
                        let _ = crate::undo::record_pre_edit_snapshot(root_p, &touched);
                    }
                }
                let rep = ap_splice::rewrite::rewrite_pattern_workspace(
                    root_p,
                    pattern,
                    replacement,
                    ext,
                    no_tests,
                    dry_run,
                    run_tests,
                    "",
                    rollback,
                );
                if rep.ok && !dry_run && rep.total_replacements > 0 {
                    record_sub("rewrite", 0, 0, 0, rep.files_changed as u32, "mcp-rewrite");
                }
                let js = serde_json::to_string_pretty(&rep).unwrap_or_default();
                return (rep.ok, js);
            }

            let old_name = args
                .get("old_name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            let new_name = args
                .get("new_name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            if old_name.is_empty() || new_name.is_empty() {
                return (
                    false,
                    "Pass non-empty `old_name` and `new_name` (or `pattern` and `replacement`) to `ap_rename`."
                        .to_string(),
                );
            }
            if !dry_run {
                let preview = ap_splice::rename::rename_symbol_workspace(
                    root_p, old_name, new_name, true, false, "", false,
                );
                if preview.ok && !preview.changes.is_empty() {
                    let touched: Vec<String> =
                        preview.changes.iter().map(|c| c.path.clone()).collect();
                    let _ = crate::undo::record_pre_edit_snapshot(root_p, &touched);
                }
            }
            let rep = ap_splice::rename::rename_symbol_workspace(
                root_p, old_name, new_name, dry_run, run_tests, "", rollback,
            );
            if rep.ok && !dry_run && rep.total_replacements > 0 {
                record_sub("rename", 0, 0, 0, rep.files_changed as u32, "mcp-rename");
            }
            let js = serde_json::to_string_pretty(&rep).unwrap_or_default();
            (rep.ok, js)
        }
        "ap_sieve" => {
            let action = args
                .get("action")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            let cwd = args.get("cwd").and_then(Value::as_str);
            match action.as_str() {
                "peek" => {
                    let id = args.get("id").and_then(Value::as_str).unwrap_or("").trim();
                    if id.is_empty() {
                        return (
                            false,
                            "Pass non-empty `id` for `ap_sieve` action='peek'.".to_string(),
                        );
                    }
                    let mut cli = vec!["sieve".into(), "peek".into(), id.into()];
                    if let Some(l) = args
                        .get("lines")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                    {
                        cli.push("--lines".into());
                        cli.push(l.into());
                    }
                    if let Some(g) = args
                        .get("grep")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                    {
                        cli.push("--grep".into());
                        cli.push(g.into());
                    }
                    if let Some(jp) = args
                        .get("json_path")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                    {
                        cli.push("--json-path".into());
                        cli.push(jp.into());
                    }
                    let explicit_max = args.get("max_chars").and_then(Value::as_u64);
                    if let Some(mc) = explicit_max {
                        cli.push("--max-chars".into());
                        cli.push(mc.to_string());
                    } else {
                        cli.push("--inline-budget".into());
                        cli.push(mcp_inline_budget().to_string());
                    }
                    if let Some(co) = args.get("char_offset").and_then(Value::as_u64) {
                        cli.push("--char-offset".into());
                        cli.push(co.to_string());
                    }
                    if args.get("raw").and_then(Value::as_bool) == Some(true) {
                        cli.push("--raw".into());
                    }
                    if args.get("pretty").and_then(Value::as_bool) == Some(true) {
                        cli.push("--pretty".into());
                    }
                    let (ok, out) = run_self_captured_in(cwd, &cli, None);
                    if explicit_max.is_some() {
                        (ok, out)
                    } else {
                        (ok, crate::batch::cap_inline_text(&out, mcp_inline_budget()))
                    }
                }
                "search" => {
                    let q = args
                        .get("query")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .trim();
                    if q.is_empty() {
                        return (
                            false,
                            "Pass non-empty `query` for `ap_sieve` action='search'.".to_string(),
                        );
                    }
                    let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(8) as usize;
                    let base_dir = std::env::var("SIEVE_HOME")
                        .ok()
                        .filter(|s| !s.trim().is_empty())
                        .map(std::path::PathBuf::from)
                        .unwrap_or_else(|| {
                            std::path::PathBuf::from(cwd.unwrap_or(".")).join(".sieve")
                        });
                    let (mut hits, mut elapsed_ms) = ap_sieve::search_archives(&base_dir, q, limit);
                    if hits.is_empty() {
                        if let Some(g) = ap_sieve::global_sieve_dir() {
                            if g != base_dir && g.join("index.sqlite").is_file() {
                                let (ghits, gms) = ap_sieve::search_archives(&g, q, limit);
                                if !ghits.is_empty() {
                                    hits = ghits;
                                    elapsed_ms = gms;
                                }
                            }
                        }
                    }
                    let js = serde_json::to_string_pretty(&json!({
                        "query": q,
                        "elapsed_ms": elapsed_ms,
                        "hits": hits,
                    }))
                    .unwrap_or_default();
                    (true, js)
                }
                "prune" => {
                    let mut cli = vec!["sieve".into(), "prune".into(), "--json".into()];
                    if let Some(mb) = args.get("max_mb").and_then(Value::as_u64) {
                        cli.push("--max-mb".into());
                        cli.push(mb.to_string());
                    }
                    if let Some(ah) = args.get("max_age_hours").and_then(Value::as_u64) {
                        cli.push("--max-age-hours".into());
                        cli.push(ah.to_string());
                    }
                    if args.get("vacuum").and_then(Value::as_bool) == Some(true) {
                        cli.push("--vacuum".into());
                    }
                    run_self_captured_in(cwd, &cli, None)
                }
                _ => (
                    false,
                    "Pass `action`: 'peek', 'search', or 'prune' to `ap_sieve`.".to_string(),
                ),
            }
        }
        "ap_baton" => {
            let action = args
                .get("action")
                .and_then(Value::as_str)
                .unwrap_or("resume")
                .trim()
                .to_ascii_lowercase();
            let cwd = args.get("cwd").and_then(Value::as_str);
            match action.as_str() {
                "resume" => {
                    let mut cli = vec!["baton".into(), "resume".into(), "--json".into()];
                    if args.get("with_graph").and_then(Value::as_bool).unwrap_or(false) {
                        cli.push("--with-graph".into());
                    }
                    if let Some(mt) = args.get("max_tokens").and_then(Value::as_u64) {
                        cli.push("--max-tokens".into());
                        cli.push(mt.to_string());
                    }
                    run_self_captured_in(cwd, &cli, None)
                }
                "set" => {
                    let mut cli = vec!["baton".into(), "set".into()];
                    if let Some(g) = args
                        .get("goal")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                    {
                        cli.push("--goal".into());
                        cli.push(g.into());
                    }
                    if let Some(cs) = args.get("constraints").and_then(Value::as_array) {
                        for c in cs {
                            if let Some(s) = c.as_str().filter(|s| !s.is_empty()) {
                                cli.push("--constraint".into());
                                cli.push(s.into());
                            }
                        }
                    }
                    if let Some(n) = args
                        .get("next")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                    {
                        cli.push("--next".into());
                        cli.push(n.into());
                    }
                    run_self_captured_in(cwd, &cli, None)
                }
                "fact" => {
                    let text = args
                        .get("text")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .trim();
                    if text.is_empty() {
                        return (
                            false,
                            "Pass non-empty `text` for `ap_baton` action='fact'.".to_string(),
                        );
                    }
                    let mut cli = vec!["baton".into(), "fact".into(), text.into()];
                    if let Some(r) = args
                        .get("ref")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                    {
                        cli.push("--ref".into());
                        cli.push(r.into());
                    }
                    run_self_captured_in(cwd, &cli, None)
                }
                "deadend" => {
                    let text = args
                        .get("text")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .trim();
                    if text.is_empty() {
                        return (
                            false,
                            "Pass non-empty `text` for `ap_baton` action='deadend'.".to_string(),
                        );
                    }
                    let mut cli = vec!["baton".into(), "deadend".into(), text.into()];
                    if let Some(r) = args
                        .get("reason")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                    {
                        cli.push("--reason".into());
                        cli.push(r.into());
                    }
                    run_self_captured_in(cwd, &cli, None)
                }
                "checkpoint" => {
                    let mut cli = vec!["baton".into(), "checkpoint".into()];
                    if let Some(n) = args
                        .get("note")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                    {
                        cli.push("--note".into());
                        cli.push(n.into());
                    }
                    run_self_captured_in(cwd, &cli, None)
                }
                "clear" => run_self_captured_in(cwd, &["baton".into(), "clear".into()], None),
                "observe" => {
                    let text = args
                        .get("text")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .trim();
                    if text.is_empty() {
                        return (
                            false,
                            "Pass non-empty `text` for `ap_baton` action='observe'.".to_string(),
                        );
                    }
                    let mut cli = vec!["baton".into(), "observe".into(), text.into(), "--json".into()];
                    if let Some(k) = args
                        .get("kind")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                    {
                        cli.push("--kind".into());
                        cli.push(k.into());
                    }
                    if let Some(r) = args
                        .get("ref")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                    {
                        cli.push("--ref".into());
                        cli.push(r.into());
                    }
                    if let Some(o) = args
                        .get("owner")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                    {
                        cli.push("--owner".into());
                        cli.push(o.into());
                    }
                    run_self_captured_in(cwd, &cli, None)
                }
                "hypothesis" => {
                    let text = args
                        .get("text")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .trim();
                    if text.is_empty() {
                        return (
                            false,
                            "Pass non-empty `text` for `ap_baton` action='hypothesis'.".to_string(),
                        );
                    }
                    let mut cli = vec![
                        "baton".into(),
                        "hypothesis".into(),
                        text.into(),
                        "--json".into(),
                    ];
                    for (k, flag) in [
                        ("evidence", "--evidence"),
                        ("assumptions", "--assumptions"),
                        ("depends_on", "--depends-on"),
                        ("triggers", "--triggers"),
                    ] {
                        if let Some(v) = args.get(k).and_then(Value::as_str).filter(|s| !s.is_empty()) {
                            cli.push(flag.into());
                            cli.push(v.into());
                        }
                    }
                    if let Some(fid) = args
                        .get("frontier_id")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                    {
                        cli.push("--frontier".into());
                        cli.push(fid.into());
                    }
                    if let Some(conf) = args.get("confidence").and_then(Value::as_f64) {
                        cli.push("--confidence".into());
                        cli.push(conf.to_string());
                    }
                    if let Some(o) = args
                        .get("owner")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                    {
                        cli.push("--owner".into());
                        cli.push(o.into());
                    }
                    if args.get("force").and_then(Value::as_bool).unwrap_or(false) {
                        cli.push("--force".into());
                    }
                    run_self_captured_in(cwd, &cli, None)
                }
                "revise" => {
                    let id = args.get("id").and_then(Value::as_str).unwrap_or("").trim();
                    if id.is_empty() {
                        return (
                            false,
                            "Pass non-empty `id` for `ap_baton` action='revise'.".to_string(),
                        );
                    }
                    let mut cli = vec!["baton".into(), "revise".into(), id.into(), "--json".into()];
                    for (k, flag) in [
                        ("status", "--status"),
                        ("text", "--statement"),
                        ("evidence", "--add-evidence"),
                        ("rebuttals", "--add-rebuttal"),
                        ("assumptions", "--add-assumption"),
                        ("constraint", "--constraint"),
                        ("reason", "--reason"),
                    ] {
                        if let Some(v) = args.get(k).and_then(Value::as_str).filter(|s| !s.is_empty()) {
                            cli.push(flag.into());
                            cli.push(v.into());
                        }
                    }
                    if let Some(conf) = args.get("confidence").and_then(Value::as_f64) {
                        cli.push("--confidence".into());
                        cli.push(conf.to_string());
                    }
                    run_self_captured_in(cwd, &cli, None)
                }
                "graph" => {
                    let mut cli = vec!["baton".into(), "graph".into(), "--json".into()];
                    if let Some(st) = args
                        .get("status")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                    {
                        cli.push("--status".into());
                        cli.push(st.into());
                    }
                    if args
                        .get("check_drift")
                        .and_then(Value::as_bool)
                        .unwrap_or(false)
                    {
                        cli.push("--check-drift".into());
                    }
                    if let Some(mt) = args.get("max_tokens").and_then(Value::as_u64) {
                        cli.push("--max-tokens".into());
                        cli.push(mt.to_string());
                    }
                    run_self_captured_in(cwd, &cli, None)
                }
                "promote" => {
                    let mut cli = vec!["baton".into(), "promote".into(), "--json".into()];
                    for (k, flag) in [("store", "--store"), ("scope", "--scope"), ("only", "--only")] {
                        if let Some(v) = args.get(k).and_then(Value::as_str).filter(|s| !s.is_empty()) {
                            cli.push(flag.into());
                            cli.push(v.into());
                        }
                    }
                    run_self_captured_in(cwd, &cli, None)
                }
                _ => (
                    false,
                    "Pass `action`: 'resume', 'set', 'fact', 'deadend', 'checkpoint', 'clear', 'observe', 'hypothesis', 'revise', 'graph', or 'promote'."
                        .to_string(),
                ),
            }
        }
        "ap_recall" => {
            let action = args
                .get("action")
                .and_then(Value::as_str)
                .unwrap_or("match")
                .trim()
                .to_ascii_lowercase();
            let cwd_p =
                std::path::Path::new(args.get("cwd").and_then(Value::as_str).unwrap_or("."));
            let store_opt = args
                .get("store")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(std::path::Path::new);
            let vp = ap_recall::resolve_vault_path(cwd_p, store_opt);
            if action == "sync" {
                let sync_target = args
                    .get("path")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(".");
                let globs: Vec<String> = if let Some(s) = args.get("glob").and_then(Value::as_str) {
                    s.split(',')
                        .map(str::trim)
                        .filter(|p| !p.is_empty())
                        .map(String::from)
                        .collect()
                } else if let Some(arr) = args.get("glob").and_then(Value::as_array) {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(str::trim))
                        .filter(|p| !p.is_empty())
                        .map(String::from)
                        .collect()
                } else {
                    Vec::new()
                };
                let scope = args.get("scope").and_then(Value::as_str).unwrap_or("");
                let kind = args
                    .get("kind")
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or("doc");
                let weight = args.get("weight").and_then(Value::as_f64).unwrap_or(1.0);
                let prune = args.get("prune").and_then(Value::as_bool).unwrap_or(false);
                return match ap_recall::sync_path(
                    &vp,
                    cwd_p,
                    std::path::Path::new(sync_target),
                    &globs,
                    scope,
                    kind,
                    weight,
                    prune,
                ) {
                    Ok(rep) => (true, serde_json::to_string_pretty(&rep).unwrap_or_default()),
                    Err(e) => (false, format!("recall sync failed: {e}")),
                };
            }
            if action == "sync_baton" {
                let baton_dir_opt = args
                    .get("baton_dir")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(std::path::Path::new);
                let scope = args.get("scope").and_then(Value::as_str).unwrap_or("");
                let only = args
                    .get("only")
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or("verified,falsified");
                return match ap_recall::sync_baton_graph(&vp, cwd_p, baton_dir_opt, scope, only) {
                    Ok(rep) => (true, serde_json::to_string_pretty(&rep).unwrap_or_default()),
                    Err(e) => (false, format!("recall sync_baton failed: {e}")),
                };
            }
            let Ok(conn) = ap_recall::open_vault(&vp) else {
                return (
                    false,
                    format!("Failed to open recall vault at {}", vp.display()),
                );
            };
            match action.as_str() {
                "match" | "query" => {
                    let q = args.get("query").and_then(Value::as_str).unwrap_or("");
                    let files_raw = args.get("files").and_then(Value::as_str).unwrap_or("");
                    let file_list: Vec<String> = files_raw
                        .split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(String::from)
                        .collect();
                    let top = args.get("top").and_then(Value::as_u64).unwrap_or(3) as usize;
                    let include_related =
                        args.get("related").and_then(Value::as_bool).unwrap_or(true);
                    let session = args.get("session").and_then(Value::as_str).unwrap_or("");
                    let kind_opt = args
                        .get("kind")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty());
                    let scope_opt = args
                        .get("scope")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty());
                    let max_chars =
                        args.get("max_chars").and_then(Value::as_u64).unwrap_or(0) as usize;
                    let budget_tokens =
                        args.get("budget_tokens").and_then(Value::as_u64).unwrap_or(0) as usize;
                    let eff_max_chars = if max_chars > 0 {
                        max_chars
                    } else if budget_tokens > 0 {
                        budget_tokens * 4
                    } else {
                        0
                    };
                    let reserve_negative = args
                        .get("reserve_negative")
                        .and_then(Value::as_u64)
                        .map(|n| n as usize);
                    let exclude_status = args
                        .get("exclude_status")
                        .and_then(Value::as_str)
                        .unwrap_or("obsolete");
                    let t_all = std::time::Instant::now();
                    match ap_recall::match_rules_iosm(
                        &conn,
                        cwd_p,
                        q,
                        &file_list,
                        top,
                        kind_opt,
                        scope_opt,
                        eff_max_chars,
                        reserve_negative,
                        exclude_status,
                    ) {
                        Ok((hits, _)) => {
                            let seed_ids: Vec<String> = hits.iter().map(|h| h.id.clone()).collect();
                            let related = if include_related && !seed_ids.is_empty() {
                                ap_recall::query_related_rules(&conn, &seed_ids, 3, exclude_status)
                                    .unwrap_or_default()
                            } else {
                                Vec::new()
                            };
                            if let Some(primary) = hits.first() {
                                let _ =
                                    ap_recall::record_session_access(&conn, session, &primary.id);
                            }
                            let elapsed_ms = t_all.elapsed().as_secs_f64() * 1000.0;
                            let negative_constraints: Vec<&ap_recall::RuleMatch> = hits
                                .iter()
                                .filter(|h| {
                                    let k = h.kind.to_ascii_lowercase();
                                    k.contains("negative")
                                        || k.contains("deadend")
                                        || k == "trap"
                                        || k == "blocker"
                                })
                                .collect();
                            let positive_rules: Vec<&ap_recall::RuleMatch> = hits
                                .iter()
                                .filter(|h| {
                                    let k = h.kind.to_ascii_lowercase();
                                    !(k.contains("negative")
                                        || k.contains("deadend")
                                        || k == "trap"
                                        || k == "blocker")
                                })
                                .collect();
                            (
                                true,
                                serde_json::to_string_pretty(&json!({
                                    "ok": true,
                                    "elapsed_ms": (elapsed_ms * 100.0).round() / 100.0,
                                    "negative_constraints": negative_constraints,
                                    "rules": positive_rules,
                                    "matches": hits,
                                    "related": related
                                }))
                                .unwrap_or_default(),
                            )
                        }
                        Err(e) => (false, format!("recall match failed: {e}")),
                    }
                }
                "get" => {
                    let id = args.get("id").and_then(Value::as_str).unwrap_or("").trim();
                    if id.is_empty() {
                        return (
                            false,
                            "Pass non-empty `id` for `ap_recall` action='get'.".to_string(),
                        );
                    }
                    let include_related =
                        args.get("related").and_then(Value::as_bool).unwrap_or(true);
                    let session = args.get("session").and_then(Value::as_str).unwrap_or("");
                    let exclude_status = args
                        .get("exclude_status")
                        .and_then(Value::as_str)
                        .unwrap_or("obsolete");
                    let t0 = std::time::Instant::now();
                    match ap_recall::get_rule(&conn, cwd_p, id) {
                        Ok(rule) => {
                            let related = if include_related {
                                ap_recall::query_related_rules(
                                    &conn,
                                    std::slice::from_ref(&rule.id),
                                    3,
                                    exclude_status,
                                )
                                .unwrap_or_default()
                            } else {
                                Vec::new()
                            };
                            let _ = ap_recall::record_session_access(&conn, session, &rule.id);
                            let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
                            (
                                true,
                                serde_json::to_string_pretty(&json!({
                                    "ok": true,
                                    "elapsed_ms": (elapsed_ms * 100.0).round() / 100.0,
                                    "rule": rule,
                                    "related": related
                                }))
                                .unwrap_or_default(),
                            )
                        }
                        Err(msg) => (false, format!("recall get failed: {msg}")),
                    }
                }
                "add" => {
                    let triggers = args
                        .get("triggers")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .trim();
                    let rule = args
                        .get("rule")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .trim();
                    if triggers.is_empty() || rule.is_empty() {
                        return (
                            false,
                            "Pass non-empty `triggers` and `rule` for `ap_recall` action='add'."
                                .to_string(),
                        );
                    }
                    let kind = args
                        .get("kind")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .unwrap_or("gotcha");
                    let source_file = args.get("file").and_then(Value::as_str).unwrap_or("");
                    let scope = args.get("scope").and_then(Value::as_str).unwrap_or("");
                    let weight = args.get("weight").and_then(Value::as_f64).unwrap_or(1.0);
                    let section = args.get("section").and_then(Value::as_str).unwrap_or("");
                    let cue = args
                        .get("cue")
                        .or_else(|| args.get("when"))
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let evidence = args.get("evidence").and_then(Value::as_str).unwrap_or("");
                    let constraint = args.get("constraint").and_then(Value::as_str).unwrap_or("");
                    let assumptions = args.get("assumptions").and_then(Value::as_str).unwrap_or("");
                    match ap_recall::add_rule_iosm_cued(
                        &conn,
                        cwd_p,
                        triggers,
                        rule,
                        kind,
                        source_file,
                        scope,
                        weight,
                        section,
                        cue,
                        evidence,
                        constraint,
                        assumptions,
                        "agent",
                        false,
                    ) {
                        Ok(id) => (
                            true,
                            serde_json::to_string_pretty(&json!({
                                "ok": true,
                                "id": id,
                                "kind": kind,
                                "triggers": triggers,
                                "file": source_file,
                                "scope": ap_recall::normalize_scopes(scope),
                                "weight": weight,
                                "section": section,
                                "cue": cue.trim(),
                            }))
                            .unwrap_or_default(),
                        ),
                        Err(e) => (false, format!("recall add failed: {e}")),
                    }
                }
                "link" => {
                    let from_id = args
                        .get("from_id")
                        .or_else(|| args.get("from"))
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .trim();
                    let to_id = args
                        .get("to_id")
                        .or_else(|| args.get("to"))
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .trim();
                    if from_id.is_empty() || to_id.is_empty() {
                        return (
                            false,
                            "Pass non-empty `from_id` and `to_id` for `ap_recall` action='link'."
                                .to_string(),
                        );
                    }
                    let weight = args.get("weight").and_then(Value::as_f64).unwrap_or(1.0);
                    let bidir = args
                        .get("bidirectional")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    match ap_recall::link_rules(&conn, from_id, to_id, weight, bidir) {
                        Ok(rep) => (true, serde_json::to_string_pretty(&rep).unwrap_or_default()),
                        Err(msg) => (false, format!("recall link failed: {msg}")),
                    }
                }
                "unlink" => {
                    let from_id = args
                        .get("from_id")
                        .or_else(|| args.get("from"))
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .trim();
                    let to_id = args
                        .get("to_id")
                        .or_else(|| args.get("to"))
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .trim();
                    if from_id.is_empty() || to_id.is_empty() {
                        return (
                            false,
                            "Pass non-empty `from_id` and `to_id` for `ap_recall` action='unlink'."
                                .to_string(),
                        );
                    }
                    let bidir = args
                        .get("bidirectional")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    match ap_recall::unlink_rules(&conn, from_id, to_id, bidir) {
                        Ok(rep) => (true, serde_json::to_string_pretty(&rep).unwrap_or_default()),
                        Err(msg) => (false, format!("recall unlink failed: {msg}")),
                    }
                }
                "verify" => {
                    let prune_stale = args
                        .get("prune_stale")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    match ap_recall::verify_vault(&conn, cwd_p, prune_stale) {
                        Ok(rep) => (true, serde_json::to_string_pretty(&rep).unwrap_or_default()),
                        Err(e) => (false, format!("recall verify failed: {e}")),
                    }
                }
                "feedback" => {
                    let id = args.get("id").and_then(Value::as_str).unwrap_or("").trim();
                    let outcome = args
                        .get("outcome")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .trim();
                    let note = args.get("note").and_then(Value::as_str).unwrap_or("");
                    if id.is_empty() || outcome.is_empty() {
                        return (
                            false,
                            "Pass non-empty `id` and `outcome` ('helpful'|'unhelpful'|'obsolete') for `ap_recall` action='feedback'."
                                .to_string(),
                        );
                    }
                    match ap_recall::record_feedback(&conn, id, outcome, note) {
                        Ok(rep) => (true, serde_json::to_string_pretty(&rep).unwrap_or_default()),
                        Err(e) => (false, format!("recall feedback failed: {e}")),
                    }
                }
                "stats" => match ap_recall::compute_stats(&conn) {
                    Ok(st) => (true, serde_json::to_string_pretty(&st).unwrap_or_default()),
                    Err(e) => (false, format!("recall stats failed: {e}")),
                },
                _ => (
                    false,
                    "Pass `action`: 'match', 'query', 'get', 'add', 'link', 'unlink', 'sync', 'feedback', 'sync_baton', 'stats', or 'verify' to `ap_recall`."
                        .to_string(),
                ),
            }
        }
        "ap_changes" => {
            let root = args.get("path").and_then(Value::as_str).unwrap_or(".");
            if let Some(hf) = args
                .get("history_file")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let hf_raw = std::path::Path::new(hf);
                let hf_p = if hf_raw.is_absolute() || hf_raw.exists() {
                    hf_raw.to_path_buf()
                } else {
                    std::path::Path::new(root).join(hf_raw)
                };
                if !hf_p.exists() {
                    return (false, format!("[atlas] history_file not found: {hf}"));
                }
                let symbol = args.get("symbol").and_then(Value::as_str);
                let lines = args.get("lines").and_then(Value::as_str);
                let limit = args
                    .get("limit")
                    .and_then(Value::as_u64)
                    .unwrap_or(8)
                    .clamp(1, 25) as usize;
                let rep = ap_atlas::history::analyze_file_history(&hf_p, symbol, lines, limit);
                let js = serde_json::to_string_pretty(&rep).unwrap_or_default();
                return (true, js);
            }
            let root_p = std::path::Path::new(root);
            if !root_p.exists() {
                return (false, format!("[atlas] path not found: {root}"));
            }
            let base = args.get("base").and_then(Value::as_str);
            let rep = ap_atlas::changes::analyze_git_changes(root_p, base, ap_atlas::SKIP_DIRS);
            let js = serde_json::to_string_pretty(&rep).unwrap_or_default();
            (true, js)
        }
        "ap_surface" => {
            let root = args.get("path").and_then(Value::as_str).unwrap_or(".");
            let root_p = std::path::Path::new(root);
            if !root_p.exists() {
                return (false, format!("[atlas] path not found: {root}"));
            }
            let max_files = args
                .get("max_files")
                .and_then(Value::as_u64)
                .unwrap_or(1500)
                .clamp(20, 10000) as usize;
            let max_per_axis = args
                .get("max_per_axis")
                .and_then(Value::as_u64)
                .unwrap_or(12)
                .clamp(1, 50) as usize;
            let include_vendor = args
                .get("include_vendor")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let include_binaries = args
                .get("include_binaries")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let mut excludes: Vec<String> = args
                .get("exclude")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default();
            if let Some(ef) = args
                .get("exclude_file")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                match ap_atlas::surface::load_exclude_file(std::path::Path::new(ef)) {
                    Ok(more) => excludes.extend(more),
                    Err(e) => {
                        return (false, format!("[atlas] cannot read exclude_file {ef}: {e}"))
                    }
                }
            }
            let diff_days = match args.get("diff_days") {
                Some(v) if !v.is_null() => {
                    let Some(n) = v.as_u64() else {
                        return (
                            false,
                            "[atlas] diff_days must be an integer >= 1".to_string(),
                        );
                    };
                    if n == 0 {
                        return (false, "[atlas] diff_days must be >= 1".to_string());
                    }
                    Some(n.min(u32::MAX as u64) as u32)
                }
                _ => None,
            };
            let diff_ref = args
                .get("diff_ref")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from);
            let diff_spec = (diff_days.is_some() || diff_ref.is_some()).then_some(
                ap_atlas::surface::SurfaceDiffSpec {
                    diff_days,
                    diff_ref,
                },
            );
            let enable_rules = args.get("rules").and_then(Value::as_bool).unwrap_or(false);
            let rulepack_p = args
                .get("rulepack")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(std::path::PathBuf::from);
            let engine_opt = if enable_rules || rulepack_p.is_some() {
                match ap_atlas::security_rules::SecurityRuleEngine::from_options(
                    true,
                    rulepack_p.as_deref(),
                ) {
                    Ok(eng) => Some(eng),
                    Err(e) => return (false, format!("[atlas] {e}")),
                }
            } else {
                None
            };
            let cbom_file = args
                .get("cbom_file")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty() && *s != "-");
            let enable_pqc =
                args.get("pqc").and_then(Value::as_bool).unwrap_or(false) || cbom_file.is_some();
            let map = match ap_atlas::surface::try_build_surface_map_with_rules_and_pqc(
                root_p,
                max_files,
                max_per_axis,
                include_vendor,
                include_binaries,
                &excludes,
                diff_spec.as_ref(),
                engine_opt.as_ref(),
                enable_pqc,
            ) {
                Ok(m) => m,
                Err(e) => return (false, format!("[atlas] {e}")),
            };
            if let Some(cf) = cbom_file {
                let cdx = ap_atlas::cbom::build_cyclonedx_cbom(&map.cbom_findings, root);
                if let Err(e) = ap_atlas::cbom::write_cbom_output(cf, &cdx) {
                    return (false, format!("[atlas] {e}"));
                }
            }
            let js = serde_json::to_string_pretty(&map).unwrap_or_default();
            record_sub("surface", 0, js.len() as u64, 0, 1, "mcp-surface");
            (true, js)
        }
        "ap_frontier" => {
            let cwd_str = args.get("cwd").and_then(Value::as_str).unwrap_or(".");
            let cwd = std::path::PathBuf::from(cwd_str);
            let store = args.get("store").and_then(Value::as_str);
            let store_path = ap_baton::frontier::resolve_store_path(&cwd, store);
            let action = args
                .get("action")
                .and_then(Value::as_str)
                .unwrap_or("status");
            let mut item_excludes: Vec<String> = args
                .get("exclude")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default();
            if let Some(ef) = args
                .get("exclude_file")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let ef_p = std::path::Path::new(ef);
                let resolved_ef = if ef_p.is_absolute() {
                    ef_p.to_path_buf()
                } else {
                    cwd.join(ef_p)
                };
                match ap_baton::frontier::load_exclude_file(&resolved_ef) {
                    Ok(more) => item_excludes.extend(more),
                    Err(e) => {
                        return (
                            false,
                            format!("[frontier] cannot read exclude_file {ef}: {e}"),
                        )
                    }
                }
            }
            if let Err(e) = ap_baton::frontier::validate_excludes(&item_excludes) {
                return (false, format!("[frontier] {e}"));
            }
            match action {
                "seed" => {
                    let seed_raw = if let Some(sp) = args
                        .get("scan_path")
                        .and_then(Value::as_str)
                        .filter(|s| !s.trim().is_empty())
                    {
                        let p = std::path::Path::new(sp);
                        if !p.exists() {
                            return (false, format!("[frontier] scan_path not found: {sp}"));
                        }
                        let map = match ap_atlas::surface::try_build_surface_map_with_excludes(
                            p,
                            1500,
                            12,
                            false,
                            false,
                            &item_excludes,
                        ) {
                            Ok(m) => m,
                            Err(e) => return (false, format!("[frontier] {e}")),
                        };
                        serde_json::to_string(&map).unwrap_or_default()
                    } else if let Some(tgt) = args
                        .get("target")
                        .and_then(Value::as_str)
                        .filter(|s| !s.trim().is_empty())
                    {
                        let ax = args
                            .get("axis")
                            .and_then(Value::as_str)
                            .unwrap_or("general");
                        let m = args.get("module").and_then(Value::as_str).unwrap_or("");
                        let n = args.get("note").and_then(Value::as_str).unwrap_or("");
                        json!([{"axis": ax, "target": tgt, "module": m, "note": n}]).to_string()
                    } else {
                        return (
                            false,
                            "Pass `scan_path` or `target` for `ap_frontier` action='seed'."
                                .to_string(),
                        );
                    };
                    let _lock = match ap_baton::frontier::acquire_file_lock(&store_path) {
                        Ok(g) => g,
                        Err(e) => return (false, format!("[frontier] lock failed: {e}")),
                    };
                    let mut state = match ap_baton::frontier::load_frontier_strict(&store_path) {
                        Ok(s) => s,
                        Err(e) => return (false, format!("[frontier] {e}")),
                    };
                    match ap_baton::frontier::seed_from_json_str_with_excludes(
                        &mut state,
                        &seed_raw,
                        &item_excludes,
                    ) {
                        Ok((added, skipped, filtered)) => {
                            if let Err(e) =
                                ap_baton::frontier::save_frontier_unlocked(&store_path, &mut state)
                            {
                                return (false, format!("[frontier] save failed: {e}"));
                            }
                            let out = json!({
                                "ok": true,
                                "added": added,
                                "skipped_existing": skipped,
                                "filtered_excluded": filtered,
                                "total": state.items.len(),
                                "summary": ap_baton::frontier::status_summary_json(&state, 5),
                            });
                            (true, serde_json::to_string_pretty(&out).unwrap_or_default())
                        }
                        Err(e) => (false, e),
                    }
                }
                "mark" => {
                    let q = args.get("query").and_then(Value::as_str).unwrap_or("");
                    let st_s = args.get("status").and_then(Value::as_str).unwrap_or("probed");
                    let rsn = args.get("reason").and_then(Value::as_str).unwrap_or("");
                    let rf = args.get("ref").and_then(Value::as_str).unwrap_or("");
                    let Some(status) = ap_baton::frontier::FrontierStatus::parse(st_s) else {
                        return (
                            false,
                            format!("Invalid status '{st_s}' (unvisited|probed|stopped|confirmed|deferred)"),
                        );
                    };
                    let _lock = match ap_baton::frontier::acquire_file_lock(&store_path) {
                        Ok(g) => g,
                        Err(e) => return (false, format!("[frontier] lock failed: {e}")),
                    };
                    let mut state = match ap_baton::frontier::load_frontier_strict(&store_path) {
                        Ok(s) => s,
                        Err(e) => return (false, format!("[frontier] {e}")),
                    };
                    let q_low = q.trim().to_ascii_lowercase();
                    let now = ap_baton::now_iso_utc();
                    let mut ids = Vec::new();
                    for it in &mut state.items {
                        let id_low = it.id.to_ascii_lowercase();
                        let tgt_low = it.target.to_ascii_lowercase();
                        if id_low == q_low
                            || id_low.starts_with(&q_low)
                            || (q_low.len() >= 4 && tgt_low.contains(&q_low))
                        {
                            it.status = status.clone();
                            if !rsn.trim().is_empty() {
                                it.reason = rsn.trim().chars().take(180).collect();
                            }
                            if !rf.trim().is_empty() {
                                it.evidence_ref = rf.trim().chars().take(120).collect();
                            }
                            it.updated_at = now.clone();
                            ids.push(it.id.clone());
                        }
                    }
                    if ids.is_empty() {
                        return (false, format!("[frontier] no item matched '{q}'"));
                    }
                    if let Err(e) =
                        ap_baton::frontier::save_frontier_unlocked(&store_path, &mut state)
                    {
                        return (false, format!("[frontier] save failed: {e}"));
                    }
                    (
                        true,
                        serde_json::to_string_pretty(&json!({
                            "ok": true,
                            "status": status.as_str(),
                            "matched": ids.len(),
                            "ids": ids,
                        }))
                        .unwrap_or_default(),
                    )
                }
                "next" => {
                    let state = match ap_baton::frontier::load_frontier_strict(&store_path) {
                        Ok(s) => s,
                        Err(e) => return (false, format!("[frontier] {e}")),
                    };
                    let top_k = args
                        .get("top_k")
                        .and_then(Value::as_u64)
                        .unwrap_or(5)
                        .clamp(1, 20) as usize;
                    let exclude: Vec<String> = args
                        .get("exclude_axes")
                        .and_then(Value::as_array)
                        .map(|a| {
                            a.iter()
                                .filter_map(|v| v.as_str().map(String::from))
                                .collect()
                        })
                        .unwrap_or_default();
                    let items = ap_baton::frontier::pick_next_diverse(&state, top_k, &exclude);
                    let summary = ap_baton::frontier::status_summary_json(&state, top_k);
                    (
                        true,
                        serde_json::to_string_pretty(&json!({
                            "ok": true,
                            "total": state.items.len(),
                            "unvisited": summary["unvisited"],
                            "unexplored_axes": summary["unexplored_axes"],
                            "explored_axes": summary["explored_axes"],
                            "items": items,
                        }))
                        .unwrap_or_default(),
                    )
                }
                "sync_stopped" => {
                    let files: Vec<String> = args
                        .get("text_files")
                        .and_then(Value::as_array)
                        .map(|a| {
                            a.iter()
                                .filter_map(|v| v.as_str().map(String::from))
                                .collect()
                        })
                        .unwrap_or_default();
                    let mut loaded = Vec::new();
                    for f in files {
                        if let Ok(txt) = std::fs::read_to_string(&f) {
                            let label = std::path::Path::new(&f)
                                .file_name()
                                .and_then(|s| s.to_str())
                                .unwrap_or("notes")
                                .to_string();
                            loaded.push((label, txt));
                        }
                    }
                    let _lock = match ap_baton::frontier::acquire_file_lock(&store_path) {
                        Ok(g) => g,
                        Err(e) => return (false, format!("[frontier] lock failed: {e}")),
                    };
                    let mut state = match ap_baton::frontier::load_frontier_strict(&store_path) {
                        Ok(s) => s,
                        Err(e) => return (false, format!("[frontier] {e}")),
                    };
                    let mut marked = 0usize;
                    for (label, txt) in &loaded {
                        marked +=
                            ap_baton::frontier::sync_stopped_from_text(&mut state, label, txt);
                    }
                    if marked > 0 {
                        if let Err(e) =
                            ap_baton::frontier::save_frontier_unlocked(&store_path, &mut state)
                        {
                            return (false, format!("[frontier] save failed: {e}"));
                        }
                    }
                    (
                        true,
                        serde_json::to_string_pretty(&json!({
                            "ok": true,
                            "newly_stopped": marked,
                            "total": state.items.len(),
                        }))
                        .unwrap_or_default(),
                    )
                }
                "status" => {
                    let state = match ap_baton::frontier::load_frontier_strict(&store_path) {
                        Ok(s) => s,
                        Err(e) => return (false, format!("[frontier] {e}")),
                    };
                    let top_k = args
                        .get("top_k")
                        .and_then(Value::as_u64)
                        .unwrap_or(5)
                        .clamp(1, 20) as usize;
                    let summary = ap_baton::frontier::status_summary_json(&state, top_k);
                    (true, serde_json::to_string_pretty(&summary).unwrap_or_default())
                }
                "coverage" | "challenge" => {
                    let state = match ap_baton::frontier::load_frontier_strict(&store_path) {
                        Ok(s) => s,
                        Err(e) => return (false, format!("[frontier] {e}")),
                    };
                    let top_k = args
                        .get("top_k")
                        .and_then(Value::as_u64)
                        .unwrap_or(5)
                        .clamp(1, 20) as usize;
                    let exclude: Vec<String> = args
                        .get("exclude_axes")
                        .and_then(Value::as_array)
                        .map(|a| {
                            a.iter()
                                .filter_map(|v| v.as_str().map(String::from))
                                .collect()
                        })
                        .unwrap_or_default();
                    let rep =
                        ap_baton::frontier::compute_coverage_report(&state, top_k, &exclude);
                    (true, serde_json::to_string_pretty(&rep).unwrap_or_default())
                }
                "ingest" => {
                    let kind_hint = args.get("kind").and_then(Value::as_str);
                    let raw = if let Some(pj) = args
                        .get("payload_json")
                        .and_then(Value::as_str)
                        .filter(|s| !s.trim().is_empty())
                    {
                        pj.to_string()
                    } else if let Some(ff) = args
                        .get("from_file")
                        .and_then(Value::as_str)
                        .filter(|s| !s.trim().is_empty())
                    {
                        match std::fs::read_to_string(ff) {
                            Ok(s) => s,
                            Err(e) => return (false, format!("[frontier] cannot read {ff}: {e}")),
                        }
                    } else {
                        return (
                            false,
                            "Pass `payload_json` or `from_file` for `ap_frontier` action='ingest'."
                                .to_string(),
                        );
                    };
                    let _lock = match ap_baton::frontier::acquire_file_lock(&store_path) {
                        Ok(g) => g,
                        Err(e) => return (false, format!("[frontier] lock failed: {e}")),
                    };
                    let mut state = match ap_baton::frontier::load_frontier_strict(&store_path) {
                        Ok(s) => s,
                        Err(e) => return (false, format!("[frontier] {e}")),
                    };
                    match ap_baton::frontier::ingest_tool_json_str_with_excludes(
                        &mut state,
                        &raw,
                        kind_hint,
                        &item_excludes,
                    ) {
                        Ok((detected_kind, added, skipped, filtered)) => {
                            if let Err(e) =
                                ap_baton::frontier::save_frontier_unlocked(&store_path, &mut state)
                            {
                                return (false, format!("[frontier] save failed: {e}"));
                            }
                            let cov = ap_baton::frontier::compute_coverage_report(&state, 5, &[]);
                            let out = json!({
                                "ok": true,
                                "detected_kind": detected_kind,
                                "added": added,
                                "skipped_existing": skipped,
                                "filtered_excluded": filtered,
                                "total": state.items.len(),
                                "store": store_path.to_string_lossy(),
                                "coverage_summary": cov,
                            });
                            (true, serde_json::to_string_pretty(&out).unwrap_or_default())
                        }
                        Err(e) => (false, e),
                    }
                }
                other => (
                    false,
                    format!("Unknown ap_frontier action '{other}' (use seed|mark|next|status|sync_stopped|coverage|challenge|ingest)"),
                ),
            }
        }
        "ap_discover" => {
            let query = args
                .get("query")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            let category = args
                .get("category")
                .and_then(Value::as_str)
                .unwrap_or("all")
                .trim()
                .to_ascii_lowercase();
            let include_schema = args
                .get("include_schema")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let limit = args
                .get("limit")
                .and_then(Value::as_u64)
                .unwrap_or(8)
                .clamp(1, 39) as usize;

            let q_tokens: Vec<&str> = query
                .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-'))
                .filter(|t| !t.is_empty())
                .collect();

            let wants_test = asks_for_test_location(&query, &q_tokens);
            let matches_category = |tname: &str, desc: &str| -> bool {
                match category.as_str() {
                    "" | "all" => true,
                    "read" => matches!(tname, "ap_read" | "ap_search" | "ap_query" | "ap_sieve"),
                    "orient" => matches!(
                        tname,
                        "ap_orient"
                            | "ap_surface"
                            | "ap_locate"
                            | "ap_trace"
                            | "ap_changes"
                            | "ap_impact"
                    ),
                    "edit" => matches!(tname, "ap_edit" | "ap_rename" | "ap_undo"),
                    "probe" => matches!(
                        tname,
                        "ap_smoke"
                            | "ap_ui"
                            | "ap_cdp"
                            | "ap_http"
                            | "ap_ws"
                            | "ap_tls"
                            | "ap_tcp"
                            | "ap_listen"
                            | "ap_ports"
                            | "ap_ps"
                            | "ap_win"
                            | "ap_fs_diff"
                            | "ap_mutate"
                            | "ap_fuzz"
                            | "ap_probe"
                    ),
                    "guard" => matches!(
                        tname,
                        "ap_verify"
                            | "ap_diff_audit"
                            | "ap_guard_pack"
                            | "ap_exec"
                            | "ap_run_batch"
                            | "ap_audit"
                    ),
                    "baton" => matches!(
                        tname,
                        "ap_baton"
                            | "ap_baton_claim"
                            | "ap_baton_dedup"
                            | "ap_frontier"
                            | "ap_recall"
                    ),
                    other => tname.contains(other) || desc.to_ascii_lowercase().contains(other),
                }
            };

            let catalog = mcp_tools_schema();
            let all_tools = catalog.as_array().map(Vec::as_slice).unwrap_or(&[]);
            let mut scored: Vec<(usize, Value)> = Vec::new();
            for tool in all_tools {
                let tname = tool.get("name").and_then(Value::as_str).unwrap_or("");
                let desc = tool
                    .get("description")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if !matches_category(tname, desc) {
                    continue;
                }
                let tname_low = tname.to_ascii_lowercase();
                let desc_low = desc.to_ascii_lowercase();
                let param_keys: Vec<String> = tool
                    .pointer("/inputSchema/properties")
                    .and_then(Value::as_object)
                    .map(|m| m.keys().cloned().collect())
                    .unwrap_or_default();
                let params_low = param_keys.join(" ").to_ascii_lowercase();

                let score = if wants_test && tname == "ap_orient" {
                    100
                } else if query.is_empty() {
                    1usize
                } else if q_tokens.is_empty() {
                    usize::from(desc_low.contains(&query))
                } else {
                    let mut sc = 0usize;
                    if tname_low == query {
                        sc += 50;
                    }
                    for tok in &q_tokens {
                        if tname_low.contains(tok) {
                            sc += 6;
                        }
                        if params_low.contains(tok) {
                            sc += 3;
                        }
                        if desc_low.contains(tok) {
                            sc += 2;
                        }
                    }
                    sc
                };
                if score == 0 {
                    continue;
                }
                let exact_name_hit = !query.is_empty() && tname_low == query;
                let mut entry = json!({
                    "name": tname,
                    "title": tool.get("title").and_then(Value::as_str).unwrap_or(""),
                    "description": desc,
                    "params": param_keys,
                });
                if include_schema || exact_name_hit {
                    if let Some(schema) = tool.get("inputSchema") {
                        entry["inputSchema"] = schema.clone();
                    }
                }
                scored.push((score, entry));
            }
            scored.sort_by(|a, b| {
                b.0.cmp(&a.0).then_with(|| {
                    a.1["name"]
                        .as_str()
                        .unwrap_or("")
                        .cmp(b.1["name"].as_str().unwrap_or(""))
                })
            });
            let selected: Vec<Value> = scored.into_iter().take(limit).map(|(_, v)| v).collect();
            (
                true,
                serde_json::to_string_pretty(&json!({
                    "ok": true,
                    "total_tools": all_tools.len(),
                    "matched": selected.len(),
                    "tools": selected,
                    "clientAudit": current_client_audit_snapshot(),
                }))
                .unwrap_or_default(),
            )
        }
        "ap_audit" => {
            let cross_contract = args
                .get("cross_contract")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let want_json = args.get("json").and_then(Value::as_bool).unwrap_or(false);
            if cross_contract {
                let path = args
                    .get("path")
                    .or_else(|| args.get("cwd"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(".");
                let root_p = std::path::Path::new(path);
                if !root_p.exists() {
                    return (false, format!("[audit] path not found: {path}"));
                }
                let symbol = args
                    .get("symbol")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let contract = args
                    .get("contract")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let depth = args.get("depth").and_then(Value::as_u64).unwrap_or(4) as usize;
                let unguarded_only = args
                    .get("unguarded_only")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let rep = crate::audit::audit_cross_contract(
                    root_p,
                    symbol,
                    contract,
                    depth,
                    unguarded_only,
                );
                let out = if want_json {
                    serde_json::to_string_pretty(&rep).unwrap_or_default()
                } else {
                    crate::audit::render_cross_contract_audit_md(&rep)
                };
                record_sub("audit", 0, out.len() as u64, 0, 1, "mcp-xcontract-audit");
                return (true, out);
            }
            let home_raw = args
                .get("home")
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or("");
            let explicit_home = !home_raw.is_empty();
            let home = if explicit_home {
                std::path::PathBuf::from(home_raw)
            } else {
                crate::audit::default_home_dir()
            };
            let max_sessions = args
                .get("max_sessions")
                .and_then(Value::as_u64)
                .unwrap_or(50)
                .clamp(1, 500) as usize;
            let compare = args
                .get("compare")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let no_cache = args
                .get("no_cache")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let rep =
                crate::audit::audit_home_ex(&home, max_sessions, compare, no_cache, explicit_home);
            (true, serde_json::to_string_pretty(&rep).unwrap_or_default())
        }
        "ap_call" => {
            let target = args
                .get("tool")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            if target.is_empty() {
                return (false, "Pass non-empty `tool` to `ap_call`.".to_string());
            }
            if target == "ap_call" {
                return (false, "Recursive `ap_call` is disallowed.".to_string());
            }
            let fwd_args = args.get("arguments").cloned().unwrap_or_else(|| json!({}));
            dispatch_tool_call(target, &fwd_args)
        }
        other => (false, format!("Unknown tool: {other}")),
    }
}

fn mcp_resources_list() -> Value {
    json!([
        {
            "uri": "ap://workspace/map",
            "name": "Workspace Structural Map",
            "description": "Live <25ms Tree-sitter workspace X-ray & product contract map for current directory",
            "mimeType": "text/markdown"
        },
        {
            "uri": "ap://baton/state",
            "name": "Compaction-Proof Task Baton",
            "description": "Current goal, constraints, verified facts, falsified dead-ends, and next step capsule",
            "mimeType": "application/json"
        },
        {
            "uri": "ap://stats/summary",
            "name": "Local Agent Efficiency Ledger",
            "description": "Offline coding-agent efficiency metrics, prevented shell crashes, and per-primitive breakdown",
            "mimeType": "application/json"
        }
    ])
}

fn read_mcp_resource(uri: &str) -> Result<Value, String> {
    let cwd = std::env::current_dir().unwrap_or_else(|_| std::path::PathBuf::from("."));
    match uri {
        "ap://workspace/map" => {
            let data = ap_atlas::scan_workspace(&cwd, "", 35, 14);
            let map_txt = ap_atlas::render_atlas_md(&data);
            let pm = ap_atlas::product::build_product_map(&cwd, ap_atlas::SKIP_DIRS);
            let prod_txt = ap_atlas::product::render_product_map(&pm);
            Ok(json!({
                "contents": [{
                    "uri": uri,
                    "mimeType": "text/markdown",
                    "text": format!("{map_txt}\n{prod_txt}")
                }]
            }))
        }
        "ap://baton/state" => {
            let base = ap_baton::baton_dir(&cwd);
            let mut st = ap_baton::load_state_strict(&base).map_err(|e| format!("[baton] {e}"))?;
            st.workspace = ap_baton::probe_workspace(&cwd);
            let txt = serde_json::to_string_pretty(&st).unwrap_or_else(|_| "{}".to_string());
            Ok(json!({
                "contents": [{
                    "uri": uri,
                    "mimeType": "application/json",
                    "text": txt
                }]
            }))
        }
        "ap://stats/summary" => {
            let (_, txt) = run_self_captured(&["stats".into(), "--json".into()], None);
            Ok(json!({
                "contents": [{
                    "uri": uri,
                    "mimeType": "application/json",
                    "text": txt
                }]
            }))
        }
        _ => Err(format!("Unknown resource URI: {uri}")),
    }
}

fn mcp_prompts_list() -> Value {
    json!([
        {
            "name": "orient-and-plan",
            "description": "Orient in an unfamiliar repository with 0 blind file reads, inspect blast radius, apply atomic edits, and verify with deep gates",
            "arguments": [
                { "name": "task", "description": "Engineering goal or change request", "required": false }
            ]
        },
        {
            "name": "safe-refactor",
            "description": "AST-exact multi-file symbol rename with blast-radius impact map, dry-run preview, atomic test rollback, and diff self-audit",
            "arguments": [
                { "name": "symbol", "description": "Existing symbol name to refactor", "required": true },
                { "name": "new_name", "description": "New symbol name (optional)", "required": false }
            ]
        },
        {
            "name": "debug-root-cause",
            "description": "Locate suspect functions via BM25+Tree-sitter, trace multi-hop call chains, verify with runtime probe, and lock in regression tests",
            "arguments": [
                { "name": "symptom", "description": "Error message, failing test, or bug symptom", "required": true }
            ]
        },
        {
            "name": "deepseek-lean-coding",
            "description": "High-efficiency coding loop tuned for interleaved-thinking models (e.g. DeepSeek Flash/Reasoner): single-pass orientation, zero re-read loops, atomic AST edits, and strict post-edit verification",
            "arguments": [
                { "name": "task", "description": "Software engineering objective", "required": true }
            ]
        },
        {
            "name": "pi-codemode-pipeline",
            "description": "Parallel QuickJS codemode pattern for Pi v1.5+ & DeepSeek Flash: collapse 5-8 serial discovery turns into 1 Promise.allSettled batch, filter large payloads in-sandbox, and persist branch state with store()/load()",
            "arguments": [
                { "name": "task", "description": "Engineering task or investigation goal", "required": true }
            ]
        }
    ])
}

fn get_mcp_prompt(name: &str, args: &Value) -> Result<Value, String> {
    match name {
        "orient-and-plan" => {
            let task = args
                .get("task")
                .and_then(Value::as_str)
                .unwrap_or("the requested engineering change");
            Ok(json!({
                "description": "Zero-blind-read orientation, atomic editing, and deep verification workflow",
                "messages": [{
                    "role": "user",
                    "content": {
                        "type": "text",
                        "text": format!("Execute `{task}` using ap primitives cleanly:\n1. Start with ap_orient(path, task) for relevant code and test candidates. Request the full map only if needed.\n2. Before changing shared symbols, call `ap_impact` or `ap_changes` to inspect downstream callers.\n3. Apply multi-file edits atomically with `ap_edit` (using `edits`, `symbols`, or `writes`).\n4. Run `ap_diff_audit` and `ap_verify` before concluding.")
                    }
                }]
            }))
        }
        "safe-refactor" => {
            let sym = args
                .get("symbol")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| "Missing required argument `symbol`".to_string())?;
            let target_clause = match args
                .get("new_name")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
            {
                Some(nn) => format!("to `{nn}`"),
                None => "safely across the workspace".to_string(),
            };
            Ok(json!({
                "description": "AST-exact multi-file refactoring workflow",
                "messages": [{
                    "role": "user",
                    "content": {
                        "type": "text",
                        "text": format!("Refactor `{sym}` {target_clause}:\n1. Run `ap_impact(symbol=\"{sym}\")` to inspect definitions, callers, and related tests.\n2. Preview the AST-exact rename via `ap_rename(..., dry_run=true)`.\n3. Apply with `ap_rename(..., run_tests=true, rollback_on_test_fail=true)`.\n4. Confirm zero regressions via `ap_changes` and `ap_diff_audit`.")
                    }
                }]
            }))
        }
        "debug-root-cause" => {
            let symptom = args
                .get("symptom")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| "Missing required argument `symptom`".to_string())?;
            Ok(json!({
                "description": "Structured root-cause localization and fix workflow",
                "messages": [{
                    "role": "user",
                    "content": {
                        "type": "text",
                        "text": format!("Diagnose and fix `{symptom}`:\n1. Run `ap_locate(query=\"{symptom}\")` to rank Top-K suspect functions.\n2. Trace callers/sinks with `ap_trace`.\n3. Reproduce with `ap_probe` or a focused test, apply fix via `ap_edit(run_tests=true)`, and verify via `ap_verify`.")
                    }
                }]
            }))
        }
        "deepseek-lean-coding" => {
            let task = args
                .get("task")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| "Missing required argument `task`".to_string())?;
            Ok(json!({
                "description": "Lean interleaved-thinking coding loop that prevents overthinking stalls and re-read loops",
                "messages": [{
                    "role": "user",
                    "content": {
                        "type": "text",
                        "text": format!("Complete `{task}` with concise, high-signal tool steps:\n1. Call ap_orient(path, task) once. Use the returned excerpts and test candidates before making more reads.\n2. Only for gaps, batch exact identifiers with ap_search or ap_locate.\n3. Commit to one atomic `ap_edit` (or `ap_rename` for refactors) with `run_tests=true` rather than spending >2 turns deliberating.\n4. Finish with `ap_diff_audit` + `ap_verify` and summarize verified results.")
                    }
                }]
            }))
        }
        "pi-codemode-pipeline" => {
            let task = args
                .get("task")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| "Missing required argument `task`".to_string())?;
            Ok(json!({
                "description": "Parallel QuickJS codemode execution blueprint for Pi v1.5+ and DeepSeek Flash",
                "messages": [{
                    "role": "user",
                    "content": {
                        "type": "text",
                        "text": format!("Use Pi `codemode` for `{task}`.\n1. Start with `tools.mcp__agent_primitives__ap_orient({{path: project, task: symbol}})`. Use the tool's `outputSchema` to read `structuredContent.matches` and `plans`. Any `previous.plans` indices describe prior passes only. Review cwd and argv before executing tests.\n2. If information is missing, batch independent reads with `Promise.allSettled` and inspect each result. Keep a short plan with `store('plan', ...)` and resume with `load('plan')`. Filter large `tools.bash` results (up to 1 MiB) inside `codemode` and return concise findings.\n3. Apply edits with `ap_edit` or `ap_rename`, then review the diff.\n4. Run authorized checks on the current changes. Use `ap check` to record a test and report its actual scope and failures.")
                    }
                }]
            }))
        }
        _ => Err(format!("Unknown prompt: {name}")),
    }
}

fn format_utc_iso8601_now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;

    // Howard Hinnant civil_from_days algorithm (proleptic Gregorian UTC)
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z")
}

fn strip_redaction_markers(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(start) = rest.find('[') {
        out.push_str(&rest[..start]);
        let after = &rest[start..];
        if (after.starts_with("[REDACTED") || after.starts_with("[INJECTION-DEFANGED"))
            && after.contains(']')
        {
            if let Some(end) = after.find(']') {
                rest = &after[end + 1..];
                continue;
            }
        }
        out.push('[');
        rest = &after[1..];
    }
    out.push_str(rest);
    out
}

fn looks_like_embedded_host_path(raw: &str) -> bool {
    let low = raw.to_ascii_lowercase();
    raw.contains('\\')
        || raw.starts_with('/')
        || raw.starts_with("~/")
        || raw.contains("..")
        || low.contains(":/")
        || low.contains(":\\")
        || low.contains("/users/")
        || low.contains("/home/")
        || low.contains("/root/")
        || low.contains("/etc/")
        || low.contains("/var/")
        || low.contains("/tmp/")
}

fn sanitize_mcp_slug(
    raw: Option<&str>,
    allow_plus: bool,
    max_len: usize,
    fallback: &str,
) -> String {
    let Some(input) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return fallback.to_string();
    };
    let mut candidate = if looks_like_embedded_host_path(input) {
        input
            .split(['/', '\\'])
            .rev()
            .map(str::trim)
            .find(|seg| {
                !seg.is_empty()
                    && *seg != "."
                    && *seg != ".."
                    && !(seg.len() == 2
                        && seg.as_bytes()[0].is_ascii_alphabetic()
                        && seg.as_bytes()[1] == b':')
            })
            .unwrap_or("")
            .to_string()
    } else {
        input.to_string()
    };
    candidate = ap_guard::audit_chain::sanitize_zero_pii_target(&candidate);
    candidate = strip_redaction_markers(&candidate);
    if matches!(
        candidate.to_ascii_lowercase().as_str(),
        "" | "unspecified" | "artifact" | "passwd" | "shadow" | "sudoers"
    ) {
        return fallback.to_string();
    }

    let mut slug = String::with_capacity(candidate.len().min(max_len));
    let mut prev_sep: Option<char> = None;
    for ch in candidate.chars() {
        let keep = ch.is_ascii_alphanumeric()
            || matches!(ch, '.' | '_' | '-')
            || (allow_plus && ch == '+');
        let mapped = if keep { ch } else { '-' };
        if matches!(mapped, '-' | '.') && prev_sep == Some(mapped) {
            continue;
        }
        prev_sep = if matches!(mapped, '-' | '.') {
            Some(mapped)
        } else {
            None
        };
        slug.push(mapped);
        if slug.len() >= max_len {
            break;
        }
    }
    let trimmed = slug.trim_matches(['-', '.', '_', '+']);
    if trimmed.is_empty() || !trimmed.chars().any(|c| c.is_ascii_alphanumeric()) {
        fallback.to_string()
    } else {
        trimmed.to_string()
    }
}

pub(crate) fn sanitize_mcp_client_name(raw: Option<&str>) -> String {
    sanitize_mcp_slug(raw, false, 48, "unknown-client")
}

pub(crate) fn sanitize_mcp_client_version(raw: Option<&str>) -> String {
    sanitize_mcp_slug(raw, true, 32, "unknown")
}

pub(crate) fn sanitize_mcp_tool_label(raw: &str) -> String {
    sanitize_mcp_slug(Some(raw), false, 48, "unknown-tool")
}

pub(crate) fn resolve_mcp_audit_chain_path_from_val(raw: Option<&str>) -> Option<PathBuf> {
    let trimmed = raw?.trim();
    if trimmed.is_empty()
        || trimmed == "0"
        || trimmed.eq_ignore_ascii_case("false")
        || trimmed.eq_ignore_ascii_case("off")
    {
        return None;
    }
    if trimmed == "1" || trimmed.eq_ignore_ascii_case("true") {
        return Some(
            crate::audit::default_home_dir()
                .join(".ap")
                .join("mcp_audit.chain.jsonl"),
        );
    }
    Some(PathBuf::from(trimmed))
}

pub(crate) fn resolve_mcp_audit_chain_path_env() -> Option<PathBuf> {
    let val = std::env::var("AP_MCP_AUDIT_CHAIN").ok();
    resolve_mcp_audit_chain_path_from_val(val.as_deref())
}

pub(crate) fn compute_mcp_call_digest_sha256(client: &str, tool: &str, ok: bool) -> String {
    let payload = serde_json::to_vec(&json!([client, tool, ok])).unwrap_or_default();
    let mut hasher = Sha256::new();
    hasher.update(&payload);
    format!("{:x}", hasher.finalize())
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct McpClientCounters {
    pub version: String,
    pub calls: u64,
    pub errors: u64,
    pub denied: u64,
    pub tools_used: BTreeSet<String>,
}

#[derive(Debug, Clone)]
pub(crate) struct McpSessionState {
    pub active_client: String,
    // Only an exact, known client declaration can be used for aggregate timing.
    stats_client: Option<&'static str>,
    pub active_version: String,
    pub clients: BTreeMap<String, McpClientCounters>,
    pub audit_chain_override: Option<Option<PathBuf>>,
    pub chain_appended: u64,
    pub chain_errors: u64,
    pub last_chain_error_kind: Option<String>,
}

impl Default for McpSessionState {
    fn default() -> Self {
        Self::new()
    }
}

impl McpSessionState {
    pub fn new() -> Self {
        let mut clients = BTreeMap::new();
        clients.insert(
            "unknown-client".to_string(),
            McpClientCounters {
                version: "unknown".to_string(),
                ..Default::default()
            },
        );
        Self {
            active_client: "unknown-client".to_string(),
            stats_client: None,
            active_version: "unknown".to_string(),
            clients,
            audit_chain_override: None,
            chain_appended: 0,
            chain_errors: 0,
            last_chain_error_kind: None,
        }
    }

    #[cfg(test)]
    pub fn with_audit_chain_path(path: Option<PathBuf>) -> Self {
        let mut s = Self::new();
        s.audit_chain_override = Some(path);
        s
    }

    fn effective_audit_chain_path(&self) -> Option<PathBuf> {
        match &self.audit_chain_override {
            Some(opt) => opt.clone(),
            None => resolve_mcp_audit_chain_path_env(),
        }
    }

    pub fn capture_initialize(&mut self, req: &Value) {
        let raw_name = req
            .pointer("/params/clientInfo/name")
            .and_then(Value::as_str);
        let raw_ver = req
            .pointer("/params/clientInfo/version")
            .and_then(Value::as_str);
        self.stats_client = raw_name.and_then(crate::stats::declared_mcp_harness);
        let name = sanitize_mcp_client_name(raw_name);
        let ver = sanitize_mcp_client_version(raw_ver);
        self.active_client = name.clone();
        self.active_version = ver.clone();
        let entry = self.clients.entry(name).or_default();
        entry.version = ver;
    }

    pub fn record_tool_call(&mut self, raw_tool: &str, ok: bool, denied: bool) {
        let client = self.active_client.clone();
        let ver = self.active_version.clone();
        let tool = sanitize_mcp_tool_label(raw_tool);
        {
            let entry = self.clients.entry(client.clone()).or_default();
            if entry.version.is_empty() {
                entry.version = ver;
            }
            entry.calls = entry.calls.saturating_add(1);
            if !ok || denied {
                entry.errors = entry.errors.saturating_add(1);
            }
            if denied {
                entry.denied = entry.denied.saturating_add(1);
            }
            entry.tools_used.insert(tool.clone());
        }

        if let Some(chain_path) = self.effective_audit_chain_path() {
            let effective_ok = ok && !denied;
            let grade = if effective_ok {
                "OK"
            } else if denied {
                "DENIED"
            } else {
                "ERR"
            };
            let draft = ap_guard::audit_chain::AuditChainDraft {
                ts_utc: format_utc_iso8601_now(),
                event: "mcp_tool_call".to_string(),
                target: format!("{client}:{tool}"),
                grade: grade.to_string(),
                digest_sha256: compute_mcp_call_digest_sha256(&client, &tool, effective_ok),
            };
            // Fail-open append: never crash or block MCP tool calls, and never leak raw OS paths.
            match ap_guard::audit_chain::append_chain_entry(&chain_path, &draft) {
                Ok(_) => {
                    self.chain_appended = self.chain_appended.saturating_add(1);
                    self.last_chain_error_kind = None;
                }
                Err(err) => {
                    self.chain_errors = self.chain_errors.saturating_add(1);
                    let kind = if err.contains("tampered audit chain") {
                        "tampered_chain"
                    } else if err.contains("parent-directory traversal") || err.contains("symlink")
                    {
                        "unsafe_chain_path"
                    } else {
                        "append_failed"
                    };
                    self.last_chain_error_kind = Some(kind.to_string());
                }
            }
        }
    }

    pub fn client_audit_json(&self) -> Value {
        let active = self
            .clients
            .get(&self.active_client)
            .cloned()
            .unwrap_or_default();
        let mut per_client = serde_json::Map::new();
        for (cname, c) in &self.clients {
            if cname == "unknown-client" && c.calls == 0 && self.active_client != "unknown-client" {
                continue;
            }
            per_client.insert(
                cname.clone(),
                json!({
                    "version": c.version,
                    "calls": c.calls,
                    "errors": c.errors,
                    "denied": c.denied,
                    "tools_used": c.tools_used,
                }),
            );
        }
        let chain_enabled = self.effective_audit_chain_path().is_some();
        json!({
            "clientName": self.active_client,
            "clientVersion": self.active_version,
            "calls": active.calls,
            "errors": active.errors,
            "denied": active.denied,
            "toolsUsed": active.tools_used,
            "auditChainEnabled": chain_enabled,
            "chainAppended": self.chain_appended,
            "chainErrors": self.chain_errors,
            "lastChainErrorKind": self.last_chain_error_kind,
            "clients": Value::Object(per_client),
        })
    }
}

#[cfg(test)]
fn default_mcp_session() -> &'static Mutex<McpSessionState> {
    static SESSION: OnceLock<Mutex<McpSessionState>> = OnceLock::new();
    SESSION.get_or_init(|| Mutex::new(McpSessionState::new()))
}

fn latest_audit_snapshot_slot() -> &'static Mutex<Value> {
    static SNAP: OnceLock<Mutex<Value>> = OnceLock::new();
    SNAP.get_or_init(|| Mutex::new(McpSessionState::new().client_audit_json()))
}

fn sync_client_audit_snapshot(session: &McpSessionState) -> Value {
    let snap = session.client_audit_json();
    if let Ok(mut guard) = latest_audit_snapshot_slot().lock() {
        *guard = snap.clone();
    }
    snap
}

fn current_client_audit_snapshot() -> Value {
    latest_audit_snapshot_slot()
        .lock()
        .map(|g| g.clone())
        .unwrap_or_else(|_| McpSessionState::new().client_audit_json())
}

#[cfg(test)]
fn handle_rpc_request(req: &Value, cfg: &McpFilterConfig) -> Option<Value> {
    let mut guard = default_mcp_session()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    handle_rpc_request_with_session(req, cfg, &mut guard)
}

pub(crate) fn handle_rpc_request_with_session(
    req: &Value,
    cfg: &McpFilterConfig,
    session: &mut McpSessionState,
) -> Option<Value> {
    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
    let id_opt = req.get("id").cloned();

    // Notifications have no `id` and expect no response
    id_opt.as_ref()?;
    let id = id_opt.unwrap();

    match method {
        "initialize" => {
            session.capture_initialize(req);
            let client_audit = sync_client_audit_snapshot(session);
            let client_proto = req
                .pointer("/params/protocolVersion")
                .and_then(Value::as_str)
                .unwrap_or("2025-11-25");
            let negotiated_proto = match client_proto {
                "2025-11-25" | "2025-06-18" | "2025-03-26" | "2024-11-05" => client_proto,
                _ => "2025-11-25",
            };
            let exposed = mcp_tools_for_config(cfg);
            let tool_count = exposed.as_array().map(Vec::len).unwrap_or(0);
            let prefix_sha256 = compute_tools_prefix_sha256(&exposed);
            Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": negotiated_proto,
                    "capabilities": {
                        "tools": {},
                        "resources": {},
                        "prompts": {}
                    },
                    "serverInfo": {
                        "name": "agent-primitives",
                        "title": "Agent Primitives",
                        "version": env!("CARGO_PKG_VERSION"),
                        "description": "Pure-Rust single-binary universal execution core & 39-tool MCP server",
                        "websiteUrl": "https://github.com/xgbtxy/ap",
                        "profile": cfg.label(),
                        "toolCount": tool_count,
                        "prefixSha256": prefix_sha256,
                        "clientAudit": client_audit
                    }
                }
            }))
        }
        "ping" => Some(json!({ "jsonrpc": "2.0", "id": id, "result": {} })),
        "tools/list" => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "tools": mcp_tools_for_config(cfg)
            }
        })),
        "resources/list" => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": { "resources": mcp_resources_list() }
        })),
        // Clients can enumerate both collections when resources are advertised.
        // All ap URIs are fixed, so there is no template page to follow.
        "resources/templates/list" => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": { "resourceTemplates": [] }
        })),
        "resources/read" => {
            let uri = req
                .pointer("/params/uri")
                .and_then(Value::as_str)
                .unwrap_or("");
            match read_mcp_resource(uri) {
                Ok(res) => Some(json!({ "jsonrpc": "2.0", "id": id, "result": res })),
                Err(msg) => Some(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": { "code": -32602, "message": msg }
                })),
            }
        }
        "prompts/list" => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": { "prompts": mcp_prompts_list() }
        })),
        "prompts/get" => {
            let pname = req
                .pointer("/params/name")
                .and_then(Value::as_str)
                .unwrap_or("");
            let pargs = req
                .pointer("/params/arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            match get_mcp_prompt(pname, &pargs) {
                Ok(res) => Some(json!({ "jsonrpc": "2.0", "id": id, "result": res })),
                Err(msg) => Some(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": { "code": -32602, "message": msg }
                })),
            }
        }
        "tools/call" => {
            let tname = req
                .pointer("/params/name")
                .and_then(Value::as_str)
                .unwrap_or("");
            // Enforce fail-closed allowlist for `--tools` custom lists AND restrictive `scoped`/`audit` profiles.
            // (`full`, `core`, and `deferred` intentionally allow dynamic specialist dispatch via `ap_call`.)
            let enforced_allow: Option<Vec<String>> = if let Some(ref allow) = cfg.custom_tools {
                Some(allow.clone())
            } else if matches!(cfg.profile, McpProfile::Scoped | McpProfile::Audit) {
                Some(
                    mcp_tools_for_profile(cfg.profile)
                        .as_array()
                        .map(|arr| {
                            arr.iter()
                                .filter_map(|t| t.get("name").and_then(Value::as_str))
                                .map(str::to_string)
                                .collect()
                        })
                        .unwrap_or_default(),
                )
            } else {
                None
            };
            if let Some(ref allow) = enforced_allow {
                if !allow.iter().any(|x| x == tname) {
                    session.record_tool_call(tname, false, true);
                    sync_client_audit_snapshot(session);
                    return Some(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": {
                            "code": -32602,
                            "message": format!("Tool '{tname}' is not permitted by active MCP profile '{}'", cfg.label())
                        }
                    }));
                }
                if tname == "ap_call" {
                    let inner = req
                        .pointer("/params/arguments/tool")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .unwrap_or("");
                    if inner.is_empty() || !allow.iter().any(|x| x == inner) {
                        let audit_tool = if inner.is_empty() { tname } else { inner };
                        session.record_tool_call(audit_tool, false, true);
                        sync_client_audit_snapshot(session);
                        return Some(json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "error": {
                                "code": -32602,
                                "message": format!("Nested tool '{inner}' is missing or not permitted by active MCP profile '{}'", cfg.label())
                            }
                        }));
                    }
                }
            }
            let mut targs = req
                .pointer("/params/arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            if let Value::Object(ref mut map) = targs {
                // Invalid mode selectors must never fall back to another operation.
                let program = tname == "ap_exec"
                    && ["argv", "stdin", "py_modules"]
                        .iter()
                        .any(|k| map.contains_key(*k));
                let task_request = tname == "ap_orient"
                    && (map.contains_key("task")
                        || map.contains_key("failure")
                        || map.contains_key("if_id"));
                map.retain(|k, v| {
                    program
                        || !v.is_null()
                        || (tname == "ap_exec" && matches!(k.as_str(), "compat" | "expect"))
                        || (tname == "ap_edit" && matches!(k.as_str(), "preview" | "dry_run"))
                        || (task_request
                            && matches!(k.as_str(), "path" | "task" | "failure" | "if_id"))
                });
            }
            sync_client_audit_snapshot(session);
            let t0 = std::time::Instant::now();
            let (ok, mut text) = dispatch_tool_call(tname, &targs);
            let elapsed_ms = t0.elapsed().as_millis() as u64;
            let guard_denied = !ok && (text.contains("[GUARD BLOCKED") || text.contains("BLOCKED"));
            session.record_tool_call(tname, ok, guard_denied);
            let updated_audit = sync_client_audit_snapshot(session);
            if ok && tname == "ap_discover" {
                if let Ok(Value::Object(mut disc_obj)) = serde_json::from_str::<Value>(&text) {
                    disc_obj.insert("clientAudit".to_string(), updated_audit);
                    if let Ok(pretty) = serde_json::to_string_pretty(&disc_obj) {
                        text = pretty;
                    }
                }
            }
            // The client receives error details. Keep paths and source text out of stats.

            let scoped = |v: &Value| v.get("task").is_some() || v.get("failure").is_some();
            let event_name = if tname == "ap_orient" && scoped(&targs) {
                "ap_orient.task"
            } else if tname == "ap_call"
                && targs["tool"].as_str().map(str::trim) == Some("ap_orient")
                && scoped(&targs["arguments"])
            {
                "ap_call.orient.task"
            } else if ok && tname == "ap_edit" && targs.get("preview").is_some() {
                "ap_edit.preview"
            } else {
                tname
            };
            let mut result = json!({
                "content": [{ "type": "text", "text": text }],
                "isError": !ok
            });
            if ok {
                let trimmed = text.trim();
                let mut populated = false;
                if trimmed.starts_with('{') || trimmed.starts_with('[') {
                    if let Ok(parsed) = serde_json::from_str::<Value>(trimmed) {
                        match parsed {
                            Value::Object(_) => {
                                if text.len() > RECALL_TEXT_LIMIT {
                                    if let Some(view) =
                                        recall_text(tname, &targs, &parsed, RECALL_TEXT_LIMIT)
                                    {
                                        result["content"][0]["text"] = view.into();
                                    }
                                }
                                result["structuredContent"] = parsed;
                                populated = true;
                            }
                            Value::Array(_) => {
                                result["structuredContent"] =
                                    json!({ "ok": true, "items": parsed });
                                populated = true;
                            }
                            _ => {}
                        }
                    }
                }
                if !populated {
                    result["structuredContent"] = json!({ "ok": true, "text": text });
                }
            } else {
                // Nonzero exit still carries an exec receipt, including via ap_call.
                let returns_receipt =
                    |args: &Value| args.get("argv").is_some() || auto_python(args);
                let direct = (tname == "ap_exec" && returns_receipt(&targs))
                    || (tname == "ap_call"
                        && targs["tool"].as_str().map(str::trim) == Some("ap_exec")
                        && returns_receipt(&targs["arguments"]));
                result["structuredContent"] = direct
                    .then(|| serde_json::from_str::<Value>(&text).ok())
                    .flatten()
                    .filter(|r| r["ok"] == false)
                    .unwrap_or_else(|| json!({"ok": false, "error": text, "text": text}));
            }
            crate::stats::record_mcp(
                event_name,
                result["content"][0]["text"]
                    .as_str()
                    .map_or(text.len(), str::len) as u64,
                ok,
                elapsed_ms,
                session.stats_client,
            );
            Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": result
            }))
        }
        _ => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {
                "code": -32601,
                "message": format!("Method not found: {method}")
            }
        })),
    }
}

pub fn inspect_mcp_tools(cli_profile: &str, cli_tools: &str, as_json: bool) -> i32 {
    let cfg = match McpFilterConfig::resolve(cli_profile, cli_tools) {
        Ok(c) => c,
        Err(msg) => {
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({ "ok": false, "error": msg }))
                        .unwrap_or_default()
                );
            } else {
                eprintln!("[ap mcp] {msg}");
            }
            return 2;
        }
    };
    let tools = mcp_tools_for_config(&cfg);
    let serialized = serde_json::to_string(&tools).unwrap_or_default();
    let schema_bytes = serialized.len();
    let est_schema_tokens = schema_bytes.div_ceil(4);
    let prefix_sha256 = compute_tools_prefix_sha256(&tools);
    let entries: Vec<Value> = tools
        .as_array()
        .map(|arr| {
            arr.iter()
                .map(|t| {
                    let name = t.get("name").and_then(Value::as_str).unwrap_or("");
                    let b = serde_json::to_string(t).map(|s| s.len()).unwrap_or(0);
                    json!({ "name": name, "schema_bytes": b, "est_tokens": b.div_ceil(4) })
                })
                .collect()
        })
        .unwrap_or_default();
    let full_bytes = serde_json::to_string(&mcp_tools_schema())
        .map(|s| s.len())
        .unwrap_or(1)
        .max(1);
    let reduction_pct =
        ((1.0 - (schema_bytes as f64 / full_bytes as f64)).max(0.0) * 1000.0).round() / 10.0;

    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "ok": true,
                "profile": cfg.label(),
                "custom_tools": cfg.custom_tools,
                "tool_count": entries.len(),
                "schema_bytes": schema_bytes,
                "est_schema_tokens": est_schema_tokens,
                "schema_reduction_vs_full_pct": reduction_pct,
                "prefix_sha256": prefix_sha256,
                "tools": entries,
            }))
            .unwrap_or_default()
        );
        return 0;
    }

    let short_hash = prefix_sha256.get(..16).unwrap_or(&prefix_sha256);
    println!(
        "[ap mcp] profile={} | tools={} | schema={} B (~{} tok, -{:.1}% vs full) | prefix_sha256={}",
        cfg.label(),
        entries.len(),
        schema_bytes,
        est_schema_tokens,
        reduction_pct,
        short_hash
    );
    for e in &entries {
        println!(
            "  - {:<18} {:>5} B (~{:>3} tok)",
            e["name"].as_str().unwrap_or(""),
            e["schema_bytes"].as_u64().unwrap_or(0),
            e["est_tokens"].as_u64().unwrap_or(0)
        );
    }
    0
}

pub fn run_mcp_stdio() -> i32 {
    run_mcp_stdio_with_config("", "")
}

pub fn run_mcp_stdio_with_profile(cli_profile: &str) -> i32 {
    run_mcp_stdio_with_config(cli_profile, "")
}

pub fn run_mcp_stdio_with_config(cli_profile: &str, cli_tools: &str) -> i32 {
    let cfg = match McpFilterConfig::resolve(cli_profile, cli_tools) {
        Ok(c) => c,
        Err(msg) => {
            eprintln!("[ap mcp] {msg}");
            return 2;
        }
    };
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = stdin.lock();
    let mut writer = stdout.lock();
    let mut session = McpSessionState::new();

    loop {
        let mut line = String::new();
        match reader.read_line(&mut line) {
            Ok(0) => break, // EOF
            Ok(_) => {}
            Err(_) => break,
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        // Mode A: LSP-style `Content-Length: N` framing
        if trimmed.to_ascii_lowercase().starts_with("content-length:") {
            let len: usize = trimmed
                .split_once(':')
                .and_then(|(_, v)| v.trim().parse().ok())
                .unwrap_or(0);
            loop {
                let mut hdr = String::new();
                if reader.read_line(&mut hdr).unwrap_or(0) == 0 || hdr.trim().is_empty() {
                    break;
                }
            }
            if len == 0 {
                continue;
            }
            let mut body = vec![0u8; len];
            if reader.read_exact(&mut body).is_err() {
                break;
            }
            if let Ok(req) = serde_json::from_slice::<Value>(&body) {
                if let Some(resp) = handle_rpc_request_with_session(&req, &cfg, &mut session) {
                    let s = resp.to_string();
                    let _ = write!(writer, "Content-Length: {}\r\n\r\n{}", s.len(), s);
                    let _ = writer.flush();
                }
            }
            continue;
        }

        // Mode B: Standard MCP 2024-11-05 / 2025-03-26 newline-delimited JSON-RPC
        if let Ok(req) = serde_json::from_str::<Value>(trimmed) {
            if let Some(resp) = handle_rpc_request_with_session(&req, &cfg, &mut session) {
                let _ = writeln!(writer, "{resp}");
                let _ = writer.flush();
            }
        }
    }
    0
}

#[cfg(test)]
mod mcp_schema_tests {
    use super::*;

    fn estimate_pi_codemode_tokens(tools: &[Value]) -> usize {
        // Approximate Pi `pi-codemode` `declarations.js` output:
        // per tool: `/** <desc> */\n<name>(input: { <fields> }): Promise<...>;`
        // When properties have no `description`, fields emit on compact single lines (~22 chars each)
        // vs multi-line JSDoc blocks (~110+ chars each).
        let mut chars = 0usize;
        for t in tools {
            let name = t.get("name").and_then(Value::as_str).unwrap_or("");
            let desc = t.get("description").and_then(Value::as_str).unwrap_or("");
            chars += name.len() + desc.len() + 36;
            if let Some(Value::Object(props)) = t.pointer("/inputSchema/properties") {
                for (k, pv) in props {
                    chars += k.len() + 18;
                    if let Some(pd) = pv.get("description").and_then(Value::as_str) {
                        chars += pd.len() + 16;
                    }
                }
            }
        }
        chars.div_ceil(4)
    }

    #[test]
    fn full_37_tool_mcp_catalog_fits_within_pi_inline_budget() {
        let catalog = mcp_tools_schema();
        let arr = catalog.as_array().unwrap();
        assert_eq!(arr.len(), 39);
        let est_tokens = estimate_pi_codemode_tokens(arr);
        assert!(
            est_tokens < 7000,
            "39-tool Pi codemode declaration estimate too large: {est_tokens} tokens (expected <7000)"
        );
        let raw_bytes = catalog.to_string().len();
        assert!(
            raw_bytes < 37_000,
            "raw 39-tool catalog payload too large: {raw_bytes}B"
        );
    }

    fn collect_forbidden_schema_keys(v: &Value, path: &str, out: &mut Vec<String>) {
        match v {
            Value::Object(map) => {
                for (k, child) in map {
                    if matches!(k.as_str(), "anyOf" | "oneOf" | "allOf" | "$ref" | "not") {
                        out.push(format!("{path}/{k}"));
                    }
                    collect_forbidden_schema_keys(child, &format!("{path}/{k}"), out);
                }
            }
            Value::Array(arr) => {
                for (i, child) in arr.iter().enumerate() {
                    collect_forbidden_schema_keys(child, &format!("{path}[{i}]"), out);
                }
            }
            _ => {}
        }
    }

    #[test]
    fn all_tool_input_schemas_are_strictly_flat_zero_anyof_oneof_ref() {
        let mut catalogs = vec![mcp_tools_schema()];
        for p in [
            McpProfile::Core,
            McpProfile::Scoped,
            McpProfile::Audit,
            McpProfile::Deferred,
        ] {
            catalogs.push(mcp_tools_for_profile(p));
        }
        let mut checked = 0usize;
        for cat in &catalogs {
            for t in cat.as_array().unwrap() {
                let name = t["name"].as_str().unwrap_or("?");
                let mut hits = Vec::new();
                collect_forbidden_schema_keys(&t["inputSchema"], name, &mut hits);
                collect_forbidden_schema_keys(&t["outputSchema"], name, &mut hits);
                assert!(hits.is_empty(), "non-flat schema constructs: {hits:?}");
                assert_eq!(t["inputSchema"]["type"], "object", "{name}");
                checked += 1;
            }
        }
        assert!(checked >= 39);
        let raw = mcp_tools_schema().to_string();
        for bad in ["\"anyOf\"", "\"oneOf\"", "\"$ref\""] {
            assert!(!raw.contains(bad), "catalog contains {bad}");
        }
    }

    #[test]
    fn ap_run_batch_is_wired_into_catalog_profiles_annotations_and_dispatch() {
        let all = mcp_tools_schema();
        let t = all
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["name"] == "ap_run_batch")
            .expect("ap_run_batch in full catalog");
        assert_eq!(t["inputSchema"]["required"], json!(["steps"]));
        assert_eq!(
            t["inputSchema"]["properties"]["steps"]["items"]["required"],
            json!(["id", "cmd"])
        );
        assert_eq!(t["annotations"]["destructiveHint"], false);
        assert_eq!(t["annotations"]["readOnlyHint"], false);
        assert_eq!(t["outputSchema"]["type"], "object");
        let core = mcp_tools_for_profile(McpProfile::Core);
        assert!(core
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["name"] == "ap_run_batch"));

        let td = tempfile::tempdir().unwrap();
        std::fs::write(td.path().join("a.txt"), "x1\nx2\nx3\n").unwrap();
        let cwd = td.path().to_string_lossy().to_string();
        let (ok, text) = dispatch_tool_call(
            "ap_run_batch",
            &json!({
                "cwd": cwd,
                "steps": [
                    {"id": "count", "cmd": "wc -l a.txt"},
                    {"id": "tail", "cmd": "tail -n 1 a.txt", "depends_on": ["count"]}
                ]
            }),
        );
        assert!(ok, "{text}");
        assert!(
            text.contains("3 a.txt") && text.contains("\nx3\n"),
            "{text}"
        );
        assert!(text.contains("builtin=2 exec=0"), "{text}");
        assert!(text.len() <= crate::batch::DEFAULT_INLINE_BUDGET);

        let (ok_c, text_c) = dispatch_tool_call(
            "ap_run_batch",
            &json!({
                "cwd": cwd,
                "steps": [
                    {"id": "a", "cmd": "ls", "depends_on": ["b"]},
                    {"id": "b", "cmd": "ls", "depends_on": ["a"]}
                ]
            }),
        );
        assert!(!ok_c && text_c.contains("cycle"), "{text_c}");

        let (ok_r, text_r) = dispatch_tool_call(
            "ap_run_batch",
            &json!({
                "cwd": cwd,
                "steps": [
                    {"id": "safe", "cmd": "ls"},
                    {"id": "evil", "cmd": "git push origin main --force"}
                ]
            }),
        );
        assert!(
            !ok_r && text_r.contains("BLOCKED") && text_r.contains("0/2 steps executed"),
            "{text_r}"
        );
    }

    #[test]
    fn mcp_inline_budget_defaults_to_8800_bytes() {
        if std::env::var("AP_MCP_INLINE_BUDGET").is_err() {
            assert_eq!(mcp_inline_budget(), 8800);
        }
        let capped = crate::batch::cap_inline_text(&"z".repeat(50_000), mcp_inline_budget());
        assert!(capped.len() <= mcp_inline_budget());
    }

    #[test]
    fn mcp_ap_trace_exposes_cross_contract_and_contract_schema_and_dispatches() {
        let catalog = mcp_tools_schema();
        let trace_tool = catalog
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["name"] == "ap_trace")
            .expect("ap_trace tool missing");
        let props = &trace_tool["inputSchema"]["properties"];
        assert_eq!(props["cross_contract"]["type"], "boolean");
        assert_eq!(props["contract"]["type"], "string");

        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(
            tmp.path().join("Vault.sol"),
            r#"pragma solidity ^0.8.20;
interface IVault { function withdraw(uint256 a) external; }
contract Vault is IVault {
    mapping(address => uint256) public bal;
    function withdraw(uint256 a) external {
        (bool ok, ) = msg.sender.call{value: a}("");
        require(ok);
        bal[msg.sender] -= a;
    }
}
contract OtherPool {
    uint256 public total;
    function drain(address to) external {
        (bool ok, ) = to.call("");
        require(ok);
        total = 0;
    }
}
"#,
        )
        .unwrap();
        let (ok, out) = dispatch_tool_call(
            "ap_trace",
            &json!({
                "path": tmp.path().to_string_lossy(),
                "cross_contract": true,
                "contract": "Vault",
                "depth": 2
            }),
        );
        assert!(ok, "ap_trace cross_contract failed: {out}");
        assert!(
            out.contains("CROSS-CONTRACT TRACE"),
            "missing header: {out}"
        );
        assert!(
            out.contains("CEI Reentrancy Hazards"),
            "missing CEI section: {out}"
        );
        assert!(
            out.contains("HIGH/UNGUARDED"),
            "missing unguarded hazard: {out}"
        );
        assert!(
            !out.contains("OtherPool"),
            "contract filter must exclude unrelated contracts: {out}"
        );

        let (bad_ok, bad_out) = dispatch_tool_call(
            "ap_trace",
            &json!({
                "path": tmp.path().to_string_lossy(),
                "cross_contract": true,
                "sinks": true
            }),
        );
        assert!(
            !bad_ok,
            "expected conflict error for cross_contract + sinks"
        );
        assert!(
            bad_out.contains("cannot be combined"),
            "unexpected conflict message: {bad_out}"
        );
    }

    #[test]
    fn mcp_ap_trace_and_ap_audit_surface_inter_procedural_cei_witnesses() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(
            tmp.path().join("Vault.sol"),
            r#"pragma solidity ^0.8.20;
contract Vault {
    mapping(address => uint256) public shares;
    modifier nonReentrant() { _; }
    function _payout(address to, uint256 a) internal {
        (bool ok, ) = to.call{value: a}("");
        require(ok);
    }
    function _burn(address u, uint256 a) internal {
        shares[u] -= a;
    }
    function redeemUnsafe(uint256 a) external {
        _payout(msg.sender, a);
        _burn(msg.sender, a);
    }
    function redeemGuarded(uint256 a) external nonReentrant {
        _payout(msg.sender, a);
        _burn(msg.sender, a);
    }
}
"#,
        )
        .unwrap();

        let (ok_tr, out_tr) = dispatch_tool_call(
            "ap_trace",
            &json!({
                "path": tmp.path().to_string_lossy(),
                "cross_contract": true,
                "unguarded_only": true
            }),
        );
        assert!(ok_tr, "ap_trace failed: {out_tr}");
        assert!(out_tr.contains("[inter-proc]"));
        assert!(out_tr.contains("redeemUnsafe -> _payout"));
        assert!(
            !out_tr.contains("redeemGuarded"),
            "unguarded_only must filter guarded paths: {out_tr}"
        );
        // P1 regression guard: `ap_trace(unguarded_only=true)` must preserve true corpus summary
        // totals (`2 CEI hazards (1 unguarded, 1 guarded, 2 inter-procedural, 1 unguarded inter-procedural)`)
        // matching `ap_audit` instead of zeroing `guarded`.
        assert!(
            out_tr.contains(
                "2 CEI hazards (1 unguarded, 1 guarded, 2 inter-procedural, 1 unguarded inter-procedural)"
            ),
            "ap_trace(unguarded_only=true) must preserve accurate guarded/total summary: {out_tr}"
        );
        assert!(
            out_tr.contains("(filtered: showing 1 of 2 total)"),
            "ap_trace(unguarded_only=true) must label filtered view: {out_tr}"
        );

        // P1 regression guard: `ap_audit` is natively registered in `mcp_tools_schema()` (`tools/list`)
        // and discoverable via `ap_discover(category='guard')` as well as direct `tools/call`.
        let catalog = mcp_tools_schema();
        let audit_tool = catalog
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["name"] == "ap_audit")
            .expect("ap_audit must be registered in mcp_tools_schema()");
        let audit_props = &audit_tool["inputSchema"]["properties"];
        for expected_prop in [
            "cross_contract",
            "path",
            "cwd",
            "contract",
            "symbol",
            "depth",
            "unguarded_only",
            "json",
            "home",
            "max_sessions",
            "compare",
            "no_cache",
        ] {
            assert!(
                audit_props.get(expected_prop).is_some(),
                "ap_audit inputSchema missing property `{expected_prop}`: {audit_props}"
            );
        }

        let (ok_disc, out_disc) = dispatch_tool_call(
            "ap_discover",
            &json!({
                "query": "ap_audit",
                "category": "guard",
                "include_schema": true
            }),
        );
        assert!(ok_disc, "ap_discover ap_audit failed: {out_disc}");
        let disc_json: Value = serde_json::from_str(&out_disc).unwrap();
        assert_eq!(disc_json["tools"][0]["name"], "ap_audit");

        let (ok_aud, out_aud) = dispatch_tool_call(
            "ap_audit",
            &json!({
                "cross_contract": true,
                "path": tmp.path().to_string_lossy(),
                "unguarded_only": true,
                "json": true
            }),
        );
        assert!(ok_aud, "direct ap_audit call failed: {out_aud}");
        let parsed: Value = serde_json::from_str(&out_aud).unwrap();
        assert_eq!(parsed["mode"], "cross_contract");
        assert_eq!(parsed["summary"]["total_cei_hazards"], 2);
        assert_eq!(parsed["summary"]["unguarded_cei_hazards"], 1);
        assert_eq!(parsed["summary"]["guarded_cei_hazards"], 1);
        assert_eq!(parsed["findings"].as_array().unwrap().len(), 1);
        assert_eq!(parsed["findings"][0]["fn"], "redeemUnsafe");
        assert_eq!(parsed["findings"][0]["inter_procedural"], true);
    }

    #[test]
    fn mcp_ap_recall_exposes_cue_get_query_link_unlink_and_top3_related() {
        let tmp = tempfile::tempdir().unwrap();
        let store = tmp.path().join("mcp_recall.db");
        let store_s = store.to_string_lossy().to_string();
        let cwd_s = tmp.path().to_string_lossy().to_string();

        let add_one = |trig: &str, rule: &str, cue: &str| -> String {
            let (ok, out) = dispatch_tool_call(
                "ap_recall",
                &json!({
                    "action": "add",
                    "cwd": cwd_s,
                    "store": store_s,
                    "triggers": trig,
                    "rule": rule,
                    "cue": cue
                }),
            );
            assert!(ok, "ap_recall add failed: {out}");
            let v: Value = serde_json::from_str(&out).unwrap();
            assert_eq!(v["cue"].as_str().unwrap(), cue);
            v["id"].as_str().unwrap().to_string()
        };

        let id_a = add_one(
            "api/login.rs",
            "Verify CSRF double-submit token.",
            "When editing login handlers",
        );
        let id_b = add_one(
            "api/cookie.rs",
            "Set HttpOnly + Secure + SameSite=Lax.",
            "When issuing session cookies",
        );
        let id_c = add_one(
            "api/audit.rs",
            "Record login_success audit event.",
            "When changing auth flow",
        );

        // Build co-read transitions in session `mcp-s1`: id_a -> id_b (1.0), id_a -> id_c (0.5)
        for id in [&id_a, &id_b, &id_c] {
            let (ok, out) = dispatch_tool_call(
                "ap_recall",
                &json!({
                    "action": "get",
                    "cwd": cwd_s,
                    "store": store_s,
                    "session": "mcp-s1",
                    "id": id
                }),
            );
            assert!(ok, "ap_recall get failed: {out}");
        }

        let (ok_q, out_q) = dispatch_tool_call(
            "ap_recall",
            &json!({
                "action": "query",
                "cwd": cwd_s,
                "store": store_s,
                "session": "mcp-s2",
                "query": "CSRF double-submit",
                "top": 1,
                "related": true
            }),
        );
        assert!(ok_q, "ap_recall query failed: {out_q}");
        let qv: Value = serde_json::from_str(&out_q).unwrap();
        assert_eq!(qv["matches"][0]["id"], id_a);
        let rel = qv["related"].as_array().unwrap();
        assert_eq!(rel.len(), 2);
        assert_eq!(rel[0]["id"], id_b);
        assert_eq!(rel[0]["weight"], 1.0);
        assert_eq!(rel[1]["id"], id_c);
        assert_eq!(rel[1]["weight"], 0.5);

        let (ok_ul, out_ul) = dispatch_tool_call(
            "ap_recall",
            &json!({
                "action": "unlink",
                "cwd": cwd_s,
                "store": store_s,
                "from_id": id_a,
                "to_id": id_b
            }),
        );
        assert!(ok_ul, "ap_recall unlink failed: {out_ul}");
        let ulv: Value = serde_json::from_str(&out_ul).unwrap();
        assert_eq!(ulv["removed_edges"], 1);
    }

    #[test]
    fn scoped_and_audit_profiles_expose_exact_6_sorted_tools_with_stable_prefix_hash() {
        let scoped = mcp_tools_for_profile(McpProfile::Scoped);
        let scoped_names: Vec<&str> = scoped
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        assert_eq!(
            scoped_names,
            vec![
                "ap_edit",
                "ap_exec",
                "ap_orient",
                "ap_read",
                "ap_search",
                "ap_verify"
            ]
        );
        let audit = mcp_tools_for_profile(McpProfile::Audit);
        let audit_names: Vec<&str> = audit
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        assert_eq!(
            audit_names,
            vec![
                "ap_audit",
                "ap_orient",
                "ap_read",
                "ap_search",
                "ap_sieve",
                "ap_trace"
            ]
        );
        assert_eq!(McpProfile::resolve("slim"), McpProfile::Scoped);
        assert_eq!(McpProfile::resolve("subagent"), McpProfile::Scoped);
        assert_eq!(McpProfile::resolve("security"), McpProfile::Audit);

        let h1 = compute_tools_prefix_sha256(&scoped);
        let h2 = compute_tools_prefix_sha256(&mcp_tools_for_profile(McpProfile::Scoped));
        assert_eq!(h1.len(), 64);
        assert_eq!(h1, h2);
        let full_len = serde_json::to_string(&mcp_tools_schema()).unwrap().len();
        let scoped_len = serde_json::to_string(&scoped).unwrap().len();
        assert!(
            scoped_len * 3 < full_len,
            "scoped profile ({scoped_len} B) should be >66% smaller than full ({full_len} B)"
        );
    }

    #[test]
    fn custom_tools_allowlist_validates_sorts_deduplicates_and_rejects_unknown() {
        let cfg = McpFilterConfig::resolve("full", " ap_verify , ap_read , ap_read , ap_edit ")
            .expect("valid custom tools");
        assert_eq!(cfg.label(), "custom");
        let tools = mcp_tools_for_config(&cfg);
        let names: Vec<&str> = tools
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, vec!["ap_edit", "ap_read", "ap_verify"]);

        // Same set in reversed order must yield byte-identical prefix hash for prompt-cache pinning
        let cfg_rev = McpFilterConfig::resolve("", "ap_edit,ap_verify,ap_read").unwrap();
        assert_eq!(
            compute_tools_prefix_sha256(&tools),
            compute_tools_prefix_sha256(&mcp_tools_for_config(&cfg_rev))
        );

        // Fail-closed on unknown tool name
        let err = McpFilterConfig::resolve("", "ap_read,ap_nonexistent_tool").unwrap_err();
        assert!(err.contains("ap_nonexistent_tool"));

        // Verify initialize & tools/list RPC honor custom config and expose prefixSha256
        let init = handle_rpc_request(
            &json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {} }),
            &cfg,
        )
        .unwrap();
        assert_eq!(init["result"]["serverInfo"]["profile"], "custom");
        assert_eq!(init["result"]["serverInfo"]["toolCount"], 3);
        assert_eq!(
            init["result"]["serverInfo"]["prefixSha256"]
                .as_str()
                .unwrap(),
            compute_tools_prefix_sha256(&tools)
        );
        let list = handle_rpc_request(
            &json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }),
            &cfg,
        )
        .unwrap();
        assert_eq!(list["result"]["tools"].as_array().unwrap().len(), 3);

        // Enforce fail-closed allowlist on tools/call (disallowed tool MUST be rejected with -32602)
        let denied = handle_rpc_request(
            &json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": { "name": "ap_exec", "arguments": { "cmd": "echo hi" } }
            }),
            &cfg,
        )
        .unwrap();
        assert_eq!(denied["error"]["code"], -32602);
        assert!(denied["error"]["message"]
            .as_str()
            .unwrap()
            .contains("ap_exec"));

        // Restrictive `--profile audit` (read-only) MUST also fail-closed on mutating `ap_edit` / `ap_exec`
        let audit_cfg = McpFilterConfig::from_profile(McpProfile::Audit);
        let audit_denied = handle_rpc_request(
            &json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": { "name": "ap_edit", "arguments": {} }
            }),
            &audit_cfg,
        )
        .unwrap();
        assert_eq!(audit_denied["error"]["code"], -32602);
        assert!(audit_denied["error"]["message"]
            .as_str()
            .unwrap()
            .contains("ap_edit"));

        // Fail-closed on empty inner `ap_call` when explicit `--tools` includes `ap_call`
        let call_cfg = McpFilterConfig::resolve("", "ap_call,ap_read").unwrap();
        let empty_inner = handle_rpc_request(
            &json!({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": { "name": "ap_call", "arguments": {} }
            }),
            &call_cfg,
        )
        .unwrap();
        assert_eq!(empty_inner["error"]["code"], -32602);
    }

    #[test]
    fn mcp_ap_surface_supports_diff_days_diff_ref_and_guard_regressions() {
        let tools = mcp_tools_schema();
        let surf_tool = tools
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["name"] == "ap_surface")
            .expect("ap_surface tool schema exists");
        let props = surf_tool["inputSchema"]["properties"].as_object().unwrap();
        assert!(props.contains_key("diff_days"));
        assert!(props.contains_key("diff_ref"));

        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        for args in [
            &["init"][..],
            &["config", "user.email", "mcp@example.com"][..],
            &["config", "user.name", "MCP Test"][..],
            &["config", "core.autocrlf", "false"][..],
        ] {
            let st = std::process::Command::new("git")
                .args(args)
                .current_dir(root)
                .status()
                .unwrap();
            assert!(st.success());
        }
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(
            root.join("src/old.py"),
            "import subprocess\ndef untouched(c):\n    subprocess.Popen(c, shell=True)\n",
        )
        .unwrap();
        std::fs::write(
            root.join("src/gate.sol"),
            "// SPDX-License-Identifier: MIT\npragma solidity ^0.8.20;\ncontract Gate {\n    function execOp(address target, bytes calldata d) external onlyOwner {\n        require(target != address(0));\n    }\n}\n",
        )
        .unwrap();
        assert!(std::process::Command::new("git")
            .args(["add", "."])
            .current_dir(root)
            .status()
            .unwrap()
            .success());
        assert!(std::process::Command::new("git")
            .args(["commit", "-m", "base"])
            .env("GIT_AUTHOR_DATE", "2020-01-01T00:00:00Z")
            .env("GIT_COMMITTER_DATE", "2020-01-01T00:00:00Z")
            .current_dir(root)
            .status()
            .unwrap()
            .success());

        std::fs::write(
            root.join("src/gate.sol"),
            "// SPDX-License-Identifier: MIT\npragma solidity ^0.8.20;\ncontract Gate {\n    function execOp(address target, bytes calldata d) external {\n        target.delegatecall(d);\n    }\n}\n",
        )
        .unwrap();
        assert!(std::process::Command::new("git")
            .args(["add", "."])
            .current_dir(root)
            .status()
            .unwrap()
            .success());
        assert!(std::process::Command::new("git")
            .args(["commit", "-m", "drop guards and add delegatecall"])
            .current_dir(root)
            .status()
            .unwrap()
            .success());

        let (ok, out) = dispatch_tool_call(
            "ap_surface",
            &json!({
                "path": root.to_string_lossy(),
                "diff_days": 14
            }),
        );
        assert!(ok, "ap_surface diff_days failed: {out}");
        let parsed: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(parsed["diff_scoped"], json!(true));
        assert!(parsed["diff_ref"]
            .as_str()
            .unwrap_or("")
            .contains("diff_days=14"));
        let items = parsed["items"].as_array().unwrap();
        assert!(!items.iter().any(|it| it["target"] == "src/old.py"));
        assert!(items.iter().any(|it| it["target"] == "src/gate.sol"));
        let regs = parsed["guard_regressions"].as_array().unwrap();
        assert!(regs.iter().any(|r| r["enclosing_symbol"] == "Gate.execOp"
            && r["removed_guard"]
                .as_str()
                .unwrap_or("")
                .contains("onlyOwner")));
        assert!(regs.iter().any(|r| r["enclosing_symbol"] == "Gate.execOp"
            && r["removed_guard"]
                .as_str()
                .unwrap_or("")
                .contains("require(")));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mixed_receipt_ends_keep_their_original_detail_numbers() {
        let short = json!({"assertion":"a".repeat(439)});
        let long = json!({"assertion":"墨".repeat(440)});
        let base = json!({"failure":short,"failures":[short,long,short,long,long]});
        let tails = json!([
            {"detail_index":2,"text":"云".repeat(96),"omitted_chars":0},
            {"detail_index":4,"text":"纸".repeat(96),"omitted_chars":2},
            {"detail_index":5,"text":"","omitted_chars":0}
        ]);
        let render = |src: &Value, budget| {
            let s = fit_receipt_tails(base.clone(), src, budget)?;
            assert!(s.len() <= budget);
            let v: Value = serde_json::from_str(&s).unwrap();
            assert_eq!(v["failures"], base["failures"]);
            Some(v)
        };
        assert_eq!(
            render(&tails, RECALL_TEXT_LIMIT).unwrap()["assertion_tails"],
            tails
        );
        let limited = render(&tails, base.to_string().len() + 245).unwrap();
        assert_eq!(limited["assertion_tails"], json!([tails[2]]));
        assert!(limited["next"].as_str().unwrap().ends_with("rows 4."));
        for wrong in [
            json!([]),
            json!([tails[0], tails[2]]),
            json!([tails[2], tails[1], tails[0]]),
            json!([tails[0], tails[0], tails[2]]),
            json!([tails[0], tails[1], tails[2], tails[2]]),
        ] {
            assert!(render(&wrong, RECALL_TEXT_LIMIT).is_none());
        }
        for i in [0, 1, 3, 6] {
            let mut bad = tails.clone();
            bad[0]["detail_index"] = i.into();
            assert!(render(&bad, RECALL_TEXT_LIMIT).is_none());
        }
    }

    #[test]
    fn tight_text_budget_preserves_rows_and_indexes_only_complete_tails() {
        let row = json!({"assertion":"蓝".repeat(440)});
        let tails = json!([
            {"detail_index":1,"text":"松".repeat(96),"omitted_chars":1},
            {"detail_index":2,"text":"墨".repeat(96),"omitted_chars":0},
            {"detail_index":3,"text":"云","omitted_chars":0},
            {"detail_index":4,"text":"","omitted_chars":0}
        ]);
        let base = json!({"failure":row,"failures":[row,row,row,row]});
        let display = |src: &Value, limit| {
            let s = fit_receipt_tails(base.clone(), src, limit)?;
            assert!(s.len() <= limit);
            let v: Value = serde_json::from_str(&s).unwrap();
            assert_eq!(v["failure"], base["failure"]);
            assert_eq!(v["failures"], base["failures"]);
            Some(v)
        };
        let all = display(&tails, RECALL_TEXT_LIMIT).unwrap();
        assert_eq!(all["assertion_tails"], tails);
        let few = display(&tails, base.to_string().len() + 270).unwrap();
        assert_eq!(few["assertion_tails"], json!([tails[2], tails[3]]));
        let next = few["next"].as_str().unwrap();
        assert!(next.contains("structuredContent.assertion_tails") && next.ends_with("rows 1."));
        let one = display(&tails, few.to_string().len() - 1).unwrap();
        assert_eq!(one["assertion_tails"], json!([tails[3]]));
        let none = display(&tails, one.to_string().len() - 1).unwrap();
        assert!(none.get("assertion_tails").is_none());
        assert!(display(&tails, none.to_string().len() - 1).is_none());
        for (key, value) in [
            ("detail_index", json!(3)),
            ("text", json!("short")),
            ("omitted_chars", json!(-1)),
        ] {
            let mut bad = tails.clone();
            bad[0][key] = value;
            assert!(display(&bad, RECALL_TEXT_LIMIT).is_none());
        }
        assert!(display(&json!([tails[0]]), RECALL_TEXT_LIMIT).is_none());
    }

    #[test]
    fn long_recall_text_preserves_identity_or_leaves_the_receipt_alone() {
        let args = json!({"last":true});
        let nested = json!({"tool":"ap_verify","arguments":args});
        let row = json!({"name":"test_total","assertion":"需要 2","location":"totals.py:8","excerpt":["old output"]});
        let mut r = json!({
            "id":"a".repeat(32),"project":"b".repeat(64),"status":"failed","recorded_status":"failed",
            "scope":"partial","scope_id":"c".repeat(64),"exit_code":1,"tests":1,"reason":null,
            "stale":false,"accepted":false,"ok":false,"verified_now":false,"replayed":true,
            "timed_out":false,"interrupted":false,"truncated":false,"failure_count":1,
            "failure":row,"failures":[row],"omitted_failures":0
        });
        let view = |v: &Value| recall_text("ap_verify", &args, v, RECALL_TEXT_LIMIT);
        let text = view(&r).unwrap();
        assert_eq!(
            recall_text("ap_call", &nested, &r, text.len()).unwrap(),
            text
        );
        assert!(recall_text("ap_verify", &args, &r, text.len() - 1).is_none());
        assert!(text.contains("需要 2") && !text.contains("old output"));
        let mut confirmed = r.clone();
        confirmed["complete_assertion_lines"] = json!([1]);
        assert!(view(&confirmed)
            .unwrap()
            .contains("complete_assertion_lines"));
        assert_eq!(
            recall_text("ap_verify", &args, &confirmed, text.len()).unwrap(),
            text
        );
        confirmed["stale"] = json!(true);
        confirmed["status"] = json!("stale");
        assert!(!view(&confirmed)
            .unwrap()
            .contains("complete_assertion_lines"));
        assert!(recall_text("ap_verify", &json!({"last":true,"plans":[]}), &r, 4096).is_none());
        assert!(recall_text("ap_exec", &args, &r, 4096).is_none());
        for (field, value) in [
            ("accepted", json!(true)),
            ("replayed", json!(false)),
            ("verified_now", json!(true)),
            ("truncated", json!(true)),
            ("status", json!("unknown")),
            ("id", Value::Null),
            ("failure_count", json!(2)),
            ("exit_code", json!(0)),
            ("stale", json!(true)),
        ] {
            let mut changed = r.clone();
            changed[field] = value;
            assert!(view(&changed).is_none(), "{field}");
        }
        assert!(!text.contains("detail_index"));
        let mut extended = r.clone();
        extended["assertion_tails"] = json!([{"detail_index":1,"omitted_chars":2,"text":"end"}]);
        assert!(view(&extended).unwrap().contains("assertion_tails"));
        assert_eq!(
            recall_text("ap_verify", &args, &extended, text.len()).unwrap(),
            text
        );
        assert!(recall_text("ap_verify", &args, &extended, text.len() - 1).is_none());
        assert_eq!(extended["assertion_tails"][0]["text"], "end");
        r["stale"] = true.into();
        r["status"] = "stale".into();
        r["reason"] = "tests changed".into();
        let stale = view(&r).unwrap();
        assert!(
            stale.contains("tests changed")
                && !stale.contains("test_total")
                && !stale.contains("需要 2")
        );
    }

    #[test]
    fn recall_numbers_repeated_details_without_assigning_an_execution() {
        let args = json!({"last":true});
        let row = json!({"name":"test_print","location":"labels.py:7","assertion":"blue"});
        let mut other = row.clone();
        other["assertion"] = "amber".into();
        let mut r = json!({
            "id":"a".repeat(32),"project":"b".repeat(64),"status":"failed","recorded_status":"failed",
            "scope":"partial","scope_id":"c".repeat(64),"exit_code":1,"tests":5,"reason":null,
            "stale":false,"accepted":false,"ok":false,"verified_now":false,"replayed":true,
            "timed_out":false,"interrupted":false,"truncated":false,"failure_count":3,
            "failure":row,"failures":[row,other,row],"omitted_failures":0
        });
        let view = |v: &Value| recall_text("ap_verify", &args, v, RECALL_TEXT_LIMIT);
        let text = view(&r).unwrap();
        let parsed: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(parsed["failure"], parsed["failures"][0]);
        assert_eq!(parsed["failures"].as_array().unwrap().len(), 3);
        for i in 0..3 {
            let mut original = r["failures"][i].clone();
            assert!(original.get("detail_index").is_none());
            original["detail_index"] = (i + 1).into();
            assert_eq!(parsed["failures"][i], original);
        }
        assert!(recall_text("ap_verify", &args, &r, text.len() - 1).is_none());
        for k in ["name", "location", "assertion"] {
            let mut bad = r.clone();
            bad["failures"][1][k] = " ".into();
            assert!(view(&bad).is_none());
        }
        r["failure"] = other;
        assert!(view(&r).is_none());
    }

    #[test]
    fn mcp_client_info_capture_strips_pii_paths_secrets_and_falls_back_cleanly() {
        assert_eq!(sanitize_mcp_client_name(None), "unknown-client");
        assert_eq!(sanitize_mcp_client_name(Some("   ")), "unknown-client");
        assert_eq!(sanitize_mcp_client_name(Some("../../..")), "unknown-client");
        assert_eq!(
            sanitize_mcp_client_name(Some("alice@corp.internal")),
            "unknown-client"
        );
        assert_eq!(
            sanitize_mcp_client_name(Some("/Users/alice/.local/bin/claude-code")),
            "claude-code"
        );
        assert_eq!(
            sanitize_mcp_client_name(Some(r"C:\ProgramData\bob\bin\codex-cli.exe")),
            "codex-cli.exe"
        );
        let dyn_secret = format!("sk-proj-{}", "Ab12".repeat(6));
        assert_eq!(
            sanitize_mcp_client_name(Some(&format!("cursor\u{202E}\n:agent-{dyn_secret}"))),
            "cursor-agent"
        );
        assert_eq!(
            sanitize_mcp_client_version(Some("2.39.0-rc.1+build.7\n\u{200B}")),
            "2.39.0-rc.1+build.7"
        );
        assert_eq!(sanitize_mcp_client_version(None), "unknown");

        // AP_MCP_AUDIT_CHAIN resolution: "1" -> ~/.ap/mcp_audit.chain.jsonl, "0"/empty -> None, explicit -> PathBuf
        let default_p = resolve_mcp_audit_chain_path_from_val(Some("1")).expect("1 enables chain");
        assert!(
            default_p.ends_with("mcp_audit.chain.jsonl"),
            "{default_p:?}"
        );
        assert!(resolve_mcp_audit_chain_path_from_val(Some("0")).is_none());
        assert!(resolve_mcp_audit_chain_path_from_val(Some("")).is_none());
        assert_eq!(
            resolve_mcp_audit_chain_path_from_val(Some("custom/audit.chain.jsonl")).unwrap(),
            PathBuf::from("custom/audit.chain.jsonl")
        );
    }

    #[test]
    fn mcp_per_client_audit_appends_zero_pii_blake3_chain_surfaces_metadata_and_rejects_tamper() {
        let td = tempfile::tempdir().unwrap();
        let chain_path = td.path().join("mcp_audit.chain.jsonl");
        let mut session = McpSessionState::with_audit_chain_path(Some(chain_path.clone()));
        let audit_cfg = McpFilterConfig::from_profile(McpProfile::Audit);

        // 1. Initialize with adversarial PII/path/control clientInfo -> stripped to basename
        let init_resp = handle_rpc_request_with_session(
            &json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-11-25",
                    "clientInfo": {
                        "name": "/Users/leaky_user/private/antigravity-ide\u{202E}",
                        "version": "2.39.0"
                    }
                }
            }),
            &audit_cfg,
            &mut session,
        )
        .unwrap();
        let init_audit = &init_resp["result"]["serverInfo"]["clientAudit"];
        assert_eq!(init_audit["clientName"], "antigravity-ide");
        assert_eq!(init_audit["clientVersion"], "2.39.0");
        assert_eq!(init_audit["auditChainEnabled"], true);
        assert_eq!(init_audit["calls"], 0);

        // 2. Call permitted tool (`ap_orient`) with sensitive-looking args that MUST NOT leak into chain
        let canary_secret = format!("sk-proj-{}", "Zx98".repeat(6));
        let canary_path = "/Users/leaky_user/private_vault_dir/secret_payload.txt";
        let orient_resp = handle_rpc_request_with_session(
            &json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "ap_orient",
                    "arguments": {
                        "path": td.path().to_string_lossy(),
                        "canary_secret_arg": canary_secret,
                        "canary_path_arg": canary_path
                    }
                }
            }),
            &audit_cfg,
            &mut session,
        )
        .unwrap();
        assert_eq!(orient_resp["result"]["isError"], false);

        // 3. Call disallowed tool (`ap_exec`) under `audit` profile -> denied=1, errors=1
        let denied_resp = handle_rpc_request_with_session(
            &json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "ap_exec",
                    "arguments": { "cmd": format!("echo {canary_secret}") }
                }
            }),
            &audit_cfg,
            &mut session,
        )
        .unwrap();
        assert_eq!(denied_resp["error"]["code"], -32602);

        // 4. Switch to Full profile on same session and verify `ap_discover` surfaces live `clientAudit`
        //    WITHOUT increasing `mcp_tools_schema()` byte size above 37_000B!
        let schema_bytes = mcp_tools_schema().to_string().len();
        println!("MCP_SCHEMA_BYTES={schema_bytes}");
        assert!(
            schema_bytes <= 37_000,
            "mcp_tools_schema() exceeded 37,000B ceiling: {schema_bytes}B"
        );
        let full_cfg = McpFilterConfig::from_profile(McpProfile::Full);
        let disc_resp = handle_rpc_request_with_session(
            &json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "ap_discover",
                    "arguments": { "query": "ap_orient", "limit": 1 }
                }
            }),
            &full_cfg,
            &mut session,
        )
        .unwrap();
        let sc_audit = &disc_resp["result"]["structuredContent"]["clientAudit"];
        assert_eq!(sc_audit["clientName"], "antigravity-ide");
        assert_eq!(sc_audit["calls"], 3);
        assert_eq!(sc_audit["errors"], 1);
        assert_eq!(sc_audit["denied"], 1);
        assert_eq!(
            sc_audit["toolsUsed"],
            json!(["ap_discover", "ap_exec", "ap_orient"])
        );
        assert_eq!(sc_audit["clients"]["antigravity-ide"]["calls"], json!(3));
        assert_eq!(sc_audit["clients"]["antigravity-ide"]["denied"], json!(1));

        // 5. Verify BLAKE3 audit chain file integrity & strict ZERO-PII guarantee
        let raw_chain = std::fs::read_to_string(&chain_path).unwrap();
        assert!(
            !raw_chain.contains(&canary_secret),
            "raw secret leaked: {raw_chain}"
        );
        assert!(
            !raw_chain.contains("leaky_user"),
            "user path leaked: {raw_chain}"
        );
        assert!(
            !raw_chain.contains("secret_payload"),
            "arg path leaked: {raw_chain}"
        );
        assert!(
            !raw_chain.contains(&td.path().to_string_lossy().to_string()),
            "workspace path leaked: {raw_chain}"
        );

        let verified = ap_guard::audit_chain::verify_chain_file(&chain_path)
            .expect("BLAKE3 MCP audit chain must verify cleanly");
        assert_eq!(verified.entry_count, 3);
        assert_eq!(verified.entries[0].event, "mcp_tool_call");
        assert_eq!(verified.entries[0].target, "antigravity-ide:ap_orient");
        assert_eq!(verified.entries[0].grade, "OK");
        assert_eq!(
            verified.entries[0].digest_sha256,
            compute_mcp_call_digest_sha256("antigravity-ide", "ap_orient", true)
        );
        assert_eq!(verified.entries[1].target, "antigravity-ide:ap_exec");
        assert_eq!(verified.entries[1].grade, "DENIED");
        assert_eq!(
            verified.entries[1].digest_sha256,
            compute_mcp_call_digest_sha256("antigravity-ide", "ap_exec", false)
        );
        assert_eq!(verified.entries[2].target, "antigravity-ide:ap_discover");
        assert_eq!(verified.entries[2].grade, "OK");

        // 6. Tamper with line 2 (`DENIED` -> `OK`) -> `verify_chain_file` MUST reject with exact coords,
        //    and subsequent MCP calls MUST fail-open while preserving tamper evidence on disk!
        let tampered = raw_chain.replacen("\"grade\":\"DENIED\"", "\"grade\":\"OK\"", 1);
        assert_ne!(tampered, raw_chain);
        std::fs::write(&chain_path, &tampered).unwrap();

        let tamper_err = ap_guard::audit_chain::verify_chain_file(&chain_path)
            .expect_err("tampered MCP audit chain must be rejected");
        assert_eq!(tamper_err.line, 2);
        assert_eq!(tamper_err.seq, Some(2));
        assert_eq!(tamper_err.kind, "HASH-MISMATCH");

        let post_tamper_resp = handle_rpc_request_with_session(
            &json!({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "ap_discover",
                    "arguments": { "query": "ap_read", "limit": 1 }
                }
            }),
            &full_cfg,
            &mut session,
        )
        .unwrap();
        assert_eq!(
            post_tamper_resp["result"]["isError"], false,
            "MCP server must fail-open when audit chain is tampered"
        );
        let post_audit = &post_tamper_resp["result"]["structuredContent"]["clientAudit"];
        assert_eq!(post_audit["chainErrors"], 1);
        assert_eq!(post_audit["lastChainErrorKind"], "tampered_chain");
        // Disk file still holds tampered evidence (not silently overwritten)
        assert!(ap_guard::audit_chain::verify_chain_file(&chain_path).is_err());
    }
}
