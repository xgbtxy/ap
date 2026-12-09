use clap::{Parser, Subcommand};
use ignore::WalkBuilder;
pub mod cbom;
pub mod changes;
pub mod compliance;
pub mod cra;
pub mod cross_contract;
pub mod deps;
pub mod history;
pub mod impact;
pub mod locate;
pub mod product;
pub mod sarif;
pub mod security_rules;
pub mod surface;
pub mod surface_diff;
pub mod trace;
pub mod variants;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tree_sitter::{Node, Parser as TsParser};

pub const SKIP_DIRS: &[&str] = &[
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    "env",
    "dist",
    "build",
    "target",
    ".tox",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    ".next",
    ".nuxt",
    ".sieve",
    ".baton",
    ".recall",
    ".guard",
    ".probe",
    ".splice",
    ".agents",
    ".claude",
    ".grok",
    ".codex",
    ".cursor",
    ".openclaw",
    ".hermes",
    "vendor",
    "coverage",
    ".idea",
    ".vscode",
];

const ENTRYPOINT_NAMES: &[&str] = &[
    "main.py",
    "app.py",
    "cli.py",
    "__main__.py",
    "server.py",
    "manage.py",
    "index.ts",
    "index.tsx",
    "index.js",
    "main.ts",
    "server.ts",
    "app.ts",
    "main.go",
    "main.rs",
    "lib.rs",
    "main.c",
    "pyproject.toml",
    "package.json",
    "Cargo.toml",
    "go.mod",
    "foundry.toml",
    "moccasin.toml",
    "Move.toml",
    "ape-config.yaml",
    "hardhat.config.ts",
    "hardhat.config.js",
    "CMakeLists.txt",
    "Makefile",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CodeRecord {
    pub path: String,
    pub stem: String,
    pub lines: usize,
    pub mtime: u64,
    pub dirty: bool,
    pub symbols: Vec<String>,
    pub hub_refs: usize,
    pub score: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DocRecord {
    pub path: String,
    pub lines: usize,
    pub mtime: u64,
    pub headings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DataRecord {
    pub path: String,
    pub bytes: u64,
    pub mtime: u64,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AtlasData {
    pub root: String,
    pub elapsed_ms: f64,
    pub scanned_files: usize,
    pub raw_bytes: u64,
    pub raw_tokens_if_read_all: u64,
    pub top_dirs: Vec<(String, usize)>,
    pub entrypoints: Vec<String>,
    pub top_code: Vec<CodeRecord>,
    pub top_docs: Vec<DocRecord>,
    #[serde(default)]
    pub top_data: Vec<DataRecord>,
    pub stale_todo_traps: Vec<String>,
}

#[derive(Parser, Debug)]
#[command(
    name = "atlas",
    about = "Sub-50ms Tree-sitter structural map for codebases & knowledge vaults"
)]
struct Cli {
    #[command(subcommand)]
    subcmd: Option<SubCmd>,
    /// Optional workspace path when `map` subcommand is omitted
    #[arg(default_value = ".")]
    root: String,
    #[arg(long, default_value = "")]
    focus: String,
    #[arg(long, default_value_t = 18)]
    max_files: usize,
    #[arg(long, default_value_t = 90)]
    stale_days: u64,
    #[arg(long)]
    json: bool,
}

#[derive(Subcommand, Debug)]
enum SubCmd {
    /// Generate structural map of codebase or personal vault
    #[command(alias = "orient")]
    Map {
        #[arg(default_value = ".")]
        root: String,
        #[arg(long, default_value = "")]
        focus: String,
        #[arg(long, default_value_t = 18)]
        max_files: usize,
        #[arg(long, default_value_t = 90)]
        stale_days: u64,
        #[arg(long)]
        json: bool,
    },
    /// Extract UI pages, controls, API routes, frontend<->backend broken links & slop radar
    Product {
        #[arg(default_value = ".")]
        root: String,
        #[arg(long, default_value = "")]
        write: String,
        #[arg(long)]
        json: bool,
    },
    /// Map exact Tree-sitter AST definitions, downstream callers & tests for symbol(s) in <15ms
    Impact {
        /// Symbol name (or comma-separated symbols, e.g. `computeTotal,OrderItem`)
        symbol: String,
        #[arg(default_value = ".")]
        root: String,
        #[arg(long)]
        json: bool,
    },
    /// Hierarchical Agentless/AutoCodeRover fault localizer: ranks Top-K suspect functions + numbered source in <25ms
    Locate {
        /// Bug description, symptom keywords, or stack trace text
        query: String,
        #[arg(default_value = ".")]
        root: String,
        #[arg(short = 'k', long, default_value_t = 5)]
        top_k: usize,
        #[arg(long)]
        json: bool,
    },
    /// Multi-hop Tree-sitter call-chain tracer (<30ms) & cross-contract DeFi callgraph/storage/CEI analyzer (`--cross-contract`)
    Trace {
        /// Function or method symbol name to trace (or workspace root when `--cross-contract` is set without a second positional argument)
        target: Option<String>,
        /// Workspace root directory (default: `.`)
        root: Option<String>,
        #[arg(short = 'd', long, default_value_t = 3)]
        depth: usize,
        /// Target sink or symbol name for shortest-path reachability + guard-placement classification
        #[arg(long)]
        to: Option<String>,
        /// Also compute multi-hop reachability paths to all notable I/O/exec/DOM/SQL sinks
        #[arg(long)]
        sinks: bool,
        /// Filter out reachability paths whose sink call argument is a constant literal
        #[arg(long)]
        tainted_only: bool,
        /// Cross-contract/cross-file smart-contract callgraph, interface-impl resolution, storage R/W map & CEI reentrancy tracer (Solidity/Vyper/Move/Anchor)
        #[arg(long)]
        cross_contract: bool,
        /// Optional function/method symbol filter (combinable with `--cross-contract`)
        #[arg(long = "symbol")]
        symbol_opt: Option<String>,
        /// Optional contract/module/program name filter (combinable with `--cross-contract`)
        #[arg(long)]
        contract: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// AST structural sibling & guard-asymmetry sweeper: ranks unguarded sibling functions calling a sink or seeded pattern
    Variants {
        #[arg(default_value = ".")]
        root: String,
        /// Sink identifier or regex pattern to sweep across all project functions
        #[arg(long)]
        sink: Option<String>,
        /// Seed function/method symbol whose sinks are swept automatically
        #[arg(long)]
        seed: Option<String>,
        /// Optional custom guard regex in addition to built-in auth/bounds patterns
        #[arg(long)]
        guard: Option<String>,
        /// Omit sibling calls whose sink argument is a constant literal (`CONST_LITERAL`)
        #[arg(long)]
        tainted_only: bool,
        #[arg(long)]
        json: bool,
    },
    /// Git-diff-aware change impact brief: extracts modified AST symbols, untouched downstream callers & related tests in 1 pass
    Changes {
        #[arg(default_value = ".")]
        root: String,
        #[arg(long, default_value = "HEAD")]
        base: String,
        #[arg(long)]
        json: bool,
    },
    /// Git symbol/line history, blame authorship & temporal co-change coupling in <50ms
    History {
        /// File path inside git repository
        file: String,
        #[arg(long, default_value = "")]
        symbol: String,
        #[arg(long, default_value = "")]
        lines: String,
        #[arg(long, default_value_t = 8)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// Cross-file module dependency, reverse importer blast radius & circular-import detector (<40ms)
    Deps {
        /// File path or '.' for workspace cycle detection
        target: String,
        #[arg(default_value = ".")]
        root: String,
        #[arg(short = 'd', long, default_value_t = 2)]
        depth: usize,
        /// Also audit orphan source modules and unused/ghost exports
        #[arg(long)]
        dead: bool,
        #[arg(long)]
        json: bool,
    },
    /// Multi-axis entrypoint & sink surface map across source code, manifests, virtual archives (.asar/.vsix/.zip/.jar) & optional native binaries
    Surface {
        #[arg(default_value = ".")]
        root: String,
        #[arg(long, default_value_t = 1500)]
        max_files: usize,
        #[arg(long, default_value_t = 12)]
        max_per_axis: usize,
        #[arg(long)]
        include_vendor: bool,
        #[arg(long)]
        include_binaries: bool,
        /// Repeatable glob/substring/`re:<regex>` exclusion pattern(s) to filter out noisy paths/targets
        #[arg(short = 'x', long = "exclude")]
        exclude: Vec<String>,
        /// Optional newline-delimited file of exclusion patterns (`#` comments & blank lines ignored)
        #[arg(long = "exclude-file")]
        exclude_file: Option<String>,
        /// Scope surface scan & Guard-Regression detector to recent Git changes (`N` days ago + uncommitted)
        #[arg(long = "diff-days")]
        diff_days: Option<u32>,
        /// Scope surface scan & Guard-Regression detector to an explicit Git diff ref/range (e.g. `HEAD~10..HEAD` or `v1.0.0..HEAD`)
        #[arg(long = "diff-ref")]
        diff_ref: Option<String>,
        /// Run deterministic zero-FP static security rules (28 built-in CWE + MCP + Agent-Exploit + Counter-BLA/IPI Poison guardrail rules)
        #[arg(long)]
        rules: bool,
        /// Discover cryptographic assets and classify Post-Quantum Cryptography (PQC) readiness
        #[arg(long)]
        pqc: bool,
        /// Discover cryptographic assets and write CycloneDX 1.6 CBOM JSON (`-` for stdout; defaults to `cbom.cdx.json`)
        #[arg(long, value_name = "FILE")]
        cbom: Option<String>,
        /// Optional path to a custom JSON rulepack (`schema_version: 1`)
        #[arg(long)]
        rulepack: Option<String>,
        /// Optional output path for OASIS SARIF 2.1.0 report (compatible with GitHub Code Scanning `upload-sarif`)
        #[arg(long)]
        sarif: Option<String>,
        /// Generate offline SOC 2 Type II + CISA CNSA 2.0 + OWASP MCP + Agent-Exploit + Counter-BLA Poison compliance evidence report (`.html`/`.htm` for print-ready HTML5, `.md` or `-` for Markdown; implicitly enables PQC)
        #[arg(long = "compliance-report", value_name = "FILE")]
        compliance_report: Option<String>,
        /// Generate offline EU Cyber Resilience Act (CRA) evidence pack directory (`bom-cyclonedx-1.6.json`, ENISA Art. 14 24h & 72h `.md`/`.json`, `MANIFEST.sha256`; implicitly enables rules + PQC)
        #[arg(long = "cra-pack", value_name = "DIR")]
        cra_pack: Option<String>,
        /// Optional organization label recorded in `--compliance-report` and `--cra-pack` (default: `Unspecified Organization`)
        #[arg(long = "org", value_name = "NAME")]
        org: Option<String>,
        /// Optional repository/project label recorded in `--compliance-report` and `--cra-pack` (defaults to sanitized root basename)
        #[arg(long = "repo-label", value_name = "NAME")]
        repo_label: Option<String>,
        /// Exit with code 1 when findings reach or exceed threshold (`critical`, `high`, `medium`, `low`, or `none`)
        #[arg(long = "fail-on", default_value = "none")]
        fail_on: String,
        #[arg(long)]
        json: bool,
    },
    /// Deterministic static security & Post-Quantum CBOM scanner (28 built-in CWE/MCP/Agent-Exploit/Agent-Poison rules + Guard-Regression + CycloneDX 1.6 + SARIF 2.1.0 + `--compliance-report` + `--cra-pack`)
    Scan {
        #[arg(default_value = ".")]
        root: String,
        #[arg(long, default_value_t = 5000)]
        max_files: usize,
        #[arg(long, default_value_t = 12)]
        max_per_axis: usize,
        #[arg(long)]
        include_vendor: bool,
        /// Repeatable glob/substring/`re:<regex>` exclusion pattern(s)
        #[arg(short = 'x', long = "exclude")]
        exclude: Vec<String>,
        /// Optional newline-delimited file of exclusion patterns
        #[arg(long = "exclude-file")]
        exclude_file: Option<String>,
        /// Scope scan strictly to recent Git changes (`N` days ago + uncommitted)
        #[arg(long = "diff-days")]
        diff_days: Option<u32>,
        /// Scope scan strictly to an explicit Git diff ref/range (e.g. `HEAD~1..HEAD` or `origin/main...HEAD`)
        #[arg(long = "diff-ref")]
        diff_ref: Option<String>,
        /// Discover cryptographic assets and classify Post-Quantum Cryptography (PQC) readiness
        #[arg(long)]
        pqc: bool,
        /// Discover cryptographic assets and write CycloneDX 1.6 CBOM JSON (`-` for stdout; defaults to `cbom.cdx.json`)
        #[arg(long, value_name = "FILE")]
        cbom: Option<String>,
        /// Write OASIS SARIF 2.1.0 report to file
        #[arg(long)]
        sarif: Option<String>,
        /// Generate offline SOC 2 Type II + CISA CNSA 2.0 + OWASP MCP + Agent-Exploit + Counter-BLA Poison compliance evidence report (`.html`/`.htm` for print-ready HTML5, `.md` or `-` for Markdown; implicitly enables PQC)
        #[arg(long = "compliance-report", value_name = "FILE")]
        compliance_report: Option<String>,
        /// Generate offline EU Cyber Resilience Act (CRA) evidence pack directory (`bom-cyclonedx-1.6.json`, ENISA Art. 14 24h & 72h `.md`/`.json`, `MANIFEST.sha256`; implicitly enables rules + PQC)
        #[arg(long = "cra-pack", value_name = "DIR")]
        cra_pack: Option<String>,
        /// Optional organization label recorded in `--compliance-report` and `--cra-pack` (default: `Unspecified Organization`)
        #[arg(long = "org", value_name = "NAME")]
        org: Option<String>,
        /// Optional repository/project label recorded in `--compliance-report` and `--cra-pack` (defaults to sanitized root basename)
        #[arg(long = "repo-label", value_name = "NAME")]
        repo_label: Option<String>,
        /// Load external JSON rulepack (`schema_version: 1`, e.g. Pro Rulepack or org baseline)
        #[arg(long)]
        rulepack: Option<String>,
        /// Exit with code 1 when findings reach or exceed threshold (`critical`, `high`, `medium`, `low`, or `none`)
        #[arg(long = "fail-on", default_value = "none")]
        fail_on: String,
        #[arg(long)]
        json: bool,
    },
}

fn atlas_regexes() -> &'static (Regex, Regex, Regex, Regex) {
    static RE: OnceLock<(Regex, Regex, Regex, Regex)> = OnceLock::new();
    RE.get_or_init(|| {
        let md_re = Regex::new(r"(?m)^(#{1,2})\s+(.+?)\s*$").unwrap();
        let todo_re = Regex::new(r"\b(TODO|FIXME|HACK|XXX)\b[:\s]*([^\r\n]{0,90})").unwrap();
        let go_mod_re = Regex::new(r"(?m)^\s*module\s+(\S+)").unwrap();
        let c_inc_re = Regex::new(r#"(?m)^\s*#\s*include\s*"([^"]+)""#).unwrap();
        (md_re, todo_re, go_mod_re, c_inc_re)
    })
}

fn node_text<'a>(node: Node<'a>, src: &'a [u8]) -> &'a str {
    node.utf8_text(src).unwrap_or("")
}

fn extract_py_ast(text: &str) -> (Vec<String>, Vec<String>) {
    let mut parser = TsParser::new();
    let _ = parser.set_language(&tree_sitter_python::LANGUAGE.into());
    let Some(tree) = parser.parse(text, None) else {
        return (Vec::new(), Vec::new());
    };
    let src = text.as_bytes();
    let root = tree.root_node();
    let mut symbols = Vec::new();
    let mut imports = Vec::new();

    let mut cur = root.walk();
    for child in root.children(&mut cur) {
        let target = if child.kind() == "decorated_definition" {
            child.child_by_field_name("definition").unwrap_or(child)
        } else {
            child
        };
        match target.kind() {
            "class_definition" => {
                let Some(name_n) = target.child_by_field_name("name") else {
                    continue;
                };
                let cname = node_text(name_n, src);
                let mut methods = Vec::new();
                if let Some(body) = target.child_by_field_name("body") {
                    let mut bcur = body.walk();
                    for sub in body.children(&mut bcur) {
                        let mnode = if sub.kind() == "decorated_definition" {
                            sub.child_by_field_name("definition").unwrap_or(sub)
                        } else {
                            sub
                        };
                        if mnode.kind() == "function_definition" {
                            if let Some(mn) = mnode.child_by_field_name("name") {
                                let mname = node_text(mn, src);
                                if !mname.starts_with('_') && methods.len() < 4 {
                                    methods.push(mname.to_string());
                                }
                            }
                        }
                    }
                }
                let m_str = if methods.is_empty() {
                    String::new()
                } else {
                    format!("({})", methods.join(","))
                };
                if symbols.len() < 8 {
                    symbols.push(format!("class {cname}{m_str}"));
                }
            }
            "function_definition" => {
                if let Some(name_n) = target.child_by_field_name("name") {
                    let fname = node_text(name_n, src);
                    if (!fname.starts_with('_') || fname == "__main__") && symbols.len() < 8 {
                        symbols.push(format!("def {fname}()"));
                    }
                }
            }
            _ => {}
        }
    }

    fn walk_py_imports(n: Node, src: &[u8], out: &mut Vec<String>) {
        match n.kind() {
            "import_from_statement" => {
                if let Some(mn) = n.child_by_field_name("module_name") {
                    let s = node_text(mn, src).trim();
                    if !s.is_empty() {
                        out.push(s.to_string());
                    }
                }
            }
            "import_statement" => {
                let mut c = n.walk();
                for ch in n.children(&mut c) {
                    if ch.kind() == "dotted_name" {
                        out.push(node_text(ch, src).to_string());
                    } else if ch.kind() == "aliased_import" {
                        if let Some(dn) = ch.child_by_field_name("name") {
                            out.push(node_text(dn, src).to_string());
                        }
                    }
                }
            }
            _ => {
                let mut c = n.walk();
                for ch in n.children(&mut c) {
                    walk_py_imports(ch, src, out);
                }
            }
        }
    }
    walk_py_imports(root, src, &mut imports);
    (symbols, imports)
}

fn extract_ts_js_ast(text: &str, ext: &str) -> (Vec<String>, Vec<String>) {
    let mut parser = TsParser::new();
    let lang = match ext {
        "tsx" => tree_sitter_typescript::LANGUAGE_TSX.into(),
        "ts" | "mts" | "cts" => tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
        _ => tree_sitter_javascript::LANGUAGE.into(),
    };
    let _ = parser.set_language(&lang);
    let Some(tree) = parser.parse(text, None) else {
        return (Vec::new(), Vec::new());
    };
    let src = text.as_bytes();
    let root = tree.root_node();
    let mut symbols = Vec::new();
    let mut imports = Vec::new();

    let mut cur = root.walk();
    for child in root.children(&mut cur) {
        if child.kind() == "import_statement" || child.kind() == "export_statement" {
            if let Some(snode) = child.child_by_field_name("source") {
                let raw_s = node_text(snode, src).trim_matches(|c| c == '\'' || c == '"');
                if raw_s.starts_with('.') {
                    imports.push(raw_s.to_string());
                }
            }
        }
        let decl = if child.kind() == "export_statement" {
            child.child_by_field_name("declaration").unwrap_or(child)
        } else {
            child
        };
        if symbols.len() >= 8 {
            continue;
        }
        match decl.kind() {
            "class_declaration" | "abstract_class_declaration" => {
                let Some(nn) = decl.child_by_field_name("name") else {
                    continue;
                };
                let cname = node_text(nn, src);
                let mut methods = Vec::new();
                if let Some(body) = decl.child_by_field_name("body") {
                    let mut bcur = body.walk();
                    for sub in body.children(&mut bcur) {
                        if sub.kind() == "method_definition" {
                            if let Some(mn) = sub.child_by_field_name("name") {
                                let mname = node_text(mn, src);
                                if mname != "constructor"
                                    && !mname.starts_with('_')
                                    && methods.len() < 4
                                {
                                    methods.push(mname.to_string());
                                }
                            }
                        }
                    }
                }
                let m_str = if methods.is_empty() {
                    String::new()
                } else {
                    format!("({})", methods.join(","))
                };
                symbols.push(format!("class {cname}{m_str}"));
            }
            "function_declaration" | "generator_function_declaration" => {
                if let Some(nn) = decl.child_by_field_name("name") {
                    symbols.push(format!("fn {}()", node_text(nn, src)));
                }
            }
            "interface_declaration" => {
                if let Some(nn) = decl.child_by_field_name("name") {
                    symbols.push(format!("interface {}", node_text(nn, src)));
                }
            }
            "type_alias_declaration" => {
                if let Some(nn) = decl.child_by_field_name("name") {
                    symbols.push(format!("type {}", node_text(nn, src)));
                }
            }
            "enum_declaration" => {
                if let Some(nn) = decl.child_by_field_name("name") {
                    symbols.push(format!("enum {}", node_text(nn, src)));
                }
            }
            "lexical_declaration" | "variable_declaration" => {
                let mut dcur = decl.walk();
                for vd in decl.children(&mut dcur) {
                    if vd.kind() == "variable_declarator" {
                        if let (Some(nn), Some(vn)) = (
                            vd.child_by_field_name("name"),
                            vd.child_by_field_name("value"),
                        ) {
                            if matches!(
                                vn.kind(),
                                "arrow_function" | "function_expression" | "function"
                            ) && symbols.len() < 8
                            {
                                symbols.push(format!("fn {}()", node_text(nn, src)));
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }
    (symbols, imports)
}

fn extract_go_ast(text: &str) -> (Vec<String>, Vec<String>) {
    let mut parser = TsParser::new();
    let _ = parser.set_language(&tree_sitter_go::LANGUAGE.into());
    let Some(tree) = parser.parse(text, None) else {
        return (Vec::new(), Vec::new());
    };
    let src = text.as_bytes();
    let root = tree.root_node();
    let mut types_order: Vec<String> = Vec::new();
    let mut recv_methods: HashMap<String, Vec<String>> = HashMap::new();
    let mut funcs: Vec<String> = Vec::new();
    let mut imports: Vec<String> = Vec::new();

    let mut cur = root.walk();
    for child in root.children(&mut cur) {
        match child.kind() {
            "import_declaration" => {
                let mut ic = child.walk();
                for sub in child.children(&mut ic) {
                    if sub.kind() == "import_spec" {
                        if let Some(pn) = sub.child_by_field_name("path") {
                            imports.push(node_text(pn, src).trim_matches('"').to_string());
                        }
                    } else if sub.kind() == "import_spec_list" {
                        let mut lc = sub.walk();
                        for sp in sub.children(&mut lc) {
                            if sp.kind() == "import_spec" {
                                if let Some(pn) = sp.child_by_field_name("path") {
                                    imports.push(node_text(pn, src).trim_matches('"').to_string());
                                }
                            }
                        }
                    }
                }
            }
            "type_declaration" => {
                let mut tc = child.walk();
                for sub in child.children(&mut tc) {
                    if sub.kind() == "type_spec" {
                        if let Some(nn) = sub.child_by_field_name("name") {
                            let tname = node_text(nn, src).to_string();
                            if !types_order.contains(&tname) {
                                types_order.push(tname);
                            }
                        }
                    }
                }
            }
            "method_declaration" => {
                let mname = child
                    .child_by_field_name("name")
                    .map(|n| node_text(n, src).to_string())
                    .unwrap_or_default();
                if let Some(recv) = child.child_by_field_name("receiver") {
                    let raw_r = node_text(recv, src);
                    let rtype: String = raw_r
                        .trim_matches(|c| c == '(' || c == ')')
                        .split_whitespace()
                        .last()
                        .unwrap_or("")
                        .trim_start_matches('*')
                        .chars()
                        .take_while(|c| c.is_alphanumeric() || *c == '_')
                        .collect();
                    if !rtype.is_empty() && !mname.is_empty() {
                        if !types_order.contains(&rtype) {
                            types_order.push(rtype.clone());
                        }
                        recv_methods.entry(rtype).or_default().push(mname);
                    }
                }
            }
            "function_declaration" => {
                if let Some(nn) = child.child_by_field_name("name") {
                    funcs.push(format!("func {}()", node_text(nn, src)));
                }
            }
            _ => {}
        }
    }

    let mut symbols = Vec::new();
    for tname in types_order {
        let ms = recv_methods.remove(&tname).unwrap_or_default();
        let m_str = if ms.is_empty() {
            String::new()
        } else {
            let take_n = ms.len().min(4);
            format!("({})", ms[..take_n].join(","))
        };
        symbols.push(format!("type {tname}{m_str}"));
    }
    symbols.extend(funcs);
    symbols.truncate(8);
    (symbols, imports)
}

fn extract_rs_ast(text: &str) -> (Vec<String>, Vec<String>) {
    let mut parser = TsParser::new();
    let _ = parser.set_language(&tree_sitter_rust::LANGUAGE.into());
    let Some(tree) = parser.parse(text, None) else {
        return (Vec::new(), Vec::new());
    };
    let src = text.as_bytes();
    let root = tree.root_node();
    let mut types_order: Vec<(String, String)> = Vec::new();
    let mut impl_methods: HashMap<String, Vec<String>> = HashMap::new();
    let mut funcs: Vec<String> = Vec::new();
    let mut imports: HashSet<String> = HashSet::new();

    let mut cur = root.walk();
    for child in root.children(&mut cur) {
        match child.kind() {
            "mod_item" => {
                if child.child_by_field_name("body").is_none() {
                    if let Some(nn) = child.child_by_field_name("name") {
                        imports.insert(node_text(nn, src).to_string());
                    }
                }
            }
            "use_declaration" => {
                let raw_u = node_text(child, src);
                if let Some(rest) = raw_u.split("crate::").nth(1) {
                    let seg: String = rest
                        .chars()
                        .take_while(|c| c.is_alphanumeric() || *c == '_')
                        .collect();
                    if !seg.is_empty() {
                        imports.insert(seg);
                    }
                }
            }
            "struct_item" | "enum_item" | "trait_item" => {
                let kind = child.kind().trim_end_matches("_item").to_string();
                if let Some(nn) = child.child_by_field_name("name") {
                    let name = node_text(nn, src).to_string();
                    if !types_order.iter().any(|(_, n)| n == &name) {
                        types_order.push((kind, name));
                    }
                }
            }
            "impl_item" => {
                if let Some(tn) = child.child_by_field_name("type") {
                    let raw_t = node_text(tn, src);
                    let base: String = raw_t
                        .split('<')
                        .next()
                        .unwrap_or(raw_t)
                        .rsplit("::")
                        .next()
                        .unwrap_or(raw_t)
                        .trim()
                        .to_string();
                    if !base.is_empty() {
                        if !types_order.iter().any(|(_, n)| n == &base) {
                            types_order.push(("impl".to_string(), base.clone()));
                        }
                        if let Some(body) = child.child_by_field_name("body") {
                            let mut bc = body.walk();
                            for sub in body.children(&mut bc) {
                                if sub.kind() == "function_item" {
                                    if let Some(mn) = sub.child_by_field_name("name") {
                                        let mname = node_text(mn, src);
                                        if !mname.starts_with('_') {
                                            impl_methods
                                                .entry(base.clone())
                                                .or_default()
                                                .push(mname.to_string());
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            "function_item" => {
                if let Some(nn) = child.child_by_field_name("name") {
                    let fname = node_text(nn, src);
                    if !fname.starts_with('_') || fname == "main" {
                        funcs.push(format!("fn {fname}()"));
                    }
                }
            }
            _ => {}
        }
    }

    let mut symbols = Vec::new();
    for (kind, name) in types_order {
        let ms = impl_methods.remove(&name).unwrap_or_default();
        let m_str = if ms.is_empty() {
            String::new()
        } else {
            let take_n = ms.len().min(4);
            format!("({})", ms[..take_n].join(","))
        };
        symbols.push(format!("{kind} {name}{m_str}"));
    }
    symbols.extend(funcs);
    symbols.truncate(8);
    (symbols, imports.into_iter().collect())
}

fn find_c_declarator_ident<'a>(node: Node<'a>, src: &'a [u8]) -> Option<&'a str> {
    match node.kind() {
        "identifier" | "type_identifier" | "field_identifier" => Some(node_text(node, src)),
        _ => {
            if let Some(d) = node.child_by_field_name("declarator") {
                if let Some(id) = find_c_declarator_ident(d, src) {
                    return Some(id);
                }
            }
            let mut c = node.walk();
            for ch in node.children(&mut c) {
                if matches!(ch.kind(), "identifier" | "type_identifier") {
                    return Some(node_text(ch, src));
                }
            }
            None
        }
    }
}

fn extract_c_ast(text: &str, is_header: bool) -> (Vec<String>, Vec<String>) {
    let (_, _, _, c_inc_re) = atlas_regexes();
    let mut parser = TsParser::new();
    let _ = parser.set_language(&tree_sitter_c::LANGUAGE.into());
    let Some(tree) = parser.parse(text, None) else {
        return (Vec::new(), Vec::new());
    };
    if is_header && (tree.root_node().has_error() || text.contains("__cplusplus")) {
        let mut cpp_parser = TsParser::new();
        if cpp_parser
            .set_language(&tree_sitter_cpp::LANGUAGE.into())
            .is_ok()
        {
            if let Some(cpp_tree) = cpp_parser.parse(text, None) {
                if !cpp_tree.root_node().has_error() {
                    return extract_cpp_ast(text);
                }
            }
        }
    }
    let src = text.as_bytes();
    let root = tree.root_node();
    let mut symbols = Vec::new();
    let imports: Vec<String> = c_inc_re
        .captures_iter(text)
        .filter_map(|cap| cap.get(1).map(|m| m.as_str().to_string()))
        .collect();

    let mut cur = root.walk();
    for child in root.children(&mut cur) {
        if symbols.len() >= 8 {
            break;
        }
        match child.kind() {
            "function_definition" => {
                if let Some(decl) = child.child_by_field_name("declarator") {
                    if let Some(fname) = find_c_declarator_ident(decl, src) {
                        symbols.push(format!("fn {fname}()"));
                    }
                }
            }
            "struct_specifier" => {
                if let Some(nn) = child.child_by_field_name("name") {
                    symbols.push(format!("struct {}", node_text(nn, src)));
                }
            }
            "enum_specifier" => {
                if let Some(nn) = child.child_by_field_name("name") {
                    symbols.push(format!("enum {}", node_text(nn, src)));
                }
            }
            "type_definition" => {
                if let Some(decl) = child.child_by_field_name("declarator") {
                    if let Some(tname) = find_c_declarator_ident(decl, src) {
                        symbols.push(format!("typedef {tname}"));
                    }
                }
            }
            _ => {}
        }
    }
    (symbols, imports)
}

pub(crate) fn is_cpp_ext(ext: &str) -> bool {
    matches!(
        ext.trim_start_matches('.').to_ascii_lowercase().as_str(),
        "cpp" | "cc" | "cxx" | "hpp" | "hh" | "hxx" | "ipp" | "tpp"
    )
}

fn find_cpp_decl_ident(node: Node, src: &[u8]) -> Option<String> {
    match node.kind() {
        "identifier" | "field_identifier" | "type_identifier" => {
            let t = node_text(node, src).trim();
            (!t.is_empty()).then(|| t.to_string())
        }
        "destructor_name" => {
            let t: String = node_text(node, src)
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect();
            (!t.is_empty()).then_some(t)
        }
        "operator_name" | "operator_cast" => {
            let t = node_text(node, src)
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            (!t.is_empty()).then_some(t)
        }
        "template_function" => node
            .child_by_field_name("name")
            .and_then(|n| find_cpp_decl_ident(n, src)),
        "qualified_identifier" => {
            let scope = node
                .child_by_field_name("scope")
                .map(|s| {
                    let mut out = String::new();
                    let mut angle_depth = 0usize;
                    let mut paren_depth = 0usize;
                    for ch in node_text(s, src).chars() {
                        match ch {
                            '(' => {
                                paren_depth += 1;
                                if angle_depth == 0 {
                                    out.push(ch);
                                }
                            }
                            ')' => {
                                paren_depth = paren_depth.saturating_sub(1);
                                if angle_depth == 0 {
                                    out.push(ch);
                                }
                            }
                            '<' if paren_depth == 0 => angle_depth += 1,
                            '>' if paren_depth == 0 && angle_depth > 0 => angle_depth -= 1,
                            c if angle_depth == 0 && !c.is_whitespace() => out.push(c),
                            _ => {}
                        }
                    }
                    out
                })
                .unwrap_or_default();
            let nm = node
                .child_by_field_name("name")
                .and_then(|n| find_cpp_decl_ident(n, src))?;
            if scope.is_empty() {
                Some(nm)
            } else {
                Some(format!("{scope}::{nm}"))
            }
        }
        "function_declarator" | "pointer_declarator" | "init_declarator" | "array_declarator" => {
            node.child_by_field_name("declarator")
                .and_then(|d| find_cpp_decl_ident(d, src))
        }
        "reference_declarator" | "parenthesized_declarator" | "attributed_declarator" => {
            let mut cur = node.walk();
            for ch in node.children(&mut cur) {
                if matches!(
                    ch.kind(),
                    "&" | "&&" | "(" | ")" | "attribute_declaration" | "attribute_specifier"
                ) {
                    continue;
                }
                if let Some(id) = find_cpp_decl_ident(ch, src) {
                    return Some(id);
                }
            }
            None
        }
        _ => None,
    }
}

fn has_cpp_fn_decl(node: Node) -> bool {
    match node.kind() {
        "function_declarator" => true,
        "pointer_declarator" | "init_declarator" | "array_declarator" => node
            .child_by_field_name("declarator")
            .is_some_and(has_cpp_fn_decl),
        "reference_declarator" | "parenthesized_declarator" | "attributed_declarator" => {
            let mut cur = node.walk();
            let found = node.children(&mut cur).any(has_cpp_fn_decl);
            found
        }
        _ => false,
    }
}

fn collect_cpp_ast_items(
    parent: Node,
    src: &[u8],
    depth: usize,
    symbols: &mut Vec<String>,
    imports: &mut Vec<String>,
) {
    if depth > 20 {
        return;
    }
    let mut cur = parent.walk();
    for child in parent.children(&mut cur) {
        match child.kind() {
            "preproc_include" => {
                if let Some(pn) = child.child_by_field_name("path") {
                    if pn.kind() == "string_literal" {
                        let raw = node_text(pn, src).trim().trim_matches('"').trim();
                        if !raw.is_empty() && !imports.iter().any(|x| x == raw) {
                            imports.push(raw.to_string());
                        }
                    }
                }
            }
            "template_declaration"
            | "preproc_ifdef"
            | "preproc_if"
            | "preproc_else"
            | "preproc_elif"
            | "preproc_elifdef"
            | "linkage_specification"
            | "export_declaration"
            | "declaration_list" => {
                collect_cpp_ast_items(child, src, depth + 1, symbols, imports);
            }
            "namespace_definition" => {
                if symbols.len() < 10 {
                    if let Some(nn) = child.child_by_field_name("name") {
                        let nm = node_text(nn, src)
                            .split("::")
                            .filter_map(|seg| {
                                let trimmed = seg.trim();
                                let stripped = trimmed
                                    .strip_prefix("inline")
                                    .filter(|r| r.starts_with(char::is_whitespace))
                                    .unwrap_or(trimmed);
                                let c: String =
                                    stripped.chars().filter(|ch| !ch.is_whitespace()).collect();
                                (!c.is_empty()).then_some(c)
                            })
                            .collect::<Vec<_>>()
                            .join("::");
                        if !nm.is_empty() {
                            symbols.push(format!("namespace {nm}"));
                        }
                    }
                }
                if let Some(body) = child.child_by_field_name("body") {
                    collect_cpp_ast_items(body, src, depth + 1, symbols, imports);
                }
            }
            "class_specifier" | "struct_specifier" | "union_specifier" => {
                if symbols.len() >= 10 || child.child_by_field_name("body").is_none() {
                    continue;
                }
                let Some(nn) = child.child_by_field_name("name") else {
                    continue;
                };
                let cname = node_text(nn, src).trim();
                if cname.is_empty() {
                    continue;
                }
                let kind = child.kind().trim_end_matches("_specifier");
                let mut bases = Vec::new();
                let mut ic = child.walk();
                for sub in child.children(&mut ic) {
                    if sub.kind() == "base_class_clause" {
                        let mut bc = sub.walk();
                        for b in sub.children(&mut bc) {
                            if bases.len() >= 5 {
                                break;
                            }
                            if matches!(
                                b.kind(),
                                "type_identifier" | "qualified_identifier" | "template_type"
                            ) {
                                let bt = node_text(b, src).trim();
                                if !bt.is_empty() {
                                    bases.push(bt.to_string());
                                }
                            }
                        }
                    }
                }
                let mut methods = Vec::new();
                if let Some(body) = child.child_by_field_name("body") {
                    let mut mc = body.walk();
                    for sub in body.children(&mut mc) {
                        if methods.len() >= 4 {
                            break;
                        }
                        let inner = if sub.kind() == "template_declaration" {
                            let mut tc = sub.walk();
                            let found = sub.children(&mut tc).find(|n| {
                                matches!(n.kind(), "function_definition" | "field_declaration")
                            });
                            found.unwrap_or(sub)
                        } else {
                            sub
                        };
                        match inner.kind() {
                            "function_definition" => {
                                if let Some(d) = inner.child_by_field_name("declarator") {
                                    if let Some(mn) = find_cpp_decl_ident(d, src) {
                                        let short = mn.rsplit("::").next().unwrap_or(&mn);
                                        if !short.is_empty() && !methods.iter().any(|m| m == short)
                                        {
                                            methods.push(short.to_string());
                                        }
                                    }
                                }
                            }
                            "field_declaration" => {
                                if let Some(d) = inner.child_by_field_name("declarator") {
                                    if has_cpp_fn_decl(d) {
                                        if let Some(mn) = find_cpp_decl_ident(d, src) {
                                            let short = mn.rsplit("::").next().unwrap_or(&mn);
                                            if !short.is_empty()
                                                && !methods.iter().any(|m| m == short)
                                            {
                                                methods.push(short.to_string());
                                            }
                                        }
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }
                let base_str = if bases.is_empty() {
                    String::new()
                } else {
                    format!(" : {}", bases.join(", "))
                };
                let m_str = if methods.is_empty() {
                    String::new()
                } else {
                    format!("({})", methods.join(","))
                };
                symbols.push(format!("{kind} {cname}{base_str}{m_str}"));
            }
            "enum_specifier" => {
                if symbols.len() < 10 && child.child_by_field_name("body").is_some() {
                    if let Some(nn) = child.child_by_field_name("name") {
                        let nm = node_text(nn, src).trim();
                        if !nm.is_empty() {
                            symbols.push(format!("enum {nm}"));
                        }
                    }
                }
            }
            "concept_definition" => {
                if symbols.len() < 10 {
                    if let Some(nn) = child.child_by_field_name("name") {
                        let nm = node_text(nn, src).trim();
                        if !nm.is_empty() {
                            symbols.push(format!("concept {nm}"));
                        }
                    }
                }
            }
            "alias_declaration" => {
                if symbols.len() < 10 {
                    if let Some(nn) = child.child_by_field_name("name") {
                        let nm = node_text(nn, src).trim();
                        if !nm.is_empty() {
                            symbols.push(format!("using {nm}"));
                        }
                    }
                }
            }
            "type_definition" => {
                if symbols.len() < 10 {
                    if let Some(decl) = child.child_by_field_name("declarator") {
                        if let Some(tname) = find_cpp_decl_ident(decl, src)
                            .or_else(|| find_c_declarator_ident(decl, src).map(str::to_string))
                        {
                            symbols.push(format!("typedef {tname}"));
                        }
                    }
                }
            }
            "function_definition" => {
                if symbols.len() < 10 {
                    if let Some(decl) = child.child_by_field_name("declarator") {
                        if let Some(fname) = find_cpp_decl_ident(decl, src) {
                            symbols.push(format!("fn {fname}()"));
                        }
                    }
                }
            }
            "declaration" if symbols.len() < 10 => {
                if let Some(tn) = child.child_by_field_name("type") {
                    if matches!(
                        tn.kind(),
                        "class_specifier"
                            | "struct_specifier"
                            | "union_specifier"
                            | "enum_specifier"
                    ) && tn.child_by_field_name("body").is_some()
                    {
                        collect_cpp_ast_items(child, src, depth + 1, symbols, imports);
                    }
                }
            }
            _ => {}
        }
    }
}

fn extract_cpp_ast(text: &str) -> (Vec<String>, Vec<String>) {
    let mut parser = TsParser::new();
    let _ = parser.set_language(&tree_sitter_cpp::LANGUAGE.into());
    let Some(tree) = parser.parse(text, None) else {
        return (Vec::new(), Vec::new());
    };
    let mut symbols = Vec::new();
    let mut imports = Vec::new();
    collect_cpp_ast_items(
        tree.root_node(),
        text.as_bytes(),
        0,
        &mut symbols,
        &mut imports,
    );
    (symbols, imports)
}

fn extract_sol_ast(text: &str) -> (Vec<String>, Vec<String>) {
    let mut parser = TsParser::new();
    let _ = parser.set_language(&tree_sitter_solidity::LANGUAGE.into());
    let Some(tree) = parser.parse(text, None) else {
        return (Vec::new(), Vec::new());
    };
    let src = text.as_bytes();
    let root = tree.root_node();
    let mut symbols = Vec::new();
    let mut imports = Vec::new();

    let mut cur = root.walk();
    for child in root.children(&mut cur) {
        match child.kind() {
            "import_directive" => {
                if let Some(sn) = child.child_by_field_name("source") {
                    let raw_s = node_text(sn, src)
                        .trim()
                        .trim_matches(|c| c == '"' || c == '\'');
                    if !raw_s.is_empty() {
                        imports.push(raw_s.to_string());
                    }
                }
            }
            "contract_declaration"
            | "abstract_contract_declaration"
            | "interface_declaration"
            | "library_declaration" => {
                if symbols.len() >= 8 {
                    continue;
                }
                let Some(nn) = child.child_by_field_name("name") else {
                    continue;
                };
                let cname = node_text(nn, src);
                let kind = match child.kind() {
                    "interface_declaration" => "interface",
                    "library_declaration" => "library",
                    "abstract_contract_declaration" => "abstract contract",
                    _ => {
                        let mut hc = child.walk();
                        if child.children(&mut hc).any(|c| c.kind() == "abstract") {
                            "abstract contract"
                        } else {
                            "contract"
                        }
                    }
                };
                let mut bases = Vec::new();
                let mut ic = child.walk();
                for sub in child.children(&mut ic) {
                    if sub.kind() == "inheritance_specifier" && bases.len() < 6 {
                        let anc = sub.child_by_field_name("ancestor").or_else(|| {
                            let mut sc = sub.walk();
                            let found = sub
                                .children(&mut sc)
                                .find(|n| matches!(n.kind(), "user_defined_type" | "identifier"));
                            found
                        });
                        if let Some(an) = anc {
                            let bname = node_text(an, src).split('(').next().unwrap_or("").trim();
                            if !bname.is_empty() {
                                bases.push(bname.to_string());
                            }
                        }
                    }
                }
                let mut members = Vec::new();
                if let Some(body) = child.child_by_field_name("body") {
                    let mut bc = body.walk();
                    for sub in body.children(&mut bc) {
                        if members.len() >= 4 {
                            break;
                        }
                        match sub.kind() {
                            "function_definition" | "modifier_definition" => {
                                if let Some(mn) = sub.child_by_field_name("name") {
                                    let mname = node_text(mn, src);
                                    if !mname.starts_with('_') {
                                        members.push(mname.to_string());
                                    }
                                }
                            }
                            "fallback_receive_definition" => {
                                let mut fc = sub.walk();
                                let is_recv = sub
                                    .children(&mut fc)
                                    .take_while(|c| c.kind() != "(" && c.kind() != "parameter")
                                    .any(|c| {
                                        c.kind() == "receive" || node_text(c, src) == "receive"
                                    });
                                members
                                    .push(if is_recv { "receive" } else { "fallback" }.to_string());
                            }
                            _ => {}
                        }
                    }
                }
                let base_str = if bases.is_empty() {
                    String::new()
                } else {
                    format!(" : {}", bases.join(", "))
                };
                let m_str = if members.is_empty() {
                    String::new()
                } else {
                    format!("({})", members.join(","))
                };
                symbols.push(format!("{kind} {cname}{base_str}{m_str}"));
            }
            "struct_declaration"
            | "enum_declaration"
            | "event_definition"
            | "error_declaration"
            | "user_defined_type_definition"
            | "user_defined_value_type_definition"
            | "function_definition" => {
                if symbols.len() >= 8 {
                    continue;
                }
                if let Some(nn) = child.child_by_field_name("name") {
                    let nm = node_text(nn, src);
                    let entry = match child.kind() {
                        "struct_declaration" => format!("struct {nm}"),
                        "enum_declaration" => format!("enum {nm}"),
                        "event_definition" => format!("event {nm}"),
                        "error_declaration" => format!("error {nm}"),
                        "function_definition" => format!("fn {nm}()"),
                        _ => format!("type {nm}"),
                    };
                    symbols.push(entry);
                }
            }
            _ => {}
        }
    }
    (symbols, imports)
}

fn extract_vy_ast(text: &str, stem: &str, is_vyi: bool) -> (Vec<String>, Vec<String>) {
    static DIR_RE: OnceLock<Regex> = OnceLock::new();
    let dir_re = DIR_RE.get_or_init(|| {
        Regex::new(
            r"(?m)^\s*(implements|uses|exports|initializes)\s*:\s*(?:\(([^)]*)\)|([^\r\n#]+))",
        )
        .unwrap()
    });

    let mut parser = TsParser::new();
    let _ = parser.set_language(&tree_sitter_python::LANGUAGE.into());
    let shadow = changes::normalize_vyper_for_ts(text);
    let Some(tree) = parser.parse(shadow.as_ref(), None) else {
        return (Vec::new(), Vec::new());
    };
    let src = text.as_bytes();
    let root = tree.root_node();

    let clean_text = deps::strip_vyper_comments_and_docstrings(text);
    let mut bases: Vec<String> = Vec::new();
    let mut imports: Vec<String> = Vec::new();
    for cap in dir_re.captures_iter(&clean_text) {
        let kw = &cap[1];
        let raw_body = cap
            .get(2)
            .or_else(|| cap.get(3))
            .map(|m| m.as_str())
            .unwrap_or("");
        for item in raw_body.split(',') {
            let trimmed = item
                .trim()
                .trim_matches(|c| c == '(' || c == ')' || c == '[' || c == ']');
            if trimmed.is_empty() || (trimmed.contains(":=") && !trimmed.contains('[')) {
                continue;
            }
            let clean = trimmed
                .split('[')
                .next()
                .unwrap_or("")
                .trim()
                .split(".__interface__")
                .next()
                .unwrap_or("")
                .trim();
            if clean.is_empty() {
                continue;
            }
            if !imports.iter().any(|x| x == clean) {
                imports.push(clean.to_string());
            }
            if matches!(kw, "implements" | "uses" | "initializes")
                && bases.len() < 6
                && !bases.iter().any(|b| b == clean)
            {
                bases.push(clean.to_string());
            }
        }
    }

    let mut fns: Vec<String> = Vec::new();
    let mut sub_syms: Vec<String> = Vec::new();
    let mut cur = root.walk();
    for child in root.children(&mut cur) {
        let target = if child.kind() == "decorated_definition" {
            child.child_by_field_name("definition").unwrap_or(child)
        } else {
            child
        };
        match target.kind() {
            "import_from_statement" => {
                if let Some(mn) = target.child_by_field_name("module_name") {
                    let s = node_text(mn, src).trim();
                    if !s.is_empty() {
                        imports.push(s.to_string());
                    }
                }
                let mut ic = target.walk();
                for ch in target.children(&mut ic) {
                    if ch.kind() == "dotted_name" {
                        let dn = node_text(ch, src).trim();
                        if !dn.is_empty() && !imports.iter().any(|x| x == dn) {
                            imports.push(dn.to_string());
                        }
                    } else if ch.kind() == "aliased_import" {
                        if let Some(nn) = ch.child_by_field_name("name") {
                            let dn = node_text(nn, src).trim();
                            if !dn.is_empty() {
                                imports.push(dn.to_string());
                            }
                        }
                    }
                }
            }
            "import_statement" => {
                let mut ic = target.walk();
                for ch in target.children(&mut ic) {
                    if ch.kind() == "dotted_name" {
                        imports.push(node_text(ch, src).to_string());
                    } else if ch.kind() == "aliased_import" {
                        if let Some(dn) = ch.child_by_field_name("name") {
                            imports.push(node_text(dn, src).to_string());
                        }
                    }
                }
            }
            "function_definition" => {
                if let Some(nn) = target.child_by_field_name("name") {
                    let fname = node_text(nn, src);
                    if !fname.starts_with('_') || fname == "__init__" || fname == "__default__" {
                        fns.push(fname.to_string());
                    }
                }
            }
            "class_definition" if sub_syms.len() < 7 => {
                if let Some(nn) = target.child_by_field_name("name") {
                    let nm = node_text(nn, src);
                    let raw_slice = text
                        .get(target.start_byte().min(text.len())..)
                        .unwrap_or("");
                    if raw_slice.starts_with("interface ") || raw_slice.starts_with("interface\t") {
                        let mut imembers = Vec::new();
                        if let Some(body) = target.child_by_field_name("body") {
                            let mut bc = body.walk();
                            for sub in body.children(&mut bc) {
                                let st = if sub.kind() == "decorated_definition" {
                                    sub.child_by_field_name("definition").unwrap_or(sub)
                                } else {
                                    sub
                                };
                                if st.kind() == "function_definition" && imembers.len() < 4 {
                                    if let Some(mn) = st.child_by_field_name("name") {
                                        imembers.push(node_text(mn, src).to_string());
                                    }
                                }
                            }
                        }
                        let ms = if imembers.is_empty() {
                            String::new()
                        } else {
                            format!("({})", imembers.join(","))
                        };
                        sub_syms.push(format!("interface {nm}{ms}"));
                    } else if raw_slice.starts_with("struct ") || raw_slice.starts_with("struct\t")
                    {
                        sub_syms.push(format!("struct {nm}"));
                    } else if raw_slice.starts_with("event ") || raw_slice.starts_with("event\t") {
                        sub_syms.push(format!("event {nm}"));
                    }
                }
            }
            "with_statement" if sub_syms.len() < 7 => {
                let raw_slice = text
                    .get(target.start_byte().min(text.len())..)
                    .unwrap_or("");
                for kw in ["enum", "flag"] {
                    if let Some(after) = raw_slice
                        .strip_prefix(kw)
                        .filter(|r| r.starts_with(' ') || r.starts_with('\t'))
                    {
                        let nm: String = after
                            .trim_start()
                            .chars()
                            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                            .collect();
                        if !nm.is_empty() {
                            sub_syms.push(format!("{kw} {nm}"));
                        }
                    }
                }
            }
            _ => {}
        }
    }

    let mut symbols = Vec::new();
    if !stem.is_empty() && (!fns.is_empty() || !bases.is_empty() || is_vyi) {
        let role = if is_vyi { "vyper interface" } else { "vyper" };
        let base_str = if bases.is_empty() {
            String::new()
        } else {
            format!(" : {}", bases.join(", "))
        };
        let fn_take = fns.len().min(4);
        let fn_str = if fn_take == 0 {
            String::new()
        } else {
            format!("({})", fns[..fn_take].join(","))
        };
        symbols.push(format!("{role} {stem}{base_str}{fn_str}"));
    }
    for s in sub_syms {
        if symbols.len() >= 8 {
            break;
        }
        symbols.push(s);
    }
    (symbols, imports)
}

fn extract_move_ast(text: &str, stem: &str) -> (Vec<String>, Vec<String>) {
    let clean = deps::strip_move_comments_and_strings(text);
    let mod_name = deps::extract_declared_move_module(&clean)
        .map(|(a, m)| format!("{a}::{m}"))
        .unwrap_or_else(|| stem.to_string());
    let mut imports = Vec::new();
    for (pkg, m, _) in deps::parse_move_use_and_friend_specs(&clean) {
        let spec = format!("{pkg}::{m}");
        if !imports.iter().any(|x| x == &spec) {
            imports.push(spec);
        }
    }

    let mut parser = TsParser::new();
    let _ = parser.set_language(&tree_sitter_rust::LANGUAGE.into());
    let shadow = changes::normalize_move_for_ts(text);
    let mut fns = Vec::new();
    let mut sub_syms = Vec::new();
    if let Some(tree) = parser.parse(shadow.as_ref(), None) {
        let src = text.as_bytes();
        let mut stack = vec![tree.root_node()];
        while let Some(node) = stack.pop() {
            match node.kind() {
                "function_item" => {
                    if let Some(nn) = node.child_by_field_name("name") {
                        let fnm = node_text(nn, src).trim().trim_matches('`');
                        if !fnm.is_empty() && !fnm.starts_with("test_") && fns.len() < 6 {
                            fns.push(fnm.to_string());
                        }
                    }
                    continue;
                }
                "struct_item" if sub_syms.len() < 6 => {
                    if let Some(nn) = node.child_by_field_name("name") {
                        let snm = node_text(nn, src).trim();
                        if !snm.is_empty() {
                            sub_syms.push(format!("struct {snm}"));
                        }
                    }
                    continue;
                }
                "enum_item" if sub_syms.len() < 6 => {
                    if let Some(nn) = node.child_by_field_name("name") {
                        let enm = node_text(nn, src).trim();
                        if !enm.is_empty() {
                            sub_syms.push(format!("enum {enm}"));
                        }
                    }
                    continue;
                }
                _ => {}
            }
            let mut cur = node.walk();
            let children: Vec<_> = node.children(&mut cur).collect();
            for ch in children.into_iter().rev() {
                stack.push(ch);
            }
        }
    }

    let mut symbols = Vec::new();
    if !mod_name.is_empty() && (!fns.is_empty() || !sub_syms.is_empty()) {
        let fn_take = fns.len().min(4);
        let fn_str = if fn_take == 0 {
            String::new()
        } else {
            format!("({})", fns[..fn_take].join(","))
        };
        symbols.push(format!("move {mod_name}{fn_str}"));
    }
    for s in sub_syms {
        if symbols.len() >= 8 {
            break;
        }
        symbols.push(s);
    }
    (symbols, imports)
}

fn detect_git_dirty_paths(root: &Path) -> HashSet<String> {
    if !root.join(".git").exists() {
        return HashSet::new();
    }
    let Ok(out) = Command::new("git")
        .args(["status", "--porcelain", "-uno"])
        .current_dir(root)
        .output()
    else {
        return HashSet::new();
    };
    if !out.status.success() {
        return HashSet::new();
    }
    let mut dirty = HashSet::new();
    for ln in String::from_utf8_lossy(&out.stdout).lines() {
        if ln.len() > 3 {
            let rel = ln[3..].trim().trim_matches('"').replace('\\', "/");
            let final_rel = rel.rsplit(" -> ").next().unwrap_or(&rel).trim().to_string();
            dirty.insert(final_rel);
        }
    }
    dirty
}

pub fn scan_workspace(root: &Path, focus: &str, max_files: usize, stale_days: u64) -> AtlasData {
    let t0 = Instant::now();
    let (md_re, todo_re, go_mod_re, _) = atlas_regexes();
    let root_canon = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let focus_l = focus.trim().to_lowercase();
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let stale_cutoff = now_secs.saturating_sub(stale_days * 86400);

    let dirty_paths = detect_git_dirty_paths(&root_canon);
    let go_mod_name = fs::read_to_string(root_canon.join("go.mod"))
        .ok()
        .and_then(|s| {
            go_mod_re
                .captures(&s)
                .and_then(|c| c.get(1))
                .map(|m| m.as_str().to_string())
        })
        .unwrap_or_default();

    let mut code_records: Vec<CodeRecord> = Vec::new();
    let mut doc_records: Vec<DocRecord> = Vec::new();
    let mut data_records: Vec<DataRecord> = Vec::new();
    let mut entrypoints: Vec<String> = Vec::new();
    let mut stale_todos: Vec<String> = Vec::new();
    let mut dir_counts: HashMap<String, usize> = HashMap::new();
    let mut raw_imports_by_file: Vec<(PathBuf, String, Vec<String>)> = Vec::new();
    let mut total_raw_bytes = 0u64;
    let mut total_files = 0usize;

    let walker = WalkBuilder::new(&root_canon)
        .hidden(false)
        .git_ignore(true)
        .git_global(false)
        .git_exclude(true)
        .filter_entry(|e| {
            if e.depth() == 0 {
                return true;
            }
            let nm = e.file_name().to_string_lossy();
            if e.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                return !SKIP_DIRS.contains(&nm.as_ref()) && !nm.starts_with(".git");
            }
            true
        })
        .build();

    for entry in walker.flatten() {
        if !entry.file_type().map(|t| t.is_file()).unwrap_or(false) {
            continue;
        }
        let fpath = entry.path().to_path_buf();
        let fname = entry.file_name().to_string_lossy().to_string();
        if fname.starts_with('.') && fname != ".env.example" {
            continue;
        }
        let Ok(rel) = fpath.strip_prefix(&root_canon) else {
            continue;
        };
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        let top_bucket = rel
            .components()
            .next()
            .map(|c| {
                if rel.components().count() > 1 {
                    c.as_os_str().to_string_lossy().to_string()
                } else {
                    ".".to_string()
                }
            })
            .unwrap_or_else(|| ".".to_string());

        if !focus_l.is_empty() && !rel_str.to_lowercase().contains(&focus_l) {
            *dir_counts.entry(top_bucket).or_insert(0) += 1;
            continue;
        }

        let Ok(meta) = entry.metadata() else { continue };
        let ext = fpath
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let is_data_ext = matches!(
            ext.as_str(),
            "xlsx"
                | "csv"
                | "tsv"
                | "sqlite"
                | "db"
                | "sqlite3"
                | "docx"
                | "pptx"
                | "pdf"
                | "json"
                | "jsonl"
                | "gz"
                | "tgz"
                | "zip"
        ) && !matches!(
            fname.as_str(),
            "package.json" | "package-lock.json" | "tsconfig.json" | "Cargo.lock"
        );
        if meta.len() > 600_000 && !is_data_ext {
            continue;
        }

        total_files += 1;
        total_raw_bytes += meta.len();
        *dir_counts.entry(top_bucket).or_insert(0) += 1;

        if ENTRYPOINT_NAMES.contains(&fname.as_str()) {
            entrypoints.push(rel_str.clone());
        }

        let mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);

        let is_code = matches!(
            ext.as_str(),
            "py" | "ts"
                | "tsx"
                | "js"
                | "jsx"
                | "mjs"
                | "cjs"
                | "go"
                | "rs"
                | "c"
                | "cc"
                | "cpp"
                | "cxx"
                | "h"
                | "hh"
                | "hpp"
                | "hxx"
                | "ipp"
                | "tpp"
                | "sol"
                | "vy"
                | "vyi"
                | "move"
        ) && !fname.ends_with(".d.ts");

        if is_code {
            let Ok(bytes) = fs::read(&fpath) else {
                continue;
            };
            let txt = String::from_utf8_lossy(&bytes);
            let stem_s = fpath.file_stem().and_then(|s| s.to_str()).unwrap_or("");
            let (syms, imps) = match ext.as_str() {
                "py" => extract_py_ast(&txt),
                "ts" | "tsx" | "js" | "jsx" | "mjs" | "cjs" => extract_ts_js_ast(&txt, &ext),
                "go" => extract_go_ast(&txt),
                "rs" => extract_rs_ast(&txt),
                "sol" => extract_sol_ast(&txt),
                "vy" | "vyi" => extract_vy_ast(&txt, stem_s, ext == "vyi"),
                "move" => extract_move_ast(&txt, stem_s),
                "c" | "h" => extract_c_ast(&txt, ext == "h"),
                "cpp" | "cc" | "cxx" | "hpp" | "hh" | "hxx" | "ipp" | "tpp" => {
                    extract_cpp_ast(&txt)
                }
                _ => (Vec::new(), Vec::new()),
            };
            raw_imports_by_file.push((fpath.clone(), ext.clone(), imps));

            if mtime > 0 && mtime < stale_cutoff && stale_todos.len() < 6 {
                if let Some(cap) = todo_re.captures(&txt) {
                    let age_d = now_secs.saturating_sub(mtime) / 86400;
                    let kind = cap.get(1).map(|m| m.as_str()).unwrap_or("TODO");
                    let body: String = cap
                        .get(2)
                        .map(|m| m.as_str().trim())
                        .unwrap_or("")
                        .chars()
                        .take(60)
                        .collect();
                    stale_todos.push(format!("`{rel_str}` ({age_d}d old {kind}: {body})"));
                }
            }

            let stem = fpath
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_string();
            code_records.push(CodeRecord {
                dirty: dirty_paths.contains(&rel_str),
                path: rel_str,
                stem,
                lines: txt.bytes().filter(|&b| b == b'\n').count() + 1,
                mtime,
                symbols: syms,
                hub_refs: 0,
                score: 0.0,
            });
        } else if matches!(ext.as_str(), "md" | "mdx" | "rst" | "txt") {
            let Ok(bytes) = fs::read(&fpath) else {
                continue;
            };
            let txt = String::from_utf8_lossy(&bytes);
            let headings: Vec<String> = md_re
                .captures_iter(&txt)
                .take(4)
                .filter_map(|c| {
                    c.get(2)
                        .map(|m| m.as_str().trim().chars().take(70).collect::<String>())
                })
                .collect();
            doc_records.push(DocRecord {
                path: rel_str,
                lines: txt.bytes().filter(|&b| b == b'\n').count() + 1,
                mtime,
                headings,
            });
        } else if is_data_ext {
            if let Some(summary) = fingerprint_data_artifact(&fpath, &ext, meta.len()) {
                data_records.push(DataRecord {
                    path: rel_str,
                    bytes: meta.len(),
                    mtime,
                    summary,
                });
            }
        }
    }

    let known_rel: HashSet<String> = code_records.iter().map(|r| r.path.clone()).collect();
    let mut inbound_by_path: HashMap<String, usize> = HashMap::new();
    let mut inbound_by_stem: HashMap<String, usize> = HashMap::new();
    let mut directed_edges: Vec<(String, String)> = Vec::new();

    for (src_f, ext, imps) in raw_imports_by_file {
        let src_rel = src_f
            .strip_prefix(&root_canon)
            .unwrap_or(&src_f)
            .to_string_lossy()
            .replace('\\', "/");
        let src_dir = src_f.parent().unwrap_or(&root_canon);
        for imp in imps {
            let mut matched_rel = String::new();
            if matches!(ext.as_str(), "ts" | "tsx" | "js" | "jsx" | "mjs" | "cjs")
                && imp.starts_with('.')
            {
                let base = src_dir.join(&imp);
                let mut cands = vec![base.clone()];
                if let Some(bext) = base.extension().and_then(|e| e.to_str()) {
                    if matches!(bext, "js" | "mjs" | "cjs") {
                        let stem_p = base.with_extension("");
                        cands.push(stem_p.with_extension("ts"));
                        cands.push(stem_p.with_extension("tsx"));
                    }
                } else {
                    for ec in ["ts", "tsx", "js", "jsx", "mjs"] {
                        cands.push(PathBuf::from(format!("{}.{ec}", base.display())));
                        cands.push(base.join(format!("index.{ec}")));
                    }
                }
                for c in cands {
                    if let Ok(canon_c) = fs::canonicalize(&c) {
                        if let Ok(rel_c) = canon_c.strip_prefix(&root_canon) {
                            let rs = rel_c.to_string_lossy().replace('\\', "/");
                            if known_rel.contains(&rs) {
                                matched_rel = rs;
                                break;
                            }
                        }
                    }
                }
            } else if ext == "go" && !go_mod_name.is_empty() && imp.starts_with(&go_mod_name) {
                let sub_rel = imp[go_mod_name.len()..].trim_start_matches('/');
                let prefix = if sub_rel.is_empty() {
                    String::new()
                } else {
                    format!("{sub_rel}/")
                };
                for kp in &known_rel {
                    if kp.ends_with(".go") && !kp.ends_with("_test.go") {
                        let same_pkg = if prefix.is_empty() {
                            !kp.contains('/')
                        } else {
                            kp.starts_with(&prefix) && !kp[prefix.len()..].contains('/')
                        };
                        if same_pkg {
                            *inbound_by_path.entry(kp.clone()).or_insert(0) += 1;
                        }
                    }
                }
                continue;
            } else if ext == "rs" {
                for cand_rel in [
                    format!("src/{imp}.rs"),
                    format!("src/{imp}/mod.rs"),
                    format!("{imp}.rs"),
                ] {
                    if known_rel.contains(&cand_rel) {
                        matched_rel = cand_rel;
                        break;
                    }
                }
            } else if matches!(
                ext.as_str(),
                "c" | "h" | "cc" | "cpp" | "cxx" | "hpp" | "hh" | "hxx" | "ipp" | "tpp"
            ) {
                if imp.is_empty()
                    || imp.contains('\0')
                    || imp.contains(':')
                    || imp.starts_with('/')
                    || imp.starts_with('\\')
                {
                    continue;
                }
                let norm_imp = imp.replace('\\', "/");
                let clean = norm_imp.trim_start_matches("./");
                let mut cands = Vec::new();
                if let Ok(rel_src_dir) = src_dir.strip_prefix(&root_canon) {
                    let joined_rel = rel_src_dir.join(&norm_imp);
                    let mut ok_lex = true;
                    let mut depth = 0isize;
                    for comp in joined_rel.components() {
                        match comp {
                            std::path::Component::Normal(_) => depth += 1,
                            std::path::Component::ParentDir => {
                                depth -= 1;
                                if depth < 0 {
                                    ok_lex = false;
                                    break;
                                }
                            }
                            std::path::Component::CurDir => {}
                            _ => {
                                ok_lex = false;
                                break;
                            }
                        }
                    }
                    if ok_lex {
                        cands.push(src_dir.join(&norm_imp));
                    }
                }
                if !norm_imp.starts_with("../") && !clean.contains("..") {
                    cands.push(root_canon.join(clean));
                    cands.push(root_canon.join("include").join(clean));
                    cands.push(root_canon.join("src").join(clean));
                    let mut anc = src_dir;
                    while let Some(p_anc) = anc.parent() {
                        if !p_anc.starts_with(&root_canon) {
                            break;
                        }
                        cands.push(p_anc.join(clean));
                        cands.push(p_anc.join("include").join(clean));
                        if p_anc == root_canon {
                            break;
                        }
                        anc = p_anc;
                    }
                }
                for cand in cands {
                    if let Ok(canon_h) = fs::canonicalize(&cand) {
                        if let Ok(rel_h) = canon_h.strip_prefix(&root_canon) {
                            let rs = rel_h.to_string_lossy().replace('\\', "/");
                            if known_rel.contains(&rs) {
                                matched_rel = rs;
                                break;
                            }
                        }
                    }
                }
            } else if ext == "sol" {
                let mut cands = Vec::new();
                if imp.starts_with('.') {
                    cands.push(src_dir.join(&imp));
                } else {
                    let clean = imp.trim_start_matches('/');
                    cands.push(root_canon.join(clean));
                    cands.push(root_canon.join("src").join(clean));
                    cands.push(root_canon.join("contracts").join(clean));
                }
                for cand in cands {
                    if let Ok(canon_s) = fs::canonicalize(&cand) {
                        if let Ok(rel_s) = canon_s.strip_prefix(&root_canon) {
                            let rs = rel_s.to_string_lossy().replace('\\', "/");
                            if known_rel.contains(&rs) {
                                matched_rel = rs;
                                break;
                            }
                        }
                    }
                }
            } else if matches!(ext.as_str(), "vy" | "vyi") {
                let slash = imp.trim_start_matches('.').replace('.', "/");
                if !slash.is_empty() {
                    let mut specs = vec![slash.clone()];
                    if let Some((parent_mod, _)) = slash.rsplit_once('/') {
                        if !parent_mod.is_empty() {
                            specs.push(parent_mod.to_string());
                        }
                    }
                    let subdirs = [
                        "",
                        "src",
                        "contracts",
                        "interfaces",
                        "src/interfaces",
                        "contracts/interfaces",
                        "modules",
                        "src/modules",
                        "contracts/modules",
                        "lib",
                    ];
                    let mut cands = Vec::new();
                    for sp in &specs {
                        for vext in ["vyi", "vy"] {
                            let f = format!("{sp}.{vext}");
                            cands.push(src_dir.join(&f));
                            for sd in subdirs {
                                if sd.is_empty() {
                                    cands.push(root_canon.join(&f));
                                } else {
                                    cands.push(root_canon.join(sd).join(&f));
                                }
                            }
                        }
                    }
                    for cand in cands {
                        if let Ok(canon_v) = fs::canonicalize(&cand) {
                            if let Ok(rel_v) = canon_v.strip_prefix(&root_canon) {
                                let rs = rel_v.to_string_lossy().replace('\\', "/");
                                if known_rel.contains(&rs) {
                                    matched_rel = rs;
                                    break;
                                }
                            }
                        }
                    }
                }
            } else if ext == "move" {
                let mod_nm = imp.rsplit("::").next().unwrap_or(&imp).trim();
                if !mod_nm.is_empty()
                    && !mod_nm.contains('/')
                    && !mod_nm.contains('\\')
                    && !mod_nm.contains("..")
                {
                    let fname_mv = format!("{mod_nm}.move");
                    let cands = [
                        src_dir.join(&fname_mv),
                        root_canon.join("sources").join(&fname_mv),
                        root_canon.join(&fname_mv),
                    ];
                    for cand in cands {
                        if let Ok(canon_m) = fs::canonicalize(&cand) {
                            if let Ok(rel_m) = canon_m.strip_prefix(&root_canon) {
                                let rs = rel_m.to_string_lossy().replace('\\', "/");
                                if known_rel.contains(&rs) {
                                    matched_rel = rs;
                                    break;
                                }
                            }
                        }
                    }
                }
            }

            if !matched_rel.is_empty() {
                *inbound_by_path.entry(matched_rel.clone()).or_insert(0) += 1;
                if src_rel != matched_rel {
                    directed_edges.push((src_rel.clone(), matched_rel));
                }
            } else {
                let stem = if imp.contains('/') {
                    Path::new(&imp)
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .unwrap_or("")
                } else {
                    imp.rsplit('.').next().unwrap_or("")
                };
                if !stem.is_empty() {
                    *inbound_by_stem.entry(stem.to_string()).or_insert(0) += 1;
                }
            }
        }
    }

    // Personalized PageRank (8 power iterations, damping=0.85) biased toward dirty & focus files
    let n_nodes = code_records.len();
    let mut ppr_scores = vec![1.0_f64; n_nodes];
    if n_nodes > 1 {
        let idx_of: HashMap<&str, usize> = code_records
            .iter()
            .enumerate()
            .map(|(i, r)| (r.path.as_str(), i))
            .collect();
        let focus_low = focus.to_ascii_lowercase();
        let mut pers = vec![1.0_f64; n_nodes];
        for (i, r) in code_records.iter().enumerate() {
            if r.dirty {
                pers[i] += 3.0;
            }
            if !focus_low.is_empty() && r.path.to_ascii_lowercase().contains(&focus_low) {
                pers[i] += 5.0;
            }
        }
        let pers_sum: f64 = pers.iter().sum::<f64>().max(1e-9);
        for w in &mut pers {
            *w /= pers_sum;
        }
        let mut out_adj: Vec<Vec<usize>> = vec![Vec::new(); n_nodes];
        for (u_s, v_s) in &directed_edges {
            if let (Some(&u), Some(&v)) = (idx_of.get(u_s.as_str()), idx_of.get(v_s.as_str())) {
                if !out_adj[u].contains(&v) {
                    out_adj[u].push(v);
                }
            }
        }
        ppr_scores = pers.clone();
        let damping = 0.85_f64;
        for _ in 0..8 {
            let mut next = vec![0.0_f64; n_nodes];
            let mut sink_mass = 0.0_f64;
            for u in 0..n_nodes {
                if out_adj[u].is_empty() {
                    sink_mass += ppr_scores[u];
                } else {
                    let share = ppr_scores[u] / (out_adj[u].len() as f64);
                    for &v in &out_adj[u] {
                        next[v] += damping * share;
                    }
                }
            }
            for i in 0..n_nodes {
                next[i] += (1.0 - damping + damping * sink_mass) * pers[i];
            }
            ppr_scores = next;
        }
    }

    let ep_set: HashSet<String> = entrypoints.iter().cloned().collect();
    let scale = (n_nodes.max(1)) as f64;
    for (i, rec) in code_records.iter_mut().enumerate() {
        let hub = inbound_by_path.get(&rec.path).copied().unwrap_or(0)
            + inbound_by_stem.get(&rec.stem).copied().unwrap_or(0);
        rec.hub_refs = hub;
        rec.score = (ppr_scores[i] * scale) * 6.0
            + (hub as f64) * 2.5
            + if rec.dirty { 3.0 } else { 0.0 }
            + (rec.symbols.len().min(6) as f64) * 1.2
            + if ep_set.contains(&rec.path) { 1.0 } else { 0.0 };
    }

    code_records.sort_by(|a, b| {
        b.score
            .partial_cmp(&a.score)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| b.mtime.cmp(&a.mtime))
    });
    doc_records.sort_by_key(|a| std::cmp::Reverse(a.mtime));
    entrypoints.sort();
    entrypoints.truncate(10);

    let mut top_dirs: Vec<(String, usize)> = dir_counts.into_iter().collect();
    top_dirs.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    top_dirs.truncate(10);

    code_records.truncate(max_files);
    doc_records.truncate(max_files.min(8));
    data_records.sort_by_key(|a| std::cmp::Reverse(a.mtime));
    data_records.truncate(max_files.min(10));

    let root_name = root_canon
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("workspace")
        .to_string();
    let elapsed_ms = (t0.elapsed().as_secs_f64() * 1000.0 * 10.0).round() / 10.0;

    AtlasData {
        root: root_name,
        elapsed_ms,
        scanned_files: total_files,
        raw_bytes: total_raw_bytes,
        raw_tokens_if_read_all: total_raw_bytes.div_ceil(4),
        top_dirs,
        entrypoints,
        top_code: code_records,
        top_docs: doc_records,
        top_data: data_records,
        stale_todo_traps: stale_todos,
    }
}

fn human_bytes(b: u64) -> String {
    if b < 1024 {
        format!("{b}B")
    } else if b < 1024 * 1024 {
        format!("{:.1}KB", (b as f64) / 1024.0)
    } else {
        format!("{:.1}MB", (b as f64) / (1024.0 * 1024.0))
    }
}

fn fingerprint_data_artifact(fpath: &Path, ext: &str, bytes: u64) -> Option<String> {
    use std::io::Read;
    let sz = human_bytes(bytes);
    match ext {
        "xlsx" => {
            let mut sheets = Vec::new();
            if let Ok(f) = fs::File::open(fpath) {
                if let Ok(mut za) = zip::ZipArchive::new(f) {
                    if let Ok(mut wf) = za.by_name("xl/workbook.xml") {
                        let mut wxml = String::new();
                        let _ = wf.read_to_string(&mut wxml);
                        static SHEET_RE: OnceLock<Regex> = OnceLock::new();
                        let re = SHEET_RE.get_or_init(|| {
                            Regex::new(r#"<sheet\b[^>]*\bname="([^"]+)""#).unwrap()
                        });
                        for cap in re.captures_iter(&wxml) {
                            sheets.push(cap[1].to_string());
                        }
                    }
                }
            }
            if sheets.is_empty() {
                Some(format!("{sz} xlsx workbook"))
            } else {
                Some(format!("{sz} xlsx, sheets={sheets:?}"))
            }
        }
        "csv" | "tsv" => {
            let mut head_buf = Vec::with_capacity(2048);
            if let Ok(f) = fs::File::open(fpath) {
                let _ = f.take(2048).read_to_end(&mut head_buf);
            }
            let (txt, enc) = if let Ok(s) =
                std::str::from_utf8(head_buf.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&head_buf))
            {
                (s.to_string(), "utf-8")
            } else {
                let (cow, _) = encoding_rs::GB18030.decode_without_bom_handling(&head_buf);
                (cow.into_owned(), "gbk")
            };
            let sep = if ext == "tsv" { '\t' } else { ',' };
            let cols: Vec<String> = txt
                .lines()
                .next()
                .unwrap_or("")
                .split(sep)
                .take(8)
                .map(|c| c.trim().trim_matches('"').to_string())
                .filter(|c| !c.is_empty())
                .collect();
            Some(format!("{sz} {enc} {ext}, cols={cols:?}"))
        }
        "sqlite" | "db" | "sqlite3" => {
            let mut hdr = [0u8; 16];
            let is_sql = fs::File::open(fpath)
                .and_then(|mut f| f.read_exact(&mut hdr))
                .map(|_| &hdr == b"SQLite format 3\0")
                .unwrap_or(false);
            let kind = if is_sql { "sqlite3 db" } else { "db file" };
            Some(format!("{sz} {kind}"))
        }
        _ => Some(format!("{sz} {ext}")),
    }
}

fn fast_shell_and_browser_summary() -> String {
    let mut parts = vec![format!(
        "OS={}/{}",
        std::env::consts::OS,
        std::env::consts::ARCH
    )];
    #[cfg(windows)]
    {
        let has_pwsh = Path::new(r"C:\Program Files\PowerShell\7\pwsh.exe").is_file()
            || std::env::var_os("PATH")
                .map(|v| std::env::split_paths(&v).any(|d| d.join("pwsh.exe").is_file()))
                .unwrap_or(false);
        let has_git_bash = Path::new(r"C:\Program Files\Git\bin\bash.exe").is_file()
            || Path::new(r"C:\Program Files (x86)\Git\bin\bash.exe").is_file();
        let mut sh = Vec::new();
        if has_pwsh {
            sh.push("pwsh7");
        } else {
            sh.push("ps5.1[no-raw-&&]");
        }
        if has_git_bash {
            sh.push("git-bash");
        }
        parts.push(format!(
            "win-shells={} (run commands via `ap exec -c` / `ap_exec` for UTF-8 & && heal)",
            sh.join("+")
        ));
    }
    let has_browser = [
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        "/usr/bin/google-chrome",
        "/usr/bin/chromium",
    ]
    .iter()
    .any(|p| Path::new(p).is_file());
    if has_browser {
        parts.push("headless-CDP=READY (`ap probe smoke` / `ap_smoke`)".to_string());
    }
    parts.join(" | ")
}

fn probe_host_capabilities() -> String {
    let mut caps = vec![fast_shell_and_browser_summary()];
    if let Ok(o) = Command::new("node").arg("--version").output() {
        if o.status.success() {
            let v = String::from_utf8_lossy(&o.stdout).trim().to_string();
            caps.push(format!("node={v} (built-in `node:sqlite`, `node:test`, `--experimental-strip-types` [avoid TS `enum`/param-props])"));
        }
    }
    if let Ok(o) = Command::new("python").arg("--version").output() {
        if o.status.success() {
            caps.push(String::from_utf8_lossy(&o.stdout).trim().replace(' ', "="));
        }
    }
    if let Ok(o) = Command::new("rustc").arg("--version").output() {
        if o.status.success() {
            let v = String::from_utf8_lossy(&o.stdout);
            let short = v.split_whitespace().take(2).collect::<Vec<_>>().join("=");
            caps.push(short);
        }
    }
    caps.join(" | ")
}

pub fn render_atlas_md(data: &AtlasData) -> String {
    let mut lines = vec![format!(
        "# ATLAS MAP: `{}` ({} files scanned in {}ms | raw ~{} tok)",
        data.root, data.scanned_files, data.elapsed_ms, data.raw_tokens_if_read_all
    )];
    if data.scanned_files <= 3 {
        lines.push(format!("**Host Runtime**: {}", probe_host_capabilities()));
    } else {
        lines.push(format!(
            "**Host Env**: {}",
            fast_shell_and_browser_summary()
        ));
    }
    if !data.top_dirs.is_empty() {
        let ds = data
            .top_dirs
            .iter()
            .map(|(k, v)| {
                if k == "." {
                    format!("`root`({v})")
                } else {
                    format!("`{k}/`({v})")
                }
            })
            .collect::<Vec<_>>()
            .join(", ");
        lines.push(format!("**Layout**: {ds}"));
    }
    if !data.entrypoints.is_empty() {
        let eps = data
            .entrypoints
            .iter()
            .map(|e| format!("`{e}`"))
            .collect::<Vec<_>>()
            .join(", ");
        lines.push(format!("**Entrypoints/Manifests**: {eps}"));
    }
    if !data.top_code.is_empty() {
        lines.push("\n## Key Code Modules (Ranked by Centrality & Symbols)".to_string());
        for c in &data.top_code {
            let dirty_tag = if c.dirty { " [dirty]" } else { "" };
            let hub = if c.hub_refs > 0 {
                format!(" [imported {}x]", c.hub_refs)
            } else {
                String::new()
            };
            let syms = if c.symbols.is_empty() {
                String::new()
            } else {
                let take_n = c.symbols.len().min(5);
                format!(": {}", c.symbols[..take_n].join(", "))
            };
            lines.push(format!(
                "- `{}` ({}L){dirty_tag}{hub}{syms}",
                c.path, c.lines
            ));
        }
    }
    if !data.top_docs.is_empty() {
        lines.push("\n## Active Docs / Knowledge Vault".to_string());
        for d in &data.top_docs {
            let hd = if d.headings.is_empty() {
                String::new()
            } else {
                let take_n = d.headings.len().min(3);
                format!(" -> {}", d.headings[..take_n].join(" / "))
            };
            lines.push(format!("- `{}` ({}L){hd}", d.path, d.lines));
        }
    }
    if !data.top_data.is_empty() {
        lines.push(
            "\n## Data, Office & DB Artifacts (`ap query -f a=<file> --schema` / `ap read <file>`)"
                .to_string(),
        );
        for dt in &data.top_data {
            lines.push(format!("- `{}` [{}]", dt.path, dt.summary));
        }
    }
    if !data.stale_todo_traps.is_empty() {
        lines.push("\n## Stale TODO Traps (Ignore unless explicitly requested)".to_string());
        for t in &data.stale_todo_traps {
            lines.push(format!("- {t}"));
        }
    }
    format!("{}\n", lines.join("\n"))
}

fn emit_err(as_json: bool, msg: &str) {
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({ "ok": false, "error": msg }))
                .unwrap_or_default()
        );
    } else {
        eprintln!("{msg}");
    }
}

#[allow(clippy::too_many_arguments)]
fn run_surface_or_scan_cmd(
    root: String,
    max_files: usize,
    max_per_axis: usize,
    include_vendor: bool,
    include_binaries: bool,
    exclude: Vec<String>,
    exclude_file: Option<String>,
    diff_days: Option<u32>,
    diff_ref: Option<String>,
    enable_rules: bool,
    enable_pqc: bool,
    cbom_out: Option<String>,
    rulepack: Option<String>,
    sarif_out: Option<String>,
    compliance_report: Option<String>,
    cra_pack: Option<String>,
    org: Option<String>,
    repo_label: Option<String>,
    fail_on: String,
    scan_mode: bool,
    json: bool,
) -> i32 {
    let root_p = PathBuf::from(&root);
    if !root_p.exists() {
        emit_err(json, &format!("[atlas] path not found: {root}"));
        return 1;
    }
    let fail_threshold = match security_rules::FailOnThreshold::parse(&fail_on) {
        Ok(t) => t,
        Err(e) => {
            emit_err(json, &format!("[atlas] {e}"));
            return 2;
        }
    };
    let mut merged_excludes = exclude;
    if let Some(ref ef) = exclude_file {
        match surface::load_exclude_file(Path::new(ef)) {
            Ok(pats) => merged_excludes.extend(pats),
            Err(e) => {
                emit_err(
                    json,
                    &format!("[atlas] cannot read --exclude-file `{ef}`: {e}"),
                );
                return 2;
            }
        }
    }
    if matches!(diff_days, Some(0)) {
        emit_err(json, "[atlas] --diff-days must be >= 1");
        return 2;
    }
    let diff_spec = (diff_days.is_some()
        || diff_ref
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .is_some())
    .then_some(surface::SurfaceDiffSpec {
        diff_days,
        diff_ref,
    });

    if compliance_report
        .as_deref()
        .is_some_and(|s| s.trim().is_empty())
    {
        emit_err(json, "[atlas] empty --compliance-report output path");
        return 2;
    }
    if cra_pack.as_deref().is_some_and(|s| s.trim().is_empty()) {
        emit_err(json, "[atlas] empty --cra-pack output directory path");
        return 2;
    }
    let sarif_target = sarif_out
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let cbom_target = cbom_out.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let compliance_target = compliance_report
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let cra_pack_target = cra_pack.as_deref().map(str::trim).filter(|s| !s.is_empty());

    if cbom_target == Some("-") && compliance_target == Some("-") {
        emit_err(
            json,
            "[atlas] cannot write both --cbom and --compliance-report to stdout ('-') simultaneously",
        );
        return 2;
    }
    if let Some(cra_dest) = cra_pack_target {
        if cra_dest == "-" {
            emit_err(
                json,
                "[atlas] --cra-pack requires an output directory path (cannot write to stdout '-')",
            );
            return 2;
        }
        if sarif_target.is_some_and(|s| Path::new(s) == Path::new(cra_dest)) {
            emit_err(
                json,
                &format!(
                    "[atlas] --cra-pack and --sarif must not point to the same path (`{cra_dest}`)"
                ),
            );
            return 2;
        }
        if cbom_target
            .filter(|c| *c != "-")
            .is_some_and(|c| Path::new(c) == Path::new(cra_dest))
        {
            emit_err(
                json,
                &format!(
                    "[atlas] --cra-pack and --cbom must not point to the same path (`{cra_dest}`)"
                ),
            );
            return 2;
        }
        if compliance_target
            .filter(|c| *c != "-")
            .is_some_and(|c| Path::new(c) == Path::new(cra_dest))
        {
            emit_err(
                json,
                &format!(
                    "[atlas] --cra-pack and --compliance-report must not point to the same path (`{cra_dest}`)"
                ),
            );
            return 2;
        }
    }
    if let Some(comp_dest) = compliance_target.filter(|d| *d != "-") {
        if sarif_target.is_some_and(|s| Path::new(s) == Path::new(comp_dest)) {
            emit_err(
                json,
                &format!(
                    "[atlas] --compliance-report and --sarif must not point to the same path (`{comp_dest}`)"
                ),
            );
            return 2;
        }
        if cbom_target
            .filter(|c| *c != "-")
            .is_some_and(|c| Path::new(c) == Path::new(comp_dest))
        {
            emit_err(
                json,
                &format!(
                    "[atlas] --compliance-report and --cbom must not point to the same path (`{comp_dest}`)"
                ),
            );
            return 2;
        }
    }

    let rp_clean = rulepack
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    let want_rules = enable_rules
        || scan_mode
        || rp_clean.is_some()
        || compliance_target.is_some()
        || cra_pack_target.is_some();
    let engine_opt = if want_rules {
        match security_rules::SecurityRuleEngine::from_options(true, rp_clean.as_deref()) {
            Ok(eng) => Some(eng),
            Err(e) => {
                emit_err(json, &format!("[atlas] {e}"));
                return 2;
            }
        }
    } else {
        None
    };

    let want_pqc = enable_pqc
        || cbom_target.is_some()
        || compliance_target.is_some()
        || cra_pack_target.is_some();

    let map = match surface::try_build_surface_map_with_rules_and_pqc(
        &root_p,
        max_files,
        max_per_axis,
        include_vendor,
        include_binaries,
        &merged_excludes,
        diff_spec.as_ref(),
        engine_opt.as_ref(),
        want_pqc,
    ) {
        Ok(m) => m,
        Err(e) => {
            emit_err(json, &format!("[atlas] {e}"));
            return 2;
        }
    };

    let active_catalog = engine_opt
        .as_ref()
        .map(security_rules::SecurityRuleEngine::active_rule_catalog)
        .unwrap_or_default();

    if let Some(sarif_path_str) = sarif_target {
        if let Err(e) = sarif::write_sarif_file(Path::new(sarif_path_str), &map, &active_catalog) {
            emit_err(json, &format!("[atlas] {e}"));
            return 2;
        }
    }

    if let Some(cbom_dest) = cbom_target {
        let cdx = cbom::build_cyclonedx_cbom(&map.cbom_findings, &root);
        if let Err(e) = cbom::write_cbom_output(cbom_dest, &cdx) {
            emit_err(json, &format!("[atlas] {e}"));
            return 2;
        }
    }

    if let Some(comp_dest) = compliance_target {
        let comp_opts = compliance::ComplianceOptions {
            org: org.clone(),
            repo_label: repo_label.clone(),
            timestamp_override: None,
        };
        let comp_rep =
            compliance::build_compliance_report(&map, &active_catalog, &root_p, &comp_opts);
        if let Err(e) = compliance::write_compliance_output(comp_dest, &comp_rep) {
            emit_err(json, &format!("[atlas] {e}"));
            return 2;
        }
    }

    if let Some(cra_dest) = cra_pack_target {
        let cra_opts = cra::CraPackOptions {
            org,
            repo_label,
            timestamp_override: None,
        };
        let bundle = match cra::build_cra_pack(&map, &active_catalog, &root_p, &cra_opts) {
            Ok(b) => b,
            Err(e) => {
                emit_err(json, &format!("[atlas] {e}"));
                return 2;
            }
        };
        if let Err(e) = cra::write_cra_pack(cra_dest, &bundle) {
            emit_err(json, &format!("[atlas] {e}"));
            return 2;
        }
    }

    if cbom_target != Some("-") && compliance_target != Some("-") {
        if json {
            println!("{}", serde_json::to_string_pretty(&map).unwrap_or_default());
        } else if scan_mode {
            print!("{}", surface::render_scan_md(&map, active_catalog.len()));
        } else {
            print!("{}", surface::render_surface_md(&map));
        }
    }

    let failed_by_rule = map
        .security_findings
        .iter()
        .any(|f| fail_threshold.triggers_on(&f.severity));
    let failed_by_guard_reg =
        !map.guard_regressions.is_empty() && fail_threshold.triggers_on("high");
    let failed_by_pqc = map
        .cbom_findings
        .iter()
        .filter(|c| c.is_actionable())
        .any(|c| fail_threshold.triggers_on(&c.severity));

    if failed_by_rule || failed_by_guard_reg || failed_by_pqc {
        1
    } else {
        0
    }
}

fn normalize_cbom_argv(args: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(args.len() + 1);
    let mut i = 0usize;
    while i < args.len() {
        let cur = &args[i];
        if cur == "--" {
            out.extend_from_slice(&args[i..]);
            break;
        }
        if cur == "--cbom=" {
            out.push("--cbom".to_string());
            out.push(cbom::DEFAULT_CBOM_FILE.to_string());
            i += 1;
            continue;
        }
        if cur == "--cbom" {
            out.push(cur.clone());
            match args.get(i + 1).map(String::as_str) {
                None => {
                    out.push(cbom::DEFAULT_CBOM_FILE.to_string());
                }
                Some("-") => {
                    out.push("-".to_string());
                    i += 1;
                }
                Some(next)
                    if next.starts_with('-')
                        || next == "."
                        || next == ".."
                        || Path::new(next).is_dir() =>
                {
                    out.push(cbom::DEFAULT_CBOM_FILE.to_string());
                }
                Some(next) => {
                    out.push(next.to_string());
                    i += 1;
                }
            }
            i += 1;
            continue;
        }
        out.push(cur.clone());
        i += 1;
    }
    out
}

pub fn run_cli(args: &[String]) -> i32 {
    let norm_args = normalize_cbom_argv(args);
    let cli = match Cli::try_parse_from(&norm_args) {
        Ok(c) => c,
        Err(e) => {
            let code = if e.use_stderr() { 2 } else { 0 };
            let _ = e.print();
            return code;
        }
    };
    let (root, focus, max_files, stale_days, as_json) = match cli.subcmd {
        Some(SubCmd::Product { root, write, json }) => {
            let root_p = PathBuf::from(&root);
            if !root_p.exists() {
                emit_err(json, &format!("[atlas] path not found: {root}"));
                return 1;
            }
            let pm = product::build_product_map(&root_p, SKIP_DIRS);
            let md = product::render_product_map(&pm);
            if !write.trim().is_empty() {
                let out_p = if Path::new(&write).is_absolute() {
                    PathBuf::from(&write)
                } else {
                    root_p.join(&write)
                };
                if let Err(e) = fs::write(&out_p, &md) {
                    emit_err(
                        json,
                        &format!("[atlas] failed to write {}: {e}", out_p.display()),
                    );
                    return 1;
                }
            }
            if json {
                println!("{}", serde_json::to_string_pretty(&pm).unwrap_or_default());
            } else {
                print!("{md}");
            }
            return 0;
        }
        Some(SubCmd::Impact { symbol, root, json }) => {
            let root_p = PathBuf::from(&root);
            if !root_p.exists() {
                emit_err(json, &format!("[atlas] path not found: {root}"));
                return 1;
            }
            let rep = impact::analyze_symbol_impact(&root_p, &[symbol], SKIP_DIRS);
            if json {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
            } else {
                println!("{}", impact::render_impact_md(&rep));
            }
            return 0;
        }
        Some(SubCmd::Locate {
            query,
            root,
            top_k,
            json,
        }) => {
            let root_p = PathBuf::from(&root);
            if !root_p.exists() {
                emit_err(json, &format!("[atlas] path not found: {root}"));
                return 1;
            }
            let rep = locate::locate_faults(&root_p, &query, top_k);
            if json {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
            } else {
                print!("{}", locate::render_locate_md(&rep));
            }
            return 0;
        }
        Some(SubCmd::Trace {
            target,
            root,
            depth,
            to,
            sinks,
            tainted_only,
            cross_contract,
            symbol_opt,
            contract,
            json,
        }) => {
            if cross_contract {
                let single_pos_no_sym = target.is_some() && root.is_none() && symbol_opt.is_none();
                let (root_str, sym_filter) = match (target, root) {
                    (Some(t), Some(r)) => (r, symbol_opt.or(Some(t))),
                    (Some(t), None) => (t, symbol_opt),
                    (None, r) => (r.unwrap_or_else(|| ".".to_string()), symbol_opt),
                };
                let root_p = PathBuf::from(&root_str);
                if !root_p.exists() {
                    let msg = if single_pos_no_sym {
                        format!(
                            "[atlas] path not found: {root_str} (to filter by symbol with --cross-contract, pass `--symbol {root_str}`)"
                        )
                    } else {
                        format!("[atlas] path not found: {root_str}")
                    };
                    emit_err(json, &msg);
                    return 1;
                }
                let rep = cross_contract::analyze_cross_contract(
                    &root_p,
                    sym_filter.as_deref(),
                    contract.as_deref(),
                    depth,
                );
                if json {
                    println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                } else {
                    println!("{}", cross_contract::render_cross_contract_md(&rep));
                }
                return 0;
            }
            let (symbol, root_str) = match (symbol_opt, target, root) {
                (Some(s), t, r) => (s, t.or(r).unwrap_or_else(|| ".".to_string())),
                (None, Some(s), r) => (s, r.unwrap_or_else(|| ".".to_string())),
                (None, None, _) => {
                    emit_err(
                        json,
                        "[atlas] missing <symbol> (pass a symbol or --cross-contract)",
                    );
                    return 1;
                }
            };
            let root_p = PathBuf::from(&root_str);
            if !root_p.exists() {
                emit_err(json, &format!("[atlas] path not found: {root_str}"));
                return 1;
            }
            let rep = trace::trace_symbol_chain_to_opts(
                &root_p,
                &symbol,
                to.as_deref(),
                sinks,
                tainted_only,
                depth,
            );
            if json {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
            } else {
                println!("{}", trace::render_trace_md(&rep));
            }
            return 0;
        }
        Some(SubCmd::Variants {
            root,
            sink,
            seed,
            guard,
            tainted_only,
            json,
        }) => {
            let root_p = PathBuf::from(&root);
            if !root_p.exists() {
                emit_err(json, &format!("[atlas] path not found: {root}"));
                return 1;
            }
            let rep = variants::analyze_variants_with_opts(
                &root_p,
                sink.as_deref(),
                seed.as_deref(),
                guard.as_deref(),
                tainted_only,
            );
            if json {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
            } else {
                println!("{}", variants::render_variants_md(&rep));
            }
            return 0;
        }
        Some(SubCmd::Changes { root, base, json }) => {
            let root_p = PathBuf::from(&root);
            if !root_p.exists() {
                emit_err(json, &format!("[atlas] path not found: {root}"));
                return 1;
            }
            let rep = changes::analyze_git_changes(&root_p, Some(&base), SKIP_DIRS);
            if json {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
            } else {
                println!("{}", changes::render_changes_md(&rep));
            }
            return 0;
        }
        Some(SubCmd::History {
            file,
            symbol,
            lines,
            limit,
            json,
        }) => {
            let file_p = PathBuf::from(&file);
            if !file_p.exists() {
                emit_err(json, &format!("[atlas] file not found: {file}"));
                return 1;
            }
            let sym_opt = (!symbol.trim().is_empty()).then_some(symbol.as_str());
            let lines_opt = (!lines.trim().is_empty()).then_some(lines.as_str());
            let rep = history::analyze_file_history(&file_p, sym_opt, lines_opt, limit);
            if json {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
            } else {
                println!("{}", history::render_history_md(&rep));
            }
            return 0;
        }
        Some(SubCmd::Deps {
            target,
            root,
            depth,
            dead,
            json,
        }) => {
            let root_p = PathBuf::from(&root);
            if !root_p.exists() {
                emit_err(json, &format!("[atlas] path not found: {root}"));
                return 1;
            }
            let rep = deps::analyze_module_deps_with_opts(&root_p, &target, depth, dead, SKIP_DIRS);
            if json {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
            } else {
                println!("{}", deps::render_deps_md(&rep));
            }
            return 0;
        }
        Some(SubCmd::Surface {
            root,
            max_files,
            max_per_axis,
            include_vendor,
            include_binaries,
            exclude,
            exclude_file,
            diff_days,
            diff_ref,
            rules,
            pqc,
            cbom,
            rulepack,
            sarif,
            compliance_report,
            cra_pack,
            org,
            repo_label,
            fail_on,
            json,
        }) => {
            return run_surface_or_scan_cmd(
                root,
                max_files,
                max_per_axis,
                include_vendor,
                include_binaries,
                exclude,
                exclude_file,
                diff_days,
                diff_ref,
                rules,
                pqc,
                cbom,
                rulepack,
                sarif,
                compliance_report,
                cra_pack,
                org,
                repo_label,
                fail_on,
                false,
                json,
            );
        }
        Some(SubCmd::Scan {
            root,
            max_files,
            max_per_axis,
            include_vendor,
            exclude,
            exclude_file,
            diff_days,
            diff_ref,
            pqc,
            cbom,
            sarif,
            compliance_report,
            cra_pack,
            org,
            repo_label,
            rulepack,
            fail_on,
            json,
        }) => {
            return run_surface_or_scan_cmd(
                root,
                max_files,
                max_per_axis,
                include_vendor,
                false,
                exclude,
                exclude_file,
                diff_days,
                diff_ref,
                true,
                pqc,
                cbom,
                rulepack,
                sarif,
                compliance_report,
                cra_pack,
                org,
                repo_label,
                fail_on,
                true,
                json,
            );
        }
        Some(SubCmd::Map {
            root,
            focus,
            max_files,
            stale_days,
            json,
        }) => (root, focus, max_files, stale_days, json),
        None => (cli.root, cli.focus, cli.max_files, cli.stale_days, cli.json),
    };
    let root_p = PathBuf::from(&root);
    if !root_p.exists() {
        emit_err(as_json, &format!("[atlas] path not found: {root}"));
        return 1;
    }
    let data = scan_workspace(&root_p, &focus, max_files, stale_days);
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&data).unwrap_or_default()
        );
    } else {
        print!("{}", render_atlas_md(&data));
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atlas_scan_and_surface_rules_scope_to_git_diff_lines() {
        let dir = std::env::temp_dir().join(format!(
            "ap_atlas_cm003_diff_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("src")).unwrap();

        let git = |args: &[&str]| {
            let st = Command::new("git")
                .current_dir(&dir)
                .args(args)
                .status()
                .expect("git runs");
            assert!(st.success(), "git {args:?} failed");
        };
        git(&["init", "-q"]);
        git(&["config", "user.email", "ci@example.com"]);
        git(&["config", "user.name", "CI"]);

        // Commit 1: historical unguarded strcpy on line 2
        fs::write(
            dir.join("src/legacy.c"),
            "void old_fn(char *d, const char *s) {\n    strcpy(d, s);\n}\n",
        )
        .unwrap();
        fs::write(
            dir.join("src/api.ts"),
            "export function okUrl(baseUrl: string, id: string) {\n  return fetch(`${baseUrl}/api/v1/items/${encodeURIComponent(id)}`);\n}\n",
        )
        .unwrap();
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "initial"]);

        // Commit 2: add new TS-URL-PATH-INJECT on api.ts while legacy.c stays untouched
        fs::write(
            dir.join("src/api.ts"),
            "export function okUrl(baseUrl: string, id: string) {\n  return fetch(`${baseUrl}/api/v1/items/${encodeURIComponent(id)}`);\n}\nexport function badUrl(baseUrl: string, rawId: string) {\n  return fetch(`${baseUrl}/api/v1/items/${rawId}`);\n}\n",
        )
        .unwrap();
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "add badUrl"]);

        let sarif_out = dir.join("diff.sarif");
        let rc = run_cli(&[
            "atlas".to_string(),
            "scan".to_string(),
            dir.to_string_lossy().to_string(),
            "--diff-ref".to_string(),
            "HEAD~1..HEAD".to_string(),
            "--sarif".to_string(),
            sarif_out.to_string_lossy().to_string(),
            "--fail-on".to_string(),
            "high".to_string(),
        ]);
        assert_eq!(rc, 1);
        let sarif_json: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&sarif_out).unwrap()).unwrap();
        let results = sarif_json["runs"][0]["results"].as_array().unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0]["ruleId"], "TS-URL-PATH-INJECT");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn atlas_solidity_erc4626_map_deps_impact_locate_trace_variants_and_surface() {
        let dir = std::env::temp_dir().join(format!("ap_atlas_sol_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("src").join("interfaces")).unwrap();
        fs::create_dir_all(dir.join("src").join("libraries")).unwrap();
        fs::create_dir_all(dir.join("test")).unwrap();

        fs::write(
            dir.join("foundry.toml"),
            "[profile.default]\nsrc = \"src\"\ntest = \"test\"\n",
        )
        .unwrap();
        fs::write(
            dir.join("src").join("interfaces").join("IERC4626.sol"),
            r#"// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IERC4626 {
    event Deposit(address indexed caller, address indexed owner, uint256 assets, uint256 shares);
    error ZeroShares();
    function deposit(uint256 assets, address receiver) external returns (uint256 shares);
}
"#,
        )
        .unwrap();
        fs::write(
            dir.join("src").join("libraries").join("VaultMath.sol"),
            r#"// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

library VaultMath {
    function mulDivDown(uint256 x, uint256 y, uint256 d) internal pure returns (uint256) {
        return (x * y) / d;
    }
}
"#,
        )
        .unwrap();
        fs::write(
            dir.join("src").join("ERC4626Vault.sol"),
            r#"// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import { IERC4626 } from "./interfaces/IERC4626.sol";
import "./libraries/VaultMath.sol";

abstract contract ReentrancyBase {
    uint256 private _status;
    modifier nonReentrant() {
        _status = 1;
        _;
        _status = 0;
    }
}

contract ERC4626Vault is IERC4626, ReentrancyBase {
    address public owner;
    uint256 public totalAssetsStored;

    constructor(address owner_) {
        owner = owner_;
    }

    function previewDeposit(uint256 assets) public pure returns (uint256) {
        return VaultMath.mulDivDown(assets, 9970, 10000);
    }

    function deposit(uint256 assets, address receiver)
        external
        nonReentrant
        returns (uint256 shares)
    {
        shares = previewDeposit(assets);
        if (shares == 0) revert ZeroShares();
        totalAssetsStored += assets;
        emit Deposit(msg.sender, receiver, assets, shares);
    }

    function guardedUpgrade(address target, bytes calldata payload) external {
        authorize(msg.sender);
        target.delegatecall(payload);
    }

    function unguardedUpgrade(address target, bytes calldata payload) external {
        target.delegatecall(payload);
    }

    function authorize(address caller) internal view {
        require(caller == owner, "not owner");
    }

    receive() external payable {}
    fallback() external payable {}
}
"#,
        )
        .unwrap();
        fs::write(
            dir.join("test").join("ERC4626Vault.t.sol"),
            r#"// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "../src/ERC4626Vault.sol";

contract ERC4626VaultTest {
    function testDepositMintsShares() public {
        ERC4626Vault v = new ERC4626Vault(address(this));
        v.deposit(1000, address(this));
    }
}
"#,
        )
        .unwrap();

        // 1. Atlas Map: entrypoints + Solidity symbols + cross-file import hub refs
        let map = scan_workspace(&dir, "", 20, 90);
        assert!(
            map.entrypoints.iter().any(|e| e == "foundry.toml"),
            "{:?}",
            map.entrypoints
        );
        let vault_rec = map
            .top_code
            .iter()
            .find(|r| r.path == "src/ERC4626Vault.sol")
            .expect("ERC4626Vault.sol in top_code");
        assert!(
            vault_rec
                .symbols
                .iter()
                .any(|s| s.starts_with("abstract contract ReentrancyBase")),
            "{:?}",
            vault_rec.symbols
        );
        assert!(
            vault_rec
                .symbols
                .iter()
                .any(|s| s.starts_with("contract ERC4626Vault : IERC4626, ReentrancyBase(")),
            "{:?}",
            vault_rec.symbols
        );
        let math_rec = map
            .top_code
            .iter()
            .find(|r| r.path == "src/libraries/VaultMath.sol")
            .expect("VaultMath.sol in top_code");
        assert!(math_rec.hub_refs >= 1, "{math_rec:?}");

        // 2. Deps: import_directive edges + exported symbols
        let deps_rep = deps::analyze_module_deps(&dir, "src/ERC4626Vault.sol", 2, SKIP_DIRS);
        let out_files: Vec<&str> = deps_rep
            .outbound_imports
            .iter()
            .map(|h| h.file.as_str())
            .collect();
        assert!(
            out_files.contains(&"src/interfaces/IERC4626.sol"),
            "{out_files:?}"
        );
        assert!(
            out_files.contains(&"src/libraries/VaultMath.sol"),
            "{out_files:?}"
        );
        assert!(deps_rep
            .exported_symbols
            .contains(&"ERC4626Vault".to_string()));

        // 3. Impact: definitions, enclosing `ERC4626Vault.previewDeposit`, and `.t.sol` test_refs separation
        let imp = impact::analyze_symbol_impact(
            &dir,
            &["mulDivDown".to_string(), "deposit".to_string()],
            SKIP_DIRS,
        );
        assert!(imp
            .definitions
            .iter()
            .any(|d| d.symbol == "mulDivDown" && d.file == "src/libraries/VaultMath.sol"));
        assert!(imp.callers_and_refs.iter().any(|c| {
            c.symbol == "mulDivDown"
                && c.file == "src/ERC4626Vault.sol"
                && c.enclosing == "ERC4626Vault.previewDeposit"
        }));
        assert!(imp
            .test_refs
            .iter()
            .any(|t| t.symbol == "deposit" && t.file == "test/ERC4626Vault.t.sol"));

        // 4. Locate: BM25 + Tree-sitter ranks concrete Vault functions and skips `.t.sol`
        let loc = locate::locate_faults(&dir, "previewDeposit ZeroShares totalAssetsStored", 5);
        assert!(!loc.hits.is_empty());
        assert_eq!(loc.hits[0].file, "src/ERC4626Vault.sol");
        assert_eq!(loc.hits[0].symbol, "deposit");

        // 5. Trace & Variants: multi-hop call chain + PARAM_TAINTED delegatecall & guard asymmetry
        let tr =
            trace::trace_symbol_chain_to_opts(&dir, "deposit", Some("mulDivDown"), false, true, 4);
        assert!(
            !tr.reachability_paths.is_empty(),
            "expected deposit -> previewDeposit -> mulDivDown path: {tr:?}"
        );
        assert_eq!(tr.reachability_paths[0].hops.len(), 2);
        assert_eq!(tr.reachability_paths[0].hops[0].arg_taint, "PARAM_TAINTED");

        let var_rep =
            variants::analyze_variants_with_opts(&dir, Some("delegatecall"), None, None, true);
        assert_eq!(var_rep.total_siblings, 2, "{var_rep:?}");
        assert_eq!(var_rep.guarded_before_count, 1);
        assert_eq!(var_rep.unguarded_count, 1);
        assert_eq!(var_rep.siblings[0].function, "unguardedUpgrade");
        assert!(var_rep.siblings[0].is_outlier);

        // 6. Surface: scans `.sol` files cleanly, pinpoints unguarded delegatecall, and skips `.t.sol` test files
        let surf = surface::build_surface_map(&dir, 100, 10, false, false);
        let _ = fs::remove_dir_all(&dir);
        assert!(surf.scanned_files >= 3, "{surf:?}");
        assert!(
            !surf.items.iter().any(|i| i.target.ends_with(".t.sol")),
            "{:?}",
            surf.items
        );
        let dcall = surf
            .items
            .iter()
            .find(|i| i.target == "src/ERC4626Vault.sol" && i.symbol == ".delegatecall(")
            .expect("expected .delegatecall( surface hit on ERC4626Vault.sol");
        assert_eq!(dcall.guard_hint, "none_nearby", "{dcall:?}");
    }

    #[test]
    fn extract_sol_ast_surfaces_contract_and_interface_inheritance_bases() {
        let sol = r#"// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IVaultExt is IERC4626, IERC20Metadata {
    function totalAssets() external view returns (uint256);
}

abstract contract BaseStrategy is Initializable, UUPSUpgradeable {}

contract StrategyVault is ERC4626(asset_), BaseStrategy, Types.IRiskManaged {
    function harvest() external {}
    fallback(bytes calldata receive) external payable returns (bytes memory) {
        return receive;
    }
}
"#;
        let (syms, _) = extract_sol_ast(sol);
        assert_eq!(
            syms,
            vec![
                "interface IVaultExt : IERC4626, IERC20Metadata(totalAssets)",
                "abstract contract BaseStrategy : Initializable, UUPSUpgradeable",
                "contract StrategyVault : ERC4626, BaseStrategy, Types.IRiskManaged(harvest,fallback)",
            ]
        );
    }

    #[test]
    fn atlas_vyper_erc4626_map_deps_impact_locate_trace_variants_and_surface() {
        let dir = std::env::temp_dir().join(format!("ap_atlas_vy_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("src/interfaces")).unwrap();
        fs::create_dir_all(dir.join("src/modules")).unwrap();
        fs::create_dir_all(dir.join("src/libraries")).unwrap();
        fs::create_dir_all(dir.join("tests")).unwrap();

        fs::write(dir.join("moccasin.toml"), "[project]\nsrc = \"src\"\n").unwrap();
        fs::write(
            dir.join("src/interfaces/IERC4626.vyi"),
            r#"# pragma version ^0.4.0
event Deposit:
    sender: indexed(address)
    assets: uint256

@external
def deposit(assets: uint256, receiver: address) -> uint256:
    ...
"#,
        )
        .unwrap();
        fs::write(
            dir.join("src/modules/ownable.vy"),
            r#"# pragma version ^0.4.0
owner: public(address)

@internal
def _check_owner():
    assert msg.sender == self.owner
"#,
        )
        .unwrap();
        fs::write(
            dir.join("src/libraries/VaultMath.vy"),
            r#"# pragma version ^0.4.0
@internal
@pure
def mul_div_down(x: uint256, y: uint256, d: uint256) -> uint256:
    return (x * y) // d
"#,
        )
        .unwrap();
        fs::write(
            dir.join("src/ERC4626Vault.vy"),
            r#"# pragma version ^0.4.0
from .interfaces import IERC4626
from .modules import ownable
import libraries.VaultMath as VaultMath

implements: IERC4626
uses: ownable
exports: ownable.__interface__

total_assets_stored: public(uint256)

@deploy
def __init__(owner_: address):
    ownable.owner = owner_

@internal
@pure
def preview_deposit(assets: uint256) -> uint256:
    return VaultMath.mul_div_down(assets, 9970, 10000)

@external
@nonreentrant
def deposit(assets: uint256, receiver: address) -> uint256:
    shares: uint256 = self.preview_deposit(assets)
    assert shares > 0
    self.total_assets_stored += assets
    return shares

@external
@nonreentrant
def guarded_exec(target: address, payload: Bytes[128]):
    ownable._check_owner()
    raw_call(target, payload, is_delegate_call=True)

@external
def unguarded_exec(target: address, payload: Bytes[128]):
    raw_call(target, payload)
"#,
        )
        .unwrap();
        fs::write(
            dir.join("tests/test_vault.vy"),
            "@external\ndef test_deposit():\n    pass\n",
        )
        .unwrap();

        // 1. Atlas Map: indexes `.vy` and `.vyi` as `vyper` with `implements`/`uses` bases & hub_refs
        let map = scan_workspace(&dir, "", 20, 90);
        assert!(map.entrypoints.iter().any(|e| e == "moccasin.toml"));
        let vault_rec = map
            .top_code
            .iter()
            .find(|r| r.path == "src/ERC4626Vault.vy")
            .expect("ERC4626Vault.vy in top_code");
        assert!(
            vault_rec
                .symbols
                .iter()
                .any(|s| s.starts_with("vyper ERC4626Vault : IERC4626, ownable(")),
            "{:?}",
            vault_rec.symbols
        );
        let iface_rec = map
            .top_code
            .iter()
            .find(|r| r.path == "src/interfaces/IERC4626.vyi")
            .expect("IERC4626.vyi in top_code");
        assert!(
            iface_rec
                .symbols
                .iter()
                .any(|s| s.starts_with("vyper interface IERC4626(")),
            "{:?}",
            iface_rec.symbols
        );
        assert!(iface_rec.hub_refs >= 1, "{iface_rec:?}");

        // 2. Deps
        let deps_rep = deps::analyze_module_deps(&dir, "src/ERC4626Vault.vy", 2, SKIP_DIRS);
        let out_files: Vec<&str> = deps_rep
            .outbound_imports
            .iter()
            .map(|h| h.file.as_str())
            .collect();
        assert!(out_files.contains(&"src/interfaces/IERC4626.vyi"));
        assert!(out_files.contains(&"src/modules/ownable.vy"));
        assert!(out_files.contains(&"src/libraries/VaultMath.vy"));

        // 3. Impact
        let imp = impact::analyze_symbol_impact(&dir, &["mul_div_down".to_string()], SKIP_DIRS);
        assert!(imp
            .definitions
            .iter()
            .any(|d| d.symbol == "mul_div_down" && d.file == "src/libraries/VaultMath.vy"));
        assert!(imp
            .callers_and_refs
            .iter()
            .any(|c| c.symbol == "mul_div_down" && c.file == "src/ERC4626Vault.vy"));

        // 4. Locate: concrete `.vy` `deposit` wins over `.vyi` interface stub
        let loc = locate::locate_faults(&dir, "preview_deposit total_assets_stored", 5);
        assert!(!loc.hits.is_empty());
        assert_eq!(loc.hits[0].file, "src/ERC4626Vault.vy");
        assert_eq!(loc.hits[0].symbol, "deposit");

        // 5. Trace & Variants: multi-hop taint + `@nonreentrant`/`_check_owner` guard asymmetry on `raw_call`
        let tr = trace::trace_symbol_chain_to_opts(
            &dir,
            "deposit",
            Some("mul_div_down"),
            false,
            true,
            4,
        );
        assert!(!tr.reachability_paths.is_empty(), "{tr:?}");
        assert_eq!(tr.reachability_paths[0].hops.len(), 2);
        assert_eq!(tr.reachability_paths[0].hops[0].arg_taint, "PARAM_TAINTED");

        let var_rep =
            variants::analyze_variants_with_opts(&dir, Some("raw_call"), None, None, true);
        assert_eq!(var_rep.total_siblings, 2, "{var_rep:?}");
        assert_eq!(var_rep.guarded_before_count, 1);
        assert_eq!(var_rep.unguarded_count, 1);
        assert_eq!(var_rep.siblings[0].function, "unguarded_exec");
        assert!(var_rep.siblings[0].is_outlier);

        // 6. Surface: pinpoints `vy_raw_call` (`raw_call(`) and skips `tests/test_vault.vy`
        let surf = surface::build_surface_map(&dir, 100, 10, false, false);
        let _ = fs::remove_dir_all(&dir);
        assert!(surf.axes_present.contains(&"vy_raw_call".to_string()));
        let rc_hit = surf
            .items
            .iter()
            .find(|i| i.target == "src/ERC4626Vault.vy" && i.symbol == "raw_call(")
            .expect("raw_call( surface hit");
        assert_eq!(rc_hit.guard_hint, "none_nearby");
    }

    #[test]
    fn vyper_p1_6_initializes_docstring_filter_and_module_hub_refs() {
        let dir = std::env::temp_dir().join(format!("ap_atlas_vy_p1_6_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("src/modules")).unwrap();
        fs::create_dir_all(dir.join("contracts/modules")).unwrap();

        fs::write(
            dir.join("src/modules/ownable.vy"),
            "# pragma version ^0.4.0\nowner: public(address)\n@internal\ndef _check_owner():\n    assert msg.sender == self.owner\n",
        )
        .unwrap();
        fs::write(
            dir.join("contracts/modules/erc20.vy"),
            "# pragma version ^0.4.0\n@external\ndef totalSupply() -> uint256:\n    return 0\n",
        )
        .unwrap();
        fs::write(
            dir.join("src/Token.vy"),
            r#"# pragma version ^0.4.0
"""
Example usage:
implements: FakeDocInterface
initializes: FakeDocModule
"""
# implements: FakeCommentInterface
initializes: ownable
initializes: erc20[ownable := ownable]
exports: erc20.__interface__

@external
def ping() -> bool:
    return True
"#,
        )
        .unwrap();

        let map = scan_workspace(&dir, "", 20, 90);
        let _ = fs::remove_dir_all(&dir);

        let token_rec = map
            .top_code
            .iter()
            .find(|r| r.path == "src/Token.vy")
            .expect("src/Token.vy in top_code");
        let joined = token_rec.symbols.join(" | ");
        assert!(
            joined.contains("vyper Token : ownable, erc20("),
            "initializes: ownable + erc20[ownable := ownable] must appear cleanly in bases: {joined}"
        );
        assert!(
            !joined.contains("FakeDoc")
                && !joined.contains("FakeComment")
                && !joined.contains(":="),
            "docstring/comment directives and `:=` wiring clauses must not pollute bases: {joined}"
        );

        let ownable_rec = map
            .top_code
            .iter()
            .find(|r| r.path == "src/modules/ownable.vy")
            .expect("src/modules/ownable.vy in top_code");
        assert!(
            ownable_rec.hub_refs >= 1,
            "src/modules/ownable.vy hub_refs must resolve from initializes: {ownable_rec:?}"
        );
        let erc20_rec = map
            .top_code
            .iter()
            .find(|r| r.path == "contracts/modules/erc20.vy")
            .expect("contracts/modules/erc20.vy in top_code");
        assert!(
            erc20_rec.hub_refs >= 1,
            "contracts/modules/erc20.vy hub_refs must resolve from initializes: {erc20_rec:?}"
        );
    }

    #[test]
    fn atlas_cpp20_inheritance_includes_deps_impact_locate_and_trace() {
        let dir = std::env::temp_dir().join(format!("ap_atlas_cpp20_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("include/qopt")).unwrap();
        fs::create_dir_all(dir.join("src")).unwrap();

        fs::write(
            dir.join("include/qopt/base.hpp"),
            "#pragma once\nnamespace qopt {\nclass PassBase {\npublic:\n    virtual int apply(int x) = 0;\n};\nclass MixinLog {};\n}\n",
        )
        .unwrap();
        fs::write(
            dir.join("include/qopt/tower.hpp"),
            "#pragma once\n#include \"qopt/base.hpp\"\nnamespace qopt {\nclass TowerPass : public PassBase, protected MixinLog {\npublic:\n    int apply(int x) override;\n    int run_cmd(const char* cmd);\n};\n}\n",
        )
        .unwrap();
        fs::write(
            dir.join("src/tower.cpp"),
            "#include \"qopt/tower.hpp\"\n#include <cstdlib>\nnamespace qopt {\nint TowerPass::apply(int x) {\n    return x * 2;\n}\nint TowerPass::run_cmd(const char* cmd) {\n    return exec_leaf(cmd);\n}\nint exec_leaf(const char* c) {\n    return system(c);\n}\nint entry_driver(TowerPass& p, const char* arg) {\n    int v = p.apply(7);\n    return v + p.run_cmd(arg);\n}\n}\n",
        )
        .unwrap();

        // 1. Atlas workspace map extracts C++ inheritance & #include hub_refs
        let map = scan_workspace(&dir, "", 40, 90);
        let tower_hdr = map
            .top_code
            .iter()
            .find(|r| r.path == "include/qopt/tower.hpp")
            .expect("tower.hpp in top_code");
        assert!(
            tower_hdr
                .symbols
                .iter()
                .any(|s| s.contains("class TowerPass : PassBase, MixinLog")),
            "expected C++ inheritance bases in symbols: {:?}",
            tower_hdr.symbols
        );
        assert!(
            tower_hdr.hub_refs >= 1,
            "tower.hpp must be referenced by src/tower.cpp: {tower_hdr:?}"
        );
        let base_hdr = map
            .top_code
            .iter()
            .find(|r| r.path == "include/qopt/base.hpp")
            .expect("base.hpp in top_code");
        assert!(
            base_hdr.hub_refs >= 1,
            "base.hpp must be referenced by tower.hpp: {base_hdr:?}"
        );

        // 2. Deps graph resolves cross-dir #include chain src/tower.cpp -> include/qopt/tower.hpp -> include/qopt/base.hpp
        let dep = deps::analyze_module_deps(&dir, "src/tower.cpp", 3, SKIP_DIRS);
        let outs: Vec<&str> = dep
            .outbound_imports
            .iter()
            .map(|h| h.file.as_str())
            .collect();
        assert!(
            outs.contains(&"include/qopt/tower.hpp") && outs.contains(&"include/qopt/base.hpp"),
            "expected transitive C++ #include deps: {outs:?}"
        );

        // 3. Impact attributes caller inside C++ function & ignores comments
        let imp = impact::analyze_symbol_impact(&dir, &["exec_leaf".to_string()], SKIP_DIRS);
        assert!(
            imp.definitions.iter().any(|s| s.file == "src/tower.cpp"),
            "missing C++ definition in impact: {:?}",
            imp.definitions
        );
        assert!(
            imp.callers_and_refs
                .iter()
                .any(|s| s.kind == "call" && s.enclosing.contains("run_cmd")),
            "expected call attributed to TowerPass::run_cmd: {:?}",
            imp.callers_and_refs
        );

        // 4. Fault localization locates C++ method
        let loc = locate::locate_faults(&dir, "TowerPass apply entry_driver", 5);
        assert!(
            loc.hits.iter().any(|u| u.file == "src/tower.cpp"),
            "locate should rank src/tower.cpp: {:?}",
            loc.hits
        );

        // 5. Trace follows C++ multi-hop param taint entry_driver -> run_cmd -> exec_leaf -> system
        let tr = trace::trace_symbol_chain_to(&dir, "TowerPass::run_cmd", Some("system"), false, 4);
        assert!(
            !tr.reachability_paths.is_empty(),
            "expected C++ reachability path to system: {:?}",
            tr.reachability_paths
        );
        assert_eq!(tr.reachability_paths[0].sink, "system");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn atlas_sui_move_map_deps_impact_locate_and_trace() {
        let dir = std::env::temp_dir().join(format!("ap_atlas_sui_move_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("sources")).unwrap();
        fs::write(
            dir.join("Move.toml"),
            "[package]\nname = \"fluid_sui\"\nedition = \"2024.beta\"\n[addresses]\nfluid = \"0x0\"\n",
        )
        .unwrap();
        fs::write(
            dir.join("sources/math.move"),
            "module fluid::math;\npublic fun calc_payout(amount: u64): u64 { amount * 99 / 100 }\n",
        )
        .unwrap();
        fs::write(
            dir.join("sources/vault.move"),
            r#"module fluid::vault;

use fluid::math;
use sui::transfer;

public struct Vault has key, store { id: UID }

public entry fun settle_withdraw(coin: Coin<SUI>, user: address) {
    let _net = math::calc_payout(1000);
    dispatch_payout(coin, user);
}

fun dispatch_payout(coin: Coin<SUI>, user: address) {
    transfer::public_transfer(coin, user);
}
"#,
        )
        .unwrap();

        // 1. Atlas Map indexes `Move.toml` entrypoint + `.move` symbols + inbound hub_refs
        let atlas = scan_workspace(&dir, "", 20, 90);
        assert!(atlas.entrypoints.iter().any(|e| e == "Move.toml"));
        let math_rec = atlas
            .top_code
            .iter()
            .find(|r| r.path == "sources/math.move")
            .expect("math.move indexed");
        assert!(
            math_rec.hub_refs >= 1,
            "expected hub_refs on math.move: {math_rec:?}"
        );
        let vault_rec = atlas
            .top_code
            .iter()
            .find(|r| r.path == "sources/vault.move")
            .expect("vault.move indexed");
        assert!(
            vault_rec
                .symbols
                .iter()
                .any(|s| s.starts_with("move fluid::vault(")),
            "expected Move module summary on vault.move: {:?}",
            vault_rec.symbols
        );

        // 2. Impact finds `calc_payout` definition in `math.move` and caller in `vault.move`
        let imp =
            impact::analyze_symbol_impact(&dir, &["calc_payout".to_string()], crate::SKIP_DIRS);
        assert!(imp
            .definitions
            .iter()
            .any(|s| s.file == "sources/math.move"));
        assert!(imp
            .callers_and_refs
            .iter()
            .any(|s| s.file == "sources/vault.move"));

        // 3. Locate ranks `settle_withdraw` / `dispatch_payout` in `sources/vault.move`
        let loc = locate::locate_faults(&dir, "settle_withdraw public_transfer", 5);
        assert!(loc.hits.iter().any(|u| u.file == "sources/vault.move"));

        // 4. Trace follows `settle_withdraw -> dispatch_payout -> public_transfer`
        let tr = trace::trace_symbol_chain_to(
            &dir,
            "settle_withdraw",
            Some("public_transfer"),
            false,
            4,
        );
        assert!(
            !tr.reachability_paths.is_empty(),
            "expected Move reachability path to public_transfer: {tr:?}"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
