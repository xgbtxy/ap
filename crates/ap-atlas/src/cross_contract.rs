use ignore::WalkBuilder;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::Instant;
use tree_sitter::{Node, Parser};

const MAX_INTERPROC_DEPTH: usize = 4;
const MAX_EXPANDED_EVENTS: usize = 512;
const MAX_EXPANSION_STEPS: usize = 256;

const SKIP_DIRS: &[&str] = &[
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
    "out",
    "cache",
    "forge-cache",
    "artifacts",
    "typechain-types",
    ".tox",
    ".next",
    ".nuxt",
    ".agents",
    ".claude",
    ".codex",
    ".cursor",
    "vendor",
    "coverage",
];

fn is_false(b: &bool) -> bool {
    !*b
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StateVarInfo {
    pub name: String,
    pub var_type: String,
    pub line: usize,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub visibility: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContractFnInfo {
    pub name: String,
    pub line: usize,
    pub end_line: usize,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub visibility: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub mutability: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub modifiers: Vec<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub has_reentrancy_guard: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub storage_reads: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub storage_writes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContractNode {
    pub name: String,
    pub kind: String,
    pub ecosystem: String,
    pub file: String,
    pub line: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bases: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub state_vars: Vec<StateVarInfo>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub functions: Vec<ContractFnInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrossCallEdge {
    pub from_contract: String,
    pub from_fn: String,
    pub from_file: String,
    pub line: usize,
    pub call_kind: String,
    pub target_contract: String,
    pub target_fn: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resolved_impls: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub expr: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SharedStorageSlot {
    pub contract: String,
    pub state_var: String,
    pub var_type: String,
    pub file: String,
    pub line: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub readers: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub writers: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CeiHazard {
    pub contract: String,
    #[serde(rename = "fn")]
    pub fn_name: String,
    pub file: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub interaction_file: String,
    pub interaction_line: usize,
    pub interaction_expr: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub state_write_file: String,
    pub state_write_line: usize,
    pub state_var: String,
    pub has_reentrancy_guard: bool,
    pub reentrancy_guarded: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub guard_modifiers: Vec<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub inter_procedural: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub interaction_chain: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub state_write_chain: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub witness_path: String,
    pub severity: String,
    pub ecosystem: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CallbackEntry {
    pub contract: String,
    #[serde(rename = "fn")]
    pub fn_name: String,
    pub kind: String,
    pub file: String,
    pub line: usize,
    pub has_reentrancy_guard: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CrossContractSummary {
    pub total_contracts: usize,
    pub total_interfaces: usize,
    pub total_libraries: usize,
    pub total_functions: usize,
    pub total_state_vars: usize,
    pub total_cross_calls: usize,
    pub total_cei_hazards: usize,
    pub unguarded_cei_hazards: usize,
    #[serde(default)]
    pub guarded_cei_hazards: usize,
    #[serde(default)]
    pub inter_procedural_cei_hazards: usize,
    #[serde(default)]
    pub unguarded_inter_procedural_cei_hazards: usize,
    pub total_callbacks: usize,
    pub total_shared_storage: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrossContractReport {
    pub root: String,
    pub elapsed_ms: f64,
    pub scanned_files: usize,
    pub ecosystems: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filter_contract: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filter_symbol: Option<String>,
    pub depth: usize,
    pub contracts: Vec<ContractNode>,
    pub interface_impls: BTreeMap<String, Vec<String>>,
    pub cross_calls: Vec<CrossCallEdge>,
    pub shared_storage: Vec<SharedStorageSlot>,
    pub cei_hazards: Vec<CeiHazard>,
    pub callbacks: Vec<CallbackEntry>,
    pub summary: CrossContractSummary,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EcoKind {
    Solidity,
    Vyper,
    Move,
    RustCandidate,
}

#[derive(Debug, Clone)]
struct CandidateFile {
    abs_path: PathBuf,
    rel_path: String,
    eco: EcoKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SolUsingBinding {
    lib: Option<String>,
    fn_filter: Option<String>,
    target_type: String,
}

#[derive(Debug, Clone)]
struct SolParsedContract {
    node: ContractNode,
    using_libs: Vec<SolUsingBinding>,
    struct_enum_names: HashSet<String>,
    cast_targets: HashSet<String>,
    fn_ro_sigs: Vec<(String, bool)>,
    mutex_modifiers: HashSet<String>,
    raw_src: Arc<str>,
    byte_range: (usize, usize),
}

#[derive(Debug, Clone)]
struct SolFreeFnSource {
    file: String,
    raw_src: Arc<str>,
    byte_range: (usize, usize),
}

#[derive(Debug, Clone)]
enum VyperRawEventKind {
    Interaction {
        expr: String,
    },
    StateWrite {
        var: String,
    },
    InternalCall {
        target_module: Option<String>,
        callee_fn: String,
    },
}

#[derive(Debug, Clone)]
struct VyperRawEvent {
    line: usize,
    kind: VyperRawEventKind,
}

#[derive(Debug, Clone)]
struct VyperFnSummary {
    contract_name: String,
    file: String,
    fn_name: String,
    visibility: String,
    mutability: String,
    is_deploy_or_init: bool,
    has_reentrancy_guard: bool,
    guard_modifiers: Vec<String>,
    bases: Vec<String>,
    events: Vec<VyperRawEvent>,
}

#[derive(Debug, Default)]
struct FileAnalysisOut {
    scanned: bool,
    ecosystem: Option<&'static str>,
    sol_contracts: Vec<SolParsedContract>,
    sol_free_fns: Vec<SolFreeFnSource>,
    sol_global_using: Vec<SolUsingBinding>,
    vyper_fns: Vec<VyperFnSummary>,
    contracts: Vec<ContractNode>,
    cross_calls: Vec<CrossCallEdge>,
    cei_hazards: Vec<CeiHazard>,
    callbacks: Vec<CallbackEntry>,
    explicit_impls: Vec<(String, String)>, // (interface, impl_contract)
}

fn norm_rel(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

fn node_text<'a>(node: Node, src: &'a [u8]) -> &'a str {
    node.utf8_text(src).unwrap_or("")
}

fn truncate_expr(s: &str, max_chars: usize) -> String {
    let single: String = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if single.chars().count() <= max_chars {
        single
    } else {
        let mut out: String = single.chars().take(max_chars.saturating_sub(3)).collect();
        out.push_str("...");
        out
    }
}

fn is_callback_name(name: &str) -> Option<&'static str> {
    match name {
        "receive" => Some("receive"),
        "fallback" | "__default__" => Some("fallback"),
        "onERC721Received" => Some("erc721_hook"),
        "onERC1155Received" | "onERC1155BatchReceived" => Some("erc1155_hook"),
        "uniswapV3SwapCallback"
        | "uniswapV3MintCallback"
        | "uniswapV3FlashCallback"
        | "uniswapV2Call"
        | "pancakeV3SwapCallback"
        | "algebraSwapCallback" => Some("uniswap_callback"),
        "executeOperation"
        | "flashLoanCallback"
        | "onFlashLoan"
        | "receiveFlashLoan"
        | "onMorphoFlashLoan"
        | "balancerFlashLoanCallback" => Some("flash_loan"),
        "tokensReceived"
        | "tokensToSend"
        | "beforeSwap"
        | "afterSwap"
        | "beforeAddLiquidity"
        | "afterAddLiquidity"
        | "beforeRemoveLiquidity"
        | "afterRemoveLiquidity"
        | "unlockCallback" => Some("hook"),
        _ => None,
    }
}

fn is_reentrancy_modifier(m: &str) -> bool {
    let trimmed = m.trim();
    let short = trimmed.rsplit('.').next().unwrap_or(trimmed);
    let low = short.to_ascii_lowercase();
    low.contains("reentran")
        || matches!(
            low.as_str(),
            "lock" | "locked" | "mutex" | "withlock" | "islocked" | "nonreentrant" | "noreentrant"
        )
}

fn is_standard_readonly_view_method(m: &str) -> bool {
    matches!(
        m,
        "balanceOf"
            | "allowance"
            | "totalSupply"
            | "decimals"
            | "symbol"
            | "name"
            | "owner"
            | "paused"
            | "latestRoundData"
            | "slot0"
            | "getReserves"
            | "totalAssets"
            | "convertToShares"
            | "convertToAssets"
            | "previewDeposit"
            | "previewWithdraw"
            | "previewRedeem"
            | "previewMint"
    )
}

fn is_solidity_builtin_type(t: &str) -> bool {
    let base = t.trim().trim_end_matches("[]").trim();
    if base.is_empty() {
        return true;
    }
    matches!(
        base,
        "address"
            | "payable"
            | "bool"
            | "string"
            | "bytes"
            | "uint"
            | "int"
            | "byte"
            | "fixed"
            | "ufixed"
            | "abi"
            | "block"
            | "msg"
            | "tx"
            | "type"
            | "super"
            | "this"
    ) || base
        .strip_prefix("uint")
        .map(|s| s.chars().all(|c| c.is_ascii_digit()))
        .unwrap_or(false)
        || base
            .strip_prefix("int")
            .map(|s| s.chars().all(|c| c.is_ascii_digit()))
            .unwrap_or(false)
        || base
            .strip_prefix("bytes")
            .map(|s| s.chars().all(|c| c.is_ascii_digit()))
            .unwrap_or(false)
        || base.starts_with("mapping")
}

fn is_solidity_builtin_fn(name: &str) -> bool {
    matches!(
        name,
        "require"
            | "assert"
            | "revert"
            | "keccak256"
            | "sha256"
            | "ripemd160"
            | "ecrecover"
            | "addmod"
            | "mulmod"
            | "selfdestruct"
            | "suicide"
            | "gasleft"
            | "blockhash"
            | "blobhash"
            | "type"
            | "abi"
            | "payable"
    )
}

fn is_external_transfer_method(m: &str) -> bool {
    matches!(
        m,
        "transfer"
            | "transferFrom"
            | "safeTransfer"
            | "safeTransferFrom"
            | "sendValue"
            | "send"
            | "functionCall"
            | "functionCallWithValue"
            | "functionDelegateCall"
    )
}

fn cargo_toml_has_anchor(dir: &Path, root: &Path, cache: &mut HashMap<PathBuf, bool>) -> bool {
    let mut cur = Some(dir);
    let mut visited = Vec::new();
    while let Some(d) = cur {
        if let Some(&v) = cache.get(d) {
            for p in visited {
                cache.insert(p, v);
            }
            return v;
        }
        visited.push(d.to_path_buf());
        let toml = d.join("Cargo.toml");
        if toml.is_file() {
            let found = fs::read_to_string(&toml)
                .map(|txt| {
                    txt.lines().any(|line| {
                        let code = line.split('#').next().unwrap_or("");
                        code.contains("anchor-lang")
                            || code.contains("anchor_lang")
                            || code.contains("anchor-spl")
                            || code.contains("solana-program")
                    })
                })
                .unwrap_or(false);
            for p in visited {
                cache.insert(p, found);
            }
            return found;
        }
        if d == root {
            break;
        }
        cur = d.parent();
    }
    for p in visited {
        cache.insert(p, false);
    }
    false
}

fn collect_candidates(root: &Path) -> (Vec<CandidateFile>, HashMap<PathBuf, bool>) {
    let mut out = Vec::new();
    let mut anchor_cargo_cache: HashMap<PathBuf, bool> = HashMap::new();
    if root.is_file() {
        if let Some(eco) = classify_ext(root) {
            if eco == EcoKind::RustCandidate {
                if let Some(p) = root.parent() {
                    cargo_toml_has_anchor(p, p, &mut anchor_cargo_cache);
                }
            }
            out.push(CandidateFile {
                rel_path: root
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_else(|| root.to_string_lossy().into_owned()),
                abs_path: root.to_path_buf(),
                eco,
            });
        }
        return (out, anchor_cargo_cache);
    }

    let walker = WalkBuilder::new(root)
        .hidden(false)
        .git_ignore(true)
        .git_global(false)
        .git_exclude(true)
        .filter_entry(|entry| {
            if entry.depth() == 0 {
                return true;
            }
            if entry.file_type().map(|ft| ft.is_dir()).unwrap_or(false) {
                let name = entry.file_name().to_string_lossy();
                return !SKIP_DIRS.iter().any(|s| name.eq_ignore_ascii_case(s));
            }
            true
        })
        .build();

    for dent in walker.flatten() {
        if !dent.file_type().map(|ft| ft.is_file()).unwrap_or(false) {
            continue;
        }
        let path = dent.path();
        let Some(eco) = classify_ext(path) else {
            continue;
        };
        if eco == EcoKind::RustCandidate {
            if let Some(parent) = path.parent() {
                cargo_toml_has_anchor(parent, root, &mut anchor_cargo_cache);
            }
        }
        out.push(CandidateFile {
            rel_path: norm_rel(root, path),
            abs_path: path.to_path_buf(),
            eco,
        });
    }
    out.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    (out, anchor_cargo_cache)
}

fn classify_ext(path: &Path) -> Option<EcoKind> {
    let ext = path.extension()?.to_str()?.to_ascii_lowercase();
    match ext.as_str() {
        "sol" => Some(EcoKind::Solidity),
        "vy" | "vyi" => Some(EcoKind::Vyper),
        "move" => Some(EcoKind::Move),
        "rs" => Some(EcoKind::RustCandidate),
        _ => None,
    }
}

// ============================================================================
// SOLIDITY PASS 1 & PASS 2 (tree-sitter-solidity)
// ============================================================================

fn extract_sol_mutex_modifier(mod_node: Node, src: &[u8]) -> Option<String> {
    let mname = mod_node
        .child_by_field_name("name")
        .or_else(|| {
            let mut mc = mod_node.walk();
            let found = mod_node
                .children(&mut mc)
                .find(|c| c.kind() == "identifier");
            found
        })
        .map(|n| node_text(n, src).trim().to_string())?;
    if mname.is_empty() {
        return None;
    }
    let body = mod_node.child_by_field_name("body").or_else(|| {
        let mut mc = mod_node.walk();
        let found = mod_node
            .children(&mut mc)
            .find(|c| matches!(c.kind(), "function_body" | "block_statement"));
        found
    })?;

    fn walk_mod_node(
        node: Node,
        src: &[u8],
        saw_placeholder: &mut bool,
        pre_writes: &mut HashSet<String>,
        post_writes: &mut HashSet<String>,
    ) {
        let k = node.kind();
        let txt = node_text(node, src).trim();
        if k == "placeholder_statement" || txt == "_;" || (k == "_" && txt == "_") {
            *saw_placeholder = true;
            return;
        }
        if matches!(
            k,
            "assignment_expression" | "augmented_assignment_expression"
        ) {
            if let Some(lhs) = node
                .child_by_field_name("left")
                .or_else(|| node.named_child(0))
            {
                if let Some(id) = extract_root_ident(lhs, src) {
                    if *saw_placeholder {
                        post_writes.insert(id);
                    } else {
                        pre_writes.insert(id);
                    }
                }
            }
            return;
        }
        if k == "update_expression" {
            if let Some(arg) = node
                .child_by_field_name("argument")
                .or_else(|| node.named_child(0))
            {
                if let Some(id) = extract_root_ident(arg, src) {
                    if *saw_placeholder {
                        post_writes.insert(id);
                    } else {
                        pre_writes.insert(id);
                    }
                }
            }
            return;
        }
        if k == "unary_expression" && (txt.starts_with("delete ") || txt.starts_with("delete(")) {
            if let Some(arg) = node
                .child_by_field_name("argument")
                .or_else(|| node.named_child(0))
            {
                if let Some(id) = extract_root_ident(arg, src) {
                    if *saw_placeholder {
                        post_writes.insert(id);
                    } else {
                        pre_writes.insert(id);
                    }
                }
            }
            return;
        }
        let mut cur = node.walk();
        for ch in node.children(&mut cur) {
            walk_mod_node(ch, src, saw_placeholder, pre_writes, post_writes);
        }
    }

    let mut saw_placeholder = false;
    let mut pre_writes = HashSet::new();
    let mut post_writes = HashSet::new();
    walk_mod_node(
        body,
        src,
        &mut saw_placeholder,
        &mut pre_writes,
        &mut post_writes,
    );
    if saw_placeholder && !pre_writes.is_disjoint(&post_writes) {
        Some(mname)
    } else {
        None
    }
}

fn extract_sol_fn_ro_sig(fn_node: Node, src: &[u8]) -> Option<(String, bool)> {
    let fname = fn_node
        .child_by_field_name("name")
        .map(|n| node_text(n, src).trim().to_string())?;
    if fname.is_empty() {
        return None;
    }
    let mut is_ro = false;
    let mut cur = fn_node.walk();
    for ch in fn_node.children(&mut cur) {
        if ch.kind() == "function_body" {
            break;
        }
        if matches!(ch.kind(), "parameter" | "comment" | "modifier_invocation") {
            continue;
        }
        if ch.kind() == "state_mutability" || ch.child_count() == 0 {
            let txt = node_text(ch, src).trim();
            if matches!(txt, "view" | "pure") {
                is_ro = true;
            }
        }
    }
    Some((fname, is_ro))
}

fn parse_solidity_file_pass1(rel_path: &str, text: &str) -> FileAnalysisOut {
    let mut out = FileAnalysisOut {
        scanned: true,
        ecosystem: Some("solidity"),
        ..Default::default()
    };
    let mut parser = Parser::new();
    if parser
        .set_language(&tree_sitter_solidity::LANGUAGE.into())
        .is_err()
    {
        return out;
    }
    let Some(tree) = parser.parse(text, None) else {
        return out;
    };
    let shared_src: Arc<str> = Arc::from(text);
    let src = text.as_bytes();
    let root = tree.root_node();
    let mut cur = root.walk();

    // File-level (root AST) `using` directives apply to all contracts in this file;
    // contract-scoped `using` directives are parsed per-contract inside `contract_body` below.
    let mut file_using_libs: Vec<SolUsingBinding> = Vec::new();
    for child in root.children(&mut cur) {
        if child.kind() == "using_directive" {
            let (bindings, is_global) = parse_sol_using_directives(node_text(child, src));
            for b in bindings {
                if !file_using_libs.contains(&b) {
                    file_using_libs.push(b.clone());
                }
                if is_global && !out.sol_global_using.contains(&b) {
                    out.sol_global_using.push(b);
                }
            }
            continue;
        }
        if child.kind() == "function_definition" {
            out.sol_free_fns.push(SolFreeFnSource {
                file: rel_path.to_string(),
                raw_src: Arc::clone(&shared_src),
                byte_range: (child.start_byte(), child.end_byte()),
            });
            continue;
        }
        if !matches!(
            child.kind(),
            "contract_declaration"
                | "abstract_contract_declaration"
                | "interface_declaration"
                | "library_declaration"
        ) {
            continue;
        }
        let Some(nn) = child.child_by_field_name("name") else {
            continue;
        };
        let cname = node_text(nn, src).trim().to_string();
        if cname.is_empty() {
            continue;
        }
        let kind = match child.kind() {
            "interface_declaration" => "interface",
            "library_declaration" => "library",
            "abstract_contract_declaration" => "abstract contract",
            _ => {
                let mut hc = child.walk();
                if child
                    .children(&mut hc)
                    .any(|c| c.kind() == "abstract" || node_text(c, src) == "abstract")
                {
                    "abstract contract"
                } else {
                    "contract"
                }
            }
        };

        let mut bases = Vec::new();
        let mut ic = child.walk();
        for sub in child.children(&mut ic) {
            if sub.kind() == "inheritance_specifier" {
                let anc = sub.child_by_field_name("ancestor").or_else(|| {
                    let mut sc = sub.walk();
                    let found = sub
                        .children(&mut sc)
                        .find(|n| matches!(n.kind(), "user_defined_type" | "identifier"));
                    found
                });
                if let Some(an) = anc {
                    let bname = node_text(an, src)
                        .split('(')
                        .next()
                        .unwrap_or("")
                        .trim()
                        .rsplit('.')
                        .next()
                        .unwrap_or("")
                        .trim();
                    if !bname.is_empty() && !bases.iter().any(|b| b == bname) {
                        bases.push(bname.to_string());
                    }
                }
            }
        }

        let mut state_vars = Vec::new();
        let mut using_libs = Vec::new();
        let mut struct_enum_names = HashSet::new();
        let mut cast_targets = HashSet::new();
        let mut fn_ro_sigs = Vec::new();
        let mut mutex_modifiers = HashSet::new();
        if let Some(body) = child.child_by_field_name("body") {
            let mut bc = body.walk();
            for sub in body.children(&mut bc) {
                match sub.kind() {
                    "state_variable_declaration" => {
                        if let Some(sv) = extract_sol_state_var(sub, src) {
                            state_vars.push(sv);
                        }
                    }
                    "using_directive" => {
                        let (bindings, _is_global) =
                            parse_sol_using_directives(node_text(sub, src));
                        for b in bindings {
                            if !using_libs.contains(&b) {
                                using_libs.push(b);
                            }
                        }
                    }
                    "struct_declaration" | "enum_declaration" => {
                        if let Some(sn) = sub.child_by_field_name("name") {
                            struct_enum_names.insert(node_text(sn, src).trim().to_string());
                        }
                    }
                    "function_definition" => {
                        if let Some(sig) = extract_sol_fn_ro_sig(sub, src) {
                            fn_ro_sigs.push(sig);
                        }
                    }
                    "modifier_definition" => {
                        if let Some(mm) = extract_sol_mutex_modifier(sub, src) {
                            mutex_modifiers.insert(mm);
                        }
                    }
                    _ => {}
                }
            }
            collect_sol_cast_targets(body, src, &struct_enum_names, &mut cast_targets);
        }

        out.sol_contracts.push(SolParsedContract {
            node: ContractNode {
                name: cname,
                kind: kind.to_string(),
                ecosystem: "solidity".to_string(),
                file: rel_path.to_string(),
                line: child.start_position().row + 1,
                bases,
                state_vars,
                functions: Vec::new(),
            },
            using_libs,
            struct_enum_names,
            cast_targets,
            fn_ro_sigs,
            mutex_modifiers,
            raw_src: Arc::clone(&shared_src),
            byte_range: (child.start_byte(), child.end_byte()),
        });
    }
    if !file_using_libs.is_empty() {
        for sc in &mut out.sol_contracts {
            for b in &file_using_libs {
                if !sc.using_libs.contains(b) {
                    sc.using_libs.push(b.clone());
                }
            }
        }
    }
    out
}

fn collect_sol_cast_targets(
    root: Node,
    src: &[u8],
    struct_enum_names: &HashSet<String>,
    out: &mut HashSet<String>,
) {
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        let k = node.kind();
        if k.contains("comment")
            || matches!(
                k,
                "string_literal"
                    | "unicode_string_literal"
                    | "hex_string_literal"
                    | "string"
                    | "yul_string_literal"
            )
        {
            continue;
        }
        if k == "call_expression" {
            if let Some(fc) = node
                .child_by_field_name("function")
                .or_else(|| node.named_child(0))
            {
                let callee = unwrap_sol_callee(fc);
                if callee.kind() == "member_expression" {
                    if let Some(obj) = callee
                        .child_by_field_name("object")
                        .or_else(|| callee.named_child(0))
                    {
                        let obj_u = unwrap_sol_callee(obj);
                        if matches!(obj_u.kind(), "call_expression" | "type_cast_expression") {
                            let cast_fn_opt = obj_u
                                .child_by_field_name("function")
                                .or_else(|| obj_u.child_by_field_name("type"))
                                .or_else(|| obj_u.named_child(0));
                            if let Some(cf) = cast_fn_opt {
                                let cf = unwrap_sol_expr(cf);
                                let nm = node_text(cf, src)
                                    .trim()
                                    .rsplit('.')
                                    .next()
                                    .unwrap_or("")
                                    .trim();
                                if !nm.is_empty()
                                    && !is_solidity_builtin_type(nm)
                                    && !struct_enum_names.contains(nm)
                                    && nm
                                        .chars()
                                        .next()
                                        .map(|c| c.is_ascii_uppercase())
                                        .unwrap_or(false)
                                {
                                    out.insert(nm.to_string());
                                }
                            }
                        }
                    }
                }
            }
        }
        let mut cur = node.walk();
        for ch in node.children(&mut cur) {
            stack.push(ch);
        }
    }
}

fn extract_sol_state_var(node: Node, src: &[u8]) -> Option<StateVarInfo> {
    let mut is_const_or_imm = false;
    let mut visibility = String::new();
    let mut var_type = String::new();
    let mut name = String::new();

    if let Some(nn) = node.child_by_field_name("name") {
        name = node_text(nn, src).trim().to_string();
    }
    if let Some(tn) = node.child_by_field_name("type") {
        var_type = node_text(tn, src)
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
    }

    let mut cur = node.walk();
    for ch in node.children(&mut cur) {
        let k = ch.kind();
        let txt = node_text(ch, src).trim();
        // Stop scanning qualifiers once initializer `=` starts
        if txt == "=" {
            break;
        }
        if k == "constant"
            || k == "immutable"
            || (!ch.is_named() && (txt == "constant" || txt == "immutable"))
        {
            is_const_or_imm = true;
        }
        if k == "visibility" {
            visibility = txt.to_string();
        }
        if var_type.is_empty()
            && matches!(
                k,
                "type_name" | "mapping" | "array_type" | "primitive_type" | "user_defined_type"
            )
        {
            var_type = txt.split_whitespace().collect::<Vec<_>>().join(" ");
        }
        if name.is_empty() && k == "identifier" {
            name = txt.to_string();
        }
    }

    if is_const_or_imm || name.is_empty() {
        return None;
    }
    if visibility.is_empty() {
        visibility = "internal".to_string();
    }
    Some(StateVarInfo {
        name,
        var_type,
        line: node.start_position().row + 1,
        visibility,
    })
}

fn clean_sol_type_ident(raw: &str) -> Option<String> {
    let trimmed = raw
        .trim()
        .trim_start_matches("contract ")
        .trim_start_matches("interface ")
        .trim();
    if trimmed.is_empty()
        || trimmed.starts_with("mapping")
        || trimmed.contains('[')
        || trimmed.contains('(')
    {
        return None;
    }
    let last = trimmed
        .split_whitespace()
        .next()?
        .rsplit('.')
        .next()?
        .trim();
    if is_solidity_builtin_type(last) {
        None
    } else {
        Some(last.to_string())
    }
}

#[derive(Debug, Clone)]
enum SolStorageArg {
    None,
    StateVar(String),
    CallerParam(usize),
}

fn is_valid_sol_ident(s: &str) -> bool {
    s.chars().next().is_some_and(|c| !c.is_ascii_digit())
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
}

fn strip_sol_inline_comments(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '/' {
            if chars.peek() == Some(&'/') {
                let _ = chars.next();
                for nc in chars.by_ref() {
                    if nc == '\n' {
                        out.push('\n');
                        break;
                    }
                }
                continue;
            }
            if chars.peek() == Some(&'*') {
                let _ = chars.next();
                while let Some(nc) = chars.next() {
                    if nc == '*' && chars.peek() == Some(&'/') {
                        let _ = chars.next();
                        break;
                    }
                }
                out.push(' ');
                continue;
            }
        }
        out.push(c);
    }
    out
}

fn normalize_sol_using_type(raw: &str) -> String {
    let mut trimmed = raw.trim();
    for kw in ["contract ", "interface ", "struct ", "enum "] {
        if let Some(rest) = trimmed.strip_prefix(kw) {
            trimmed = rest.trim();
        }
    }
    if trimmed == "*" {
        return "*".to_string();
    }
    let mut tokens: Vec<(bool, String)> = Vec::new();
    let mut chars = trimmed.chars().peekable();
    while let Some(&c) = chars.peek() {
        if c.is_whitespace() {
            let _ = chars.next();
            continue;
        }
        if c.is_ascii_alphanumeric() || c == '_' || c == '$' {
            let mut word = String::new();
            while let Some(&wc) = chars.peek() {
                if wc.is_ascii_alphanumeric() || wc == '_' || wc == '$' {
                    word.push(wc);
                    let _ = chars.next();
                } else {
                    break;
                }
            }
            if matches!(word.as_str(), "storage" | "memory" | "calldata") {
                continue;
            }
            let canon = match word.as_str() {
                "uint" => "uint256".to_string(),
                "int" => "int256".to_string(),
                "byte" => "bytes1".to_string(),
                _ => word,
            };
            tokens.push((true, canon));
            continue;
        }
        let _ = chars.next();
        if c == '=' && chars.peek() == Some(&'>') {
            let _ = chars.next();
            tokens.push((false, "=>".to_string()));
        } else {
            tokens.push((false, c.to_string()));
        }
    }
    let mut out = String::new();
    let mut prev_was_word = false;
    for (is_word, tok) in tokens {
        if is_word && prev_was_word {
            out.push(' ');
        }
        out.push_str(&tok);
        prev_was_word = is_word;
    }
    out
}

fn parse_sol_using_directives(raw_using: &str) -> (Vec<SolUsingBinding>, bool) {
    let cleaned = strip_sol_inline_comments(raw_using);
    let mut body = cleaned.trim().trim_end_matches(';').trim();
    if let Some(rest) = body.strip_prefix("using") {
        if rest
            .chars()
            .next()
            .is_some_and(|c| c.is_whitespace() || c == '{')
        {
            body = rest.trim();
        } else {
            return (Vec::new(), false);
        }
    } else {
        return (Vec::new(), false);
    }

    // Locate top-level `for` keyword outside `{ ... }` and `( ... )`
    let mut depth = 0i32;
    let mut split_at: Option<(usize, usize)> = None;
    let mut prev_ch: Option<char> = None;
    for (idx, ch) in body.char_indices() {
        match ch {
            '{' | '(' => depth += 1,
            '}' | ')' => depth = (depth - 1).max(0),
            _ => {}
        }
        if depth == 0 && body[idx..].starts_with("for") {
            // Strict non-identifier boundaries (prev is whitespace/'}', next is whitespace/'*'/'(')
            let before_ok = prev_ch.is_some_and(|p| p.is_whitespace() || p == '}');
            let after_ch = body[idx + 3..].chars().next();
            let after_ok = after_ch.is_some_and(|a| a.is_whitespace() || a == '*' || a == '(');
            if before_ok && after_ok {
                split_at = Some((idx, idx + 3));
                break;
            }
        }
        prev_ch = Some(ch);
    }
    let Some((for_start, for_end)) = split_at else {
        return (Vec::new(), false);
    };
    let lhs = body[..for_start].trim();
    let mut rhs = body[for_end..].trim();
    let mut is_global = false;
    if let Some(before_global) = rhs.strip_suffix("global") {
        if before_global
            .chars()
            .last()
            .is_some_and(|c| c.is_whitespace() || c == '*' || c == ')' || c == ']')
        {
            is_global = true;
            rhs = before_global.trim();
        }
    }
    let target_type = normalize_sol_using_type(rhs);
    if target_type.is_empty() {
        return (Vec::new(), false);
    }

    let mut out = Vec::new();
    if let (Some(open_b), Some(close_b)) = (lhs.find('{'), lhs.rfind('}')) {
        if close_b > open_b {
            for item in lhs[open_b + 1..close_b].split(',') {
                let first_tok = item.split_whitespace().next().unwrap_or("").trim();
                if first_tok.is_empty() || first_tok == "as" {
                    continue;
                }
                if let Some((prefix, fn_part)) = first_tok.rsplit_once('.') {
                    let lib_nm = prefix.rsplit('.').next().unwrap_or("").trim();
                    let fn_nm = fn_part.trim();
                    if is_valid_sol_ident(lib_nm) && is_valid_sol_ident(fn_nm) {
                        let b = SolUsingBinding {
                            lib: Some(lib_nm.to_string()),
                            fn_filter: Some(fn_nm.to_string()),
                            target_type: target_type.clone(),
                        };
                        if !out.contains(&b) {
                            out.push(b);
                        }
                    }
                } else if is_valid_sol_ident(first_tok) {
                    let b = SolUsingBinding {
                        lib: None,
                        fn_filter: Some(first_tok.to_string()),
                        target_type: target_type.clone(),
                    };
                    if !out.contains(&b) {
                        out.push(b);
                    }
                }
            }
        }
    } else {
        let first_tok = lhs.split_whitespace().next().unwrap_or("").trim();
        let lib_nm = first_tok.rsplit('.').next().unwrap_or("").trim();
        if is_valid_sol_ident(lib_nm) {
            out.push(SolUsingBinding {
                lib: Some(lib_nm.to_string()),
                fn_filter: None,
                target_type,
            });
        }
    }
    (out, is_global)
}

fn extract_sol_mapping_value_type(norm_ty: &str) -> Option<String> {
    let inner = norm_ty.strip_prefix("mapping(")?.strip_suffix(')')?;
    let mut depth = 0i32;
    for (idx, ch) in inner.char_indices() {
        match ch {
            '(' | '[' => depth += 1,
            ')' | ']' => depth = (depth - 1).max(0),
            _ => {}
        }
        if depth == 0 && inner[idx..].starts_with("=>") {
            let val = inner[idx + 2..].trim();
            return (!val.is_empty()).then(|| val.to_string());
        }
    }
    None
}

fn strip_sol_outer_array_dim(norm_ty: &str) -> Option<String> {
    if !norm_ty.ends_with(']') {
        return None;
    }
    let mut depth = 0i32;
    for (idx, ch) in norm_ty.char_indices().rev() {
        match ch {
            ']' => depth += 1,
            '[' => {
                depth -= 1;
                if depth == 0 {
                    let elem = norm_ty[..idx].trim();
                    return (!elem.is_empty()).then(|| elem.to_string());
                }
            }
            _ => {}
        }
    }
    None
}

fn is_sol_int_type(ty: &str) -> bool {
    for pfx in ["uint", "int"] {
        if let Some(bits) = ty.strip_prefix(pfx) {
            return !bits.is_empty() && bits.chars().all(|c| c.is_ascii_digit());
        }
    }
    false
}

fn sol_using_types_compatible(
    target_ty: &str,
    actual_ty: &str,
    defining_lib: Option<&str>,
    linearized: Option<&HashMap<String, Vec<String>>>,
) -> bool {
    if target_ty == "*" || actual_ty == "*" {
        return true;
    }
    if target_ty == actual_ty {
        return true;
    }
    if target_ty == "address" && actual_ty == "address payable" {
        return true;
    }
    if actual_ty == "@int_literal" {
        return is_sol_int_type(target_ty);
    }
    if target_ty == "@int_literal" {
        return is_sol_int_type(actual_ty);
    }
    // Library-scoped struct/enum qualification: inside `library L`, `struct S` has unqualified
    // parameter type `S`, while callers bind `using L for L.S`.
    if let Some(lib) = defining_lib {
        if !target_ty.contains('.') && format!("{lib}.{target_ty}") == actual_ty {
            return true;
        }
        if !actual_ty.contains('.') && format!("{lib}.{actual_ty}") == target_ty {
            return true;
        }
    }
    if target_ty.contains('.') ^ actual_ty.contains('.') {
        let short_t = target_ty.rsplit('.').next().unwrap_or(target_ty);
        let short_a = actual_ty.rsplit('.').next().unwrap_or(actual_ty);
        if short_t == short_a && !short_t.contains(['[', '(']) && !is_solidity_builtin_type(short_t)
        {
            return true;
        }
    }
    // Subtype compatibility for contract/interface receivers (e.g. `using SafeERC20 for IERC20` on `ERC20Token`)
    if let Some(lin) = linearized {
        let clean_t = target_ty.rsplit('.').next().unwrap_or(target_ty);
        let clean_a = actual_ty.rsplit('.').next().unwrap_or(actual_ty);
        if !clean_t.contains(['[', '('])
            && !clean_a.contains(['[', '('])
            && !is_solidity_builtin_type(clean_t)
            && !is_solidity_builtin_type(clean_a)
            && lin
                .get(clean_a)
                .is_some_and(|bases| bases.iter().any(|b| b == clean_t))
        {
            return true;
        }
    }
    false
}

#[derive(Debug, Clone)]
enum SolInternalCallKind {
    Unqualified,
    Super,
    ExplicitBase(String),
    Library(String),
    UsingLibs { receiver_type: Option<String> },
}

#[derive(Debug, Clone)]
enum SolBodyEventKind {
    Interaction {
        expr: String,
    },
    StateWrite {
        var: String,
    },
    StorageParamWrite {
        param_idx: usize,
    },
    InternalCall {
        kind: SolInternalCallKind,
        callee_fn: String,
        args: Vec<SolStorageArg>,
    },
}

#[derive(Debug, Clone)]
struct SolBodyEvent {
    line: usize,
    branch_path: Vec<(usize, bool)>,
    kind: SolBodyEventKind,
}

fn branches_mutually_exclusive<T: PartialEq>(a: &[(T, bool)], b: &[(T, bool)]) -> bool {
    for (if_id, branch_a) in a {
        for (other_id, branch_b) in b {
            if if_id == other_id && branch_a != branch_b {
                return true;
            }
        }
    }
    false
}

fn is_sol_external_call_readonly(
    target_contract: &str,
    method: &str,
    all_contract_kinds: &HashMap<String, String>,
    ro_methods: &HashMap<(String, String), bool>,
) -> bool {
    if all_contract_kinds.contains_key(target_contract) {
        *ro_methods
            .get(&(target_contract.to_string(), method.to_string()))
            .unwrap_or(&false)
    } else {
        is_standard_readonly_view_method(method)
    }
}

struct SolFnWalkCtx<'a> {
    src: &'a [u8],
    contract_name: &'a str,
    fn_name: &'a str,
    file: &'a str,
    bases: &'a HashSet<String>,
    direct_bases: &'a [String],
    all_contract_kinds: &'a HashMap<String, String>,
    ro_methods: &'a HashMap<(String, String), bool>,
    interface_impls: &'a BTreeMap<String, Vec<String>>,
    using_libs: &'a [SolUsingBinding],
    struct_enum_names: &'a HashSet<String>,
    state_vars: &'a HashMap<String, String>,
    storage_params: HashMap<String, usize>,
    param_storage_aliases: HashMap<String, usize>,
    local_vars: HashSet<String>,
    local_var_types: HashMap<String, String>,
    local_raw_types: HashMap<String, String>,
    storage_aliases: HashMap<String, String>,
    reads: BTreeSet<String>,
    writes: BTreeSet<String>,
    cross_calls: Vec<CrossCallEdge>,
    events: Vec<SolBodyEvent>,
    branch_path: Vec<(usize, bool)>,
}

fn extract_root_ident<'a>(mut node: Node<'a>, src: &'a [u8]) -> Option<String> {
    loop {
        match node.kind() {
            "identifier" => return Some(node_text(node, src).trim().to_string()),
            "expression" | "parenthesized_expression" | "call_argument" => {
                node = node.named_child(0)?;
            }
            "array_access" | "subscript_expression" => {
                node = node
                    .child_by_field_name("base")
                    .or_else(|| node.named_child(0))?;
            }
            "member_expression" => {
                node = node
                    .child_by_field_name("object")
                    .or_else(|| node.named_child(0))?;
            }
            _ => return None,
        }
    }
}

fn resolve_state_var_name(
    ident: &str,
    state_vars: &HashMap<String, String>,
    local_vars: &HashSet<String>,
    storage_aliases: &HashMap<String, String>,
) -> Option<String> {
    if let Some(aliased) = storage_aliases.get(ident) {
        return Some(aliased.clone());
    }
    if !local_vars.contains(ident) && state_vars.contains_key(ident) {
        return Some(ident.to_string());
    }
    None
}

fn resolve_storage_param_idx(
    ident: &str,
    storage_params: &HashMap<String, usize>,
    param_storage_aliases: &HashMap<String, usize>,
) -> Option<usize> {
    if let Some(&idx) = param_storage_aliases.get(ident) {
        return Some(idx);
    }
    storage_params.get(ident).copied()
}

fn classify_sol_storage_arg(node: Node, ctx: &SolFnWalkCtx<'_>) -> SolStorageArg {
    let Some(root_id) = extract_root_ident(node, ctx.src) else {
        return SolStorageArg::None;
    };
    if let Some(sv) = resolve_state_var_name(
        &root_id,
        ctx.state_vars,
        &ctx.local_vars,
        &ctx.storage_aliases,
    ) {
        return SolStorageArg::StateVar(sv);
    }
    if let Some(pidx) =
        resolve_storage_param_idx(&root_id, &ctx.storage_params, &ctx.param_storage_aliases)
    {
        return SolStorageArg::CallerParam(pidx);
    }
    SolStorageArg::None
}

fn extract_sol_call_storage_args(call_node: Node, ctx: &SolFnWalkCtx<'_>) -> Vec<SolStorageArg> {
    let mut out = Vec::new();
    let mut cur = call_node.walk();
    for ch in call_node.children(&mut cur) {
        if ch.kind() == "call_argument" {
            out.push(classify_sol_storage_arg(ch, ctx));
        }
    }
    out
}

fn collect_sol_reads_in_indices(node: Node, ctx: &mut SolFnWalkCtx<'_>) {
    match node.kind() {
        "expression" | "parenthesized_expression" => {
            if let Some(inner) = node.named_child(0) {
                collect_sol_reads_in_indices(inner, ctx);
            }
        }
        "array_access" | "subscript_expression" => {
            if let Some(base) = node
                .child_by_field_name("base")
                .or_else(|| node.named_child(0))
            {
                collect_sol_reads_in_indices(base, ctx);
            }
            if let Some(idx) = node
                .child_by_field_name("index")
                .or_else(|| node.named_child(1))
            {
                walk_sol_body(idx, ctx);
            }
        }
        "member_expression" => {
            if let Some(obj) = node
                .child_by_field_name("object")
                .or_else(|| node.named_child(0))
            {
                collect_sol_reads_in_indices(obj, ctx);
            }
        }
        _ => {}
    }
}

fn unwrap_sol_expr<'a>(mut node: Node<'a>) -> Node<'a> {
    while matches!(node.kind(), "expression" | "parenthesized_expression") {
        if let Some(inner) = node.named_child(0) {
            node = inner;
        } else {
            break;
        }
    }
    node
}

fn unwrap_sol_callee<'a>(mut node: Node<'a>) -> Node<'a> {
    loop {
        match node.kind() {
            "expression" | "parenthesized_expression" => {
                if let Some(inner) = node.named_child(0) {
                    node = inner;
                } else {
                    break;
                }
            }
            "struct_expression" => {
                if let Some(inner) = node
                    .child_by_field_name("type")
                    .or_else(|| node.named_child(0))
                {
                    node = inner;
                } else {
                    break;
                }
            }
            _ => break,
        }
    }
    node
}

fn walk_sol_body(node: Node, ctx: &mut SolFnWalkCtx<'_>) {
    let k = node.kind();
    if k.contains("comment")
        || matches!(
            k,
            "string_literal"
                | "unicode_string_literal"
                | "hex_string_literal"
                | "string"
                | "yul_string_literal"
        )
    {
        return;
    }

    // Track if/else branch exclusivity for accurate CEI
    if k == "if_statement" {
        let if_id = node.start_byte();
        let cond = node
            .child_by_field_name("condition")
            .or_else(|| node.named_child(0));
        let body = node
            .child_by_field_name("body")
            .or_else(|| node.named_child(1));
        let else_body = node
            .child_by_field_name("else")
            .or_else(|| node.named_child(2));
        if let Some(c) = cond {
            walk_sol_body(c, ctx);
        }
        if let Some(b) = body {
            ctx.branch_path.push((if_id, false));
            walk_sol_body(b, ctx);
            ctx.branch_path.pop();
        }
        if let Some(e) = else_body {
            ctx.branch_path.push((if_id, true));
            walk_sol_body(e, ctx);
            ctx.branch_path.pop();
        }
        return;
    }

    // Local variable declaration (may shadow state vars or alias storage)
    if k == "variable_declaration_statement" {
        let mut declared_names: Vec<(String, Option<String>, Option<String>, bool)> = Vec::new();
        let mut init_node: Option<Node> = None;
        let mut cur = node.walk();
        for ch in node.children(&mut cur) {
            match ch.kind() {
                "variable_declaration" => {
                    let is_storage = node_text(ch, ctx.src)
                        .split_whitespace()
                        .any(|t| t == "storage");
                    let vname = ch
                        .child_by_field_name("name")
                        .map(|n| node_text(n, ctx.src).trim().to_string())
                        .unwrap_or_default();
                    let raw_ty = ch.child_by_field_name("type").map(|n| {
                        node_text(n, ctx.src)
                            .split_whitespace()
                            .collect::<Vec<_>>()
                            .join(" ")
                    });
                    let vtype = raw_ty.as_deref().and_then(clean_sol_type_ident);
                    if !vname.is_empty() {
                        declared_names.push((vname, vtype, raw_ty, is_storage));
                    }
                }
                "variable_declaration_tuple" => {
                    let mut tc = ch.walk();
                    for sub in ch.children(&mut tc) {
                        if sub.kind() == "variable_declaration" {
                            let is_storage = node_text(sub, ctx.src)
                                .split_whitespace()
                                .any(|t| t == "storage");
                            let vname = sub
                                .child_by_field_name("name")
                                .map(|n| node_text(n, ctx.src).trim().to_string())
                                .unwrap_or_default();
                            let raw_ty = sub.child_by_field_name("type").map(|n| {
                                node_text(n, ctx.src)
                                    .split_whitespace()
                                    .collect::<Vec<_>>()
                                    .join(" ")
                            });
                            let vtype = raw_ty.as_deref().and_then(clean_sol_type_ident);
                            if !vname.is_empty() {
                                declared_names.push((vname, vtype, raw_ty, is_storage));
                            }
                        }
                    }
                }
                _ => {
                    if ch.is_named() && ch.kind() != "type_name" {
                        init_node = Some(ch);
                    }
                }
            }
        }
        if let Some(init) = init_node {
            walk_sol_body(init, ctx);
        }
        for (vname, vtype, raw_ty, is_storage) in declared_names {
            if is_storage {
                if let Some(init) = init_node {
                    if let Some(root_id) = extract_root_ident(init, ctx.src) {
                        if let Some(sv) = resolve_state_var_name(
                            &root_id,
                            ctx.state_vars,
                            &ctx.local_vars,
                            &ctx.storage_aliases,
                        ) {
                            ctx.storage_aliases.insert(vname.clone(), sv);
                        } else if let Some(pidx) = resolve_storage_param_idx(
                            &root_id,
                            &ctx.storage_params,
                            &ctx.param_storage_aliases,
                        ) {
                            ctx.param_storage_aliases.insert(vname.clone(), pidx);
                        }
                    }
                }
            }
            ctx.local_vars.insert(vname.clone());
            if let Some(rt) = raw_ty {
                ctx.local_raw_types.insert(vname.clone(), rt);
            }
            if let Some(vt) = vtype {
                ctx.local_var_types.insert(vname, vt);
            }
        }
        return;
    }

    // Pure assignment (`=`) vs augmented assignment (`+=`, `-=`, etc.)
    if matches!(
        k,
        "assignment_expression" | "augmented_assignment_expression"
    ) {
        let lhs = node
            .child_by_field_name("left")
            .or_else(|| node.named_child(0));
        let rhs = node
            .child_by_field_name("right")
            .or_else(|| node.named_child(1));
        if let Some(r) = rhs {
            walk_sol_body(r, ctx);
        }
        if let Some(l) = lhs {
            collect_sol_reads_in_indices(l, ctx);
            if let Some(root_id) = extract_root_ident(l, ctx.src) {
                if let Some(sv) = resolve_state_var_name(
                    &root_id,
                    ctx.state_vars,
                    &ctx.local_vars,
                    &ctx.storage_aliases,
                ) {
                    if k == "augmented_assignment_expression" {
                        ctx.reads.insert(sv.clone());
                    }
                    ctx.writes.insert(sv.clone());
                    ctx.events.push(SolBodyEvent {
                        line: node.start_position().row + 1,
                        branch_path: ctx.branch_path.clone(),
                        kind: SolBodyEventKind::StateWrite { var: sv },
                    });
                } else if let Some(param_idx) = resolve_storage_param_idx(
                    &root_id,
                    &ctx.storage_params,
                    &ctx.param_storage_aliases,
                ) {
                    ctx.events.push(SolBodyEvent {
                        line: node.start_position().row + 1,
                        branch_path: ctx.branch_path.clone(),
                        kind: SolBodyEventKind::StorageParamWrite { param_idx },
                    });
                }
            }
        }
        return;
    }

    // `++` / `--`
    if k == "update_expression" {
        if let Some(arg) = node
            .child_by_field_name("argument")
            .or_else(|| node.named_child(0))
        {
            collect_sol_reads_in_indices(arg, ctx);
            if let Some(root_id) = extract_root_ident(arg, ctx.src) {
                if let Some(sv) = resolve_state_var_name(
                    &root_id,
                    ctx.state_vars,
                    &ctx.local_vars,
                    &ctx.storage_aliases,
                ) {
                    ctx.reads.insert(sv.clone());
                    ctx.writes.insert(sv.clone());
                    ctx.events.push(SolBodyEvent {
                        line: node.start_position().row + 1,
                        branch_path: ctx.branch_path.clone(),
                        kind: SolBodyEventKind::StateWrite { var: sv },
                    });
                } else if let Some(param_idx) = resolve_storage_param_idx(
                    &root_id,
                    &ctx.storage_params,
                    &ctx.param_storage_aliases,
                ) {
                    ctx.events.push(SolBodyEvent {
                        line: node.start_position().row + 1,
                        branch_path: ctx.branch_path.clone(),
                        kind: SolBodyEventKind::StorageParamWrite { param_idx },
                    });
                }
            }
        }
        return;
    }

    // `delete balances[msg.sender]`
    if k == "unary_expression" {
        let raw = node_text(node, ctx.src).trim_start();
        if raw.starts_with("delete ") || raw.starts_with("delete(") {
            if let Some(arg) = node
                .child_by_field_name("argument")
                .or_else(|| node.named_child(0))
            {
                collect_sol_reads_in_indices(arg, ctx);
                if let Some(root_id) = extract_root_ident(arg, ctx.src) {
                    if let Some(sv) = resolve_state_var_name(
                        &root_id,
                        ctx.state_vars,
                        &ctx.local_vars,
                        &ctx.storage_aliases,
                    ) {
                        ctx.writes.insert(sv.clone());
                        ctx.events.push(SolBodyEvent {
                            line: node.start_position().row + 1,
                            branch_path: ctx.branch_path.clone(),
                            kind: SolBodyEventKind::StateWrite { var: sv },
                        });
                    } else if let Some(param_idx) = resolve_storage_param_idx(
                        &root_id,
                        &ctx.storage_params,
                        &ctx.param_storage_aliases,
                    ) {
                        ctx.events.push(SolBodyEvent {
                            line: node.start_position().row + 1,
                            branch_path: ctx.branch_path.clone(),
                            kind: SolBodyEventKind::StorageParamWrite { param_idx },
                        });
                    }
                }
            }
            return;
        }
    }

    // Call expressions: cross-contract calls, array .push/.pop, low-level calls
    if k == "call_expression" {
        // Walk arguments first so reads inside arguments are captured
        let fn_child = node
            .child_by_field_name("function")
            .or_else(|| node.named_child(0));
        let mut cur = node.walk();
        for ch in node.children(&mut cur) {
            if Some(ch.id()) != fn_child.map(|f| f.id()) {
                walk_sol_body(ch, ctx);
            }
        }
        if let Some(fc) = fn_child {
            let fc_expr = unwrap_sol_expr(fc);
            // Walk call option values if struct_expression e.g. `.call{value: bal}(...)`
            if fc_expr.kind() == "struct_expression" {
                let mut sc = fc_expr.walk();
                for sub in fc_expr.children(&mut sc) {
                    if sub.kind() == "struct_field_assignment" {
                        walk_sol_body(sub, ctx);
                    }
                }
            }
            let callee = unwrap_sol_callee(fc_expr);
            analyze_sol_call(node, callee, ctx);
        }
        return;
    }

    // Member expression: walk object only (do not treat property name as state variable read!)
    if k == "member_expression" {
        if let Some(obj) = node
            .child_by_field_name("object")
            .or_else(|| node.named_child(0))
        {
            walk_sol_body(obj, ctx);
        }
        return;
    }

    // Identifier read
    if k == "identifier" {
        let ident = node_text(node, ctx.src).trim();
        if let Some(sv) =
            resolve_state_var_name(ident, ctx.state_vars, &ctx.local_vars, &ctx.storage_aliases)
        {
            ctx.reads.insert(sv);
        }
        return;
    }

    let mut cur = node.walk();
    for ch in node.children(&mut cur) {
        walk_sol_body(ch, ctx);
    }
}

fn analyze_sol_call(call_node: Node, callee: Node, ctx: &mut SolFnWalkCtx<'_>) {
    let line = call_node.start_position().row + 1;
    let call_storage_args = extract_sol_call_storage_args(call_node, ctx);

    if callee.kind() != "member_expression" {
        if callee.kind() == "identifier" {
            let fn_ident = node_text(callee, ctx.src).trim();
            if !fn_ident.is_empty()
                && !is_solidity_builtin_fn(fn_ident)
                && !is_solidity_builtin_type(fn_ident)
                && !ctx.struct_enum_names.contains(fn_ident)
                && !ctx.all_contract_kinds.contains_key(fn_ident)
            {
                ctx.events.push(SolBodyEvent {
                    line,
                    branch_path: ctx.branch_path.clone(),
                    kind: SolBodyEventKind::InternalCall {
                        kind: SolInternalCallKind::Unqualified,
                        callee_fn: fn_ident.to_string(),
                        args: call_storage_args,
                    },
                });
                return;
            }
        }
        walk_sol_body(callee, ctx);
        return;
    }
    let obj = callee
        .child_by_field_name("object")
        .or_else(|| callee.named_child(0));
    let prop = callee
        .child_by_field_name("property")
        .or_else(|| callee.named_child(1));
    let (Some(obj), Some(prop)) = (obj, prop) else {
        return;
    };
    // Walk receiver object for storage reads (e.g. `vault.deposit(...)` reads `vault`)
    walk_sol_body(obj, ctx);

    let method = node_text(prop, ctx.src).trim().to_string();
    if method.is_empty() {
        return;
    }
    let expr = truncate_expr(node_text(call_node, ctx.src), 96);

    // Array storage mutation: `arr.push(...)` / `arr.pop()`
    if matches!(method.as_str(), "push" | "pop") {
        if let Some(root_id) = extract_root_ident(obj, ctx.src) {
            if let Some(sv) = resolve_state_var_name(
                &root_id,
                ctx.state_vars,
                &ctx.local_vars,
                &ctx.storage_aliases,
            ) {
                ctx.writes.insert(sv.clone());
                ctx.events.push(SolBodyEvent {
                    line,
                    branch_path: ctx.branch_path.clone(),
                    kind: SolBodyEventKind::StateWrite { var: sv },
                });
            } else if let Some(param_idx) =
                resolve_storage_param_idx(&root_id, &ctx.storage_params, &ctx.param_storage_aliases)
            {
                ctx.events.push(SolBodyEvent {
                    line,
                    branch_path: ctx.branch_path.clone(),
                    kind: SolBodyEventKind::StorageParamWrite { param_idx },
                });
            }
        }
        return;
    }

    // 1. Low-level calls: `.call`, `.delegatecall`, `.staticcall`, `.callcode`
    if matches!(
        method.as_str(),
        "call" | "delegatecall" | "staticcall" | "callcode"
    ) {
        let target = resolve_sol_receiver_type(obj, ctx).unwrap_or_else(|| "<low_level>".into());
        let resolved_impls = ctx
            .interface_impls
            .get(&target)
            .cloned()
            .unwrap_or_default();
        ctx.cross_calls.push(CrossCallEdge {
            from_contract: ctx.contract_name.to_string(),
            from_fn: ctx.fn_name.to_string(),
            from_file: ctx.file.to_string(),
            line,
            call_kind: "low_level_call".to_string(),
            target_contract: target,
            target_fn: method.clone(),
            resolved_impls,
            expr: expr.clone(),
        });
        if method != "staticcall" {
            ctx.events.push(SolBodyEvent {
                line,
                branch_path: ctx.branch_path.clone(),
                kind: SolBodyEventKind::Interaction { expr },
            });
        }
        return;
    }

    let obj_unwrapped = unwrap_sol_callee(obj);
    let obj_txt = node_text(obj_unwrapped, ctx.src).trim();

    // 2. `super.fn(...)`
    if obj_txt == "super" {
        let target = ctx
            .direct_bases
            .first()
            .cloned()
            .unwrap_or_else(|| "super".to_string());
        let resolved = ctx.direct_bases.to_vec();
        ctx.cross_calls.push(CrossCallEdge {
            from_contract: ctx.contract_name.to_string(),
            from_fn: ctx.fn_name.to_string(),
            from_file: ctx.file.to_string(),
            line,
            call_kind: "super_call".to_string(),
            target_contract: target,
            target_fn: method.clone(),
            resolved_impls: resolved,
            expr,
        });
        ctx.events.push(SolBodyEvent {
            line,
            branch_path: ctx.branch_path.clone(),
            kind: SolBodyEventKind::InternalCall {
                kind: SolInternalCallKind::Super,
                callee_fn: method,
                args: call_storage_args,
            },
        });
        return;
    }

    // 3. `Base.fn(...)` inheritance call
    if obj_unwrapped.kind() == "identifier" && ctx.bases.contains(obj_txt) {
        ctx.cross_calls.push(CrossCallEdge {
            from_contract: ctx.contract_name.to_string(),
            from_fn: ctx.fn_name.to_string(),
            from_file: ctx.file.to_string(),
            line,
            call_kind: "base_call".to_string(),
            target_contract: obj_txt.to_string(),
            target_fn: method.clone(),
            resolved_impls: Vec::new(),
            expr,
        });
        ctx.events.push(SolBodyEvent {
            line,
            branch_path: ctx.branch_path.clone(),
            kind: SolBodyEventKind::InternalCall {
                kind: SolInternalCallKind::ExplicitBase(obj_txt.to_string()),
                callee_fn: method,
                args: call_storage_args,
            },
        });
        return;
    }

    // 4. `Library.fn(...)` known library call
    if obj_unwrapped.kind() == "identifier"
        && ctx
            .all_contract_kinds
            .get(obj_txt)
            .map(|k| k == "library")
            .unwrap_or(false)
    {
        ctx.cross_calls.push(CrossCallEdge {
            from_contract: ctx.contract_name.to_string(),
            from_fn: ctx.fn_name.to_string(),
            from_file: ctx.file.to_string(),
            line,
            call_kind: "library_call".to_string(),
            target_contract: obj_txt.to_string(),
            target_fn: method.clone(),
            resolved_impls: Vec::new(),
            expr: expr.clone(),
        });
        if is_external_transfer_method(&method) {
            ctx.events.push(SolBodyEvent {
                line,
                branch_path: ctx.branch_path.clone(),
                kind: SolBodyEventKind::Interaction { expr },
            });
        } else {
            ctx.events.push(SolBodyEvent {
                line,
                branch_path: ctx.branch_path.clone(),
                kind: SolBodyEventKind::InternalCall {
                    kind: SolInternalCallKind::Library(obj_txt.to_string()),
                    callee_fn: method,
                    args: call_storage_args,
                },
            });
        }
        return;
    }

    // 5. Explicit interface cast `IFoo(addr).bar(...)` (or `payable(addr).transfer(...)`)
    if matches!(
        obj_unwrapped.kind(),
        "call_expression" | "type_cast_expression"
    ) {
        let cast_fn_opt = obj_unwrapped
            .child_by_field_name("function")
            .or_else(|| obj_unwrapped.child_by_field_name("type"))
            .or_else(|| obj_unwrapped.named_child(0));
        if let Some(cast_fn) = cast_fn_opt {
            let cast_fn = unwrap_sol_expr(cast_fn);
            let cast_name = node_text(cast_fn, ctx.src)
                .trim()
                .rsplit('.')
                .next()
                .unwrap_or("")
                .trim();
            if cast_name == "payable" && matches!(method.as_str(), "transfer" | "send") {
                ctx.cross_calls.push(CrossCallEdge {
                    from_contract: ctx.contract_name.to_string(),
                    from_fn: ctx.fn_name.to_string(),
                    from_file: ctx.file.to_string(),
                    line,
                    call_kind: "low_level_call".to_string(),
                    target_contract: "address".to_string(),
                    target_fn: method,
                    resolved_impls: Vec::new(),
                    expr: expr.clone(),
                });
                ctx.events.push(SolBodyEvent {
                    line,
                    branch_path: ctx.branch_path.clone(),
                    kind: SolBodyEventKind::Interaction { expr },
                });
                return;
            }
            let is_known_type = ctx.all_contract_kinds.contains_key(cast_name);
            let looks_like_contract = !cast_name.is_empty()
                && !is_solidity_builtin_type(cast_name)
                && !ctx.struct_enum_names.contains(cast_name)
                && cast_name
                    .chars()
                    .next()
                    .map(|c| c.is_ascii_uppercase())
                    .unwrap_or(false);
            if is_known_type || looks_like_contract {
                let resolved_impls = ctx
                    .interface_impls
                    .get(cast_name)
                    .cloned()
                    .unwrap_or_default();
                let is_lib = ctx
                    .all_contract_kinds
                    .get(cast_name)
                    .map(|k| k == "library")
                    .unwrap_or(false);
                ctx.cross_calls.push(CrossCallEdge {
                    from_contract: ctx.contract_name.to_string(),
                    from_fn: ctx.fn_name.to_string(),
                    from_file: ctx.file.to_string(),
                    line,
                    call_kind: if is_lib {
                        "library_call".to_string()
                    } else {
                        "interface_cast".to_string()
                    },
                    target_contract: cast_name.to_string(),
                    target_fn: method.clone(),
                    resolved_impls,
                    expr: expr.clone(),
                });
                if is_lib {
                    if is_external_transfer_method(&method) {
                        ctx.events.push(SolBodyEvent {
                            line,
                            branch_path: ctx.branch_path.clone(),
                            kind: SolBodyEventKind::Interaction { expr },
                        });
                    } else {
                        ctx.events.push(SolBodyEvent {
                            line,
                            branch_path: ctx.branch_path.clone(),
                            kind: SolBodyEventKind::InternalCall {
                                kind: SolInternalCallKind::Library(cast_name.to_string()),
                                callee_fn: method,
                                args: call_storage_args,
                            },
                        });
                    }
                } else if !is_sol_external_call_readonly(
                    cast_name,
                    &method,
                    ctx.all_contract_kinds,
                    ctx.ro_methods,
                ) {
                    ctx.events.push(SolBodyEvent {
                        line,
                        branch_path: ctx.branch_path.clone(),
                        kind: SolBodyEventKind::Interaction { expr },
                    });
                }
                return;
            }
        }
    }

    // 6. `this.fn(...)` external self-call
    if obj_txt == "this" {
        let is_ro = is_sol_external_call_readonly(
            ctx.contract_name,
            &method,
            ctx.all_contract_kinds,
            ctx.ro_methods,
        );
        ctx.cross_calls.push(CrossCallEdge {
            from_contract: ctx.contract_name.to_string(),
            from_fn: ctx.fn_name.to_string(),
            from_file: ctx.file.to_string(),
            line,
            call_kind: "state_var_call".to_string(),
            target_contract: ctx.contract_name.to_string(),
            target_fn: method,
            resolved_impls: Vec::new(),
            expr: expr.clone(),
        });
        if !is_ro {
            ctx.events.push(SolBodyEvent {
                line,
                branch_path: ctx.branch_path.clone(),
                kind: SolBodyEventKind::Interaction { expr },
            });
        }
        return;
    }

    // 7. Typed state variable / parameter / local external call (`vault.deposit(...)`)
    if let Some(target_ty) = resolve_sol_receiver_type(obj_unwrapped, ctx) {
        let raw_recv_opt = resolve_sol_receiver_raw_type(obj_unwrapped, ctx);
        let is_lib_qualified_udt = raw_recv_opt
            .as_deref()
            .map(normalize_sol_using_type)
            .and_then(|nt| {
                nt.split_once('.').map(|(pfx, _)| {
                    ctx.all_contract_kinds
                        .get(pfx)
                        .is_some_and(|k| k == "library")
                })
            })
            .unwrap_or(false);
        let is_storage_ref = obj_unwrapped.kind() == "identifier" && {
            let nm = node_text(obj_unwrapped, ctx.src).trim();
            ctx.storage_params.contains_key(nm)
                || ctx.storage_aliases.contains_key(nm)
                || ctx.param_storage_aliases.contains_key(nm)
        };
        if !is_lib_qualified_udt
            && !is_storage_ref
            && !ctx.struct_enum_names.contains(&target_ty)
            && !is_solidity_builtin_type(&target_ty)
        {
            let is_known_lib = ctx
                .all_contract_kinds
                .get(&target_ty)
                .map(|k| k == "library")
                .unwrap_or(false);
            let resolved_impls = ctx
                .interface_impls
                .get(&target_ty)
                .cloned()
                .unwrap_or_default();
            ctx.cross_calls.push(CrossCallEdge {
                from_contract: ctx.contract_name.to_string(),
                from_fn: ctx.fn_name.to_string(),
                from_file: ctx.file.to_string(),
                line,
                call_kind: if is_known_lib {
                    "library_call".to_string()
                } else {
                    "state_var_call".to_string()
                },
                target_contract: target_ty.clone(),
                target_fn: method.clone(),
                resolved_impls,
                expr: expr.clone(),
            });
            if is_known_lib {
                if is_external_transfer_method(&method) {
                    ctx.events.push(SolBodyEvent {
                        line,
                        branch_path: ctx.branch_path.clone(),
                        kind: SolBodyEventKind::Interaction { expr },
                    });
                } else {
                    let mut lib_args = Vec::with_capacity(call_storage_args.len() + 1);
                    lib_args.push(classify_sol_storage_arg(obj, ctx));
                    lib_args.extend(call_storage_args);
                    ctx.events.push(SolBodyEvent {
                        line,
                        branch_path: ctx.branch_path.clone(),
                        kind: SolBodyEventKind::InternalCall {
                            kind: SolInternalCallKind::Library(target_ty),
                            callee_fn: method,
                            args: lib_args,
                        },
                    });
                }
            } else if !is_sol_external_call_readonly(
                &target_ty,
                &method,
                ctx.all_contract_kinds,
                ctx.ro_methods,
            ) {
                ctx.events.push(SolBodyEvent {
                    line,
                    branch_path: ctx.branch_path.clone(),
                    kind: SolBodyEventKind::Interaction { expr },
                });
            }
            return;
        }
    }

    // 8. Known external transfer/send helpers even on untyped/address/SafeERC20 receivers
    if is_external_transfer_method(&method) {
        let recv_using_ty = infer_sol_receiver_using_type(obj_unwrapped, ctx);
        let using_safe_lib = ctx
            .using_libs
            .iter()
            .filter(|b| {
                b.fn_filter.as_deref().map(|f| f == method).unwrap_or(true)
                    && match recv_using_ty.as_deref() {
                        Some(rt) => {
                            sol_using_types_compatible(&b.target_type, rt, b.lib.as_deref(), None)
                        }
                        None => true,
                    }
            })
            .filter_map(|b| b.lib.as_ref())
            .find(|l| {
                let low = l.to_ascii_lowercase();
                low.contains("erc20") || low.contains("address") || low.contains("transfer")
            });
        let target = if matches!(
            method.as_str(),
            "safeTransfer" | "safeTransferFrom" | "sendValue"
        ) {
            using_safe_lib
                .cloned()
                .unwrap_or_else(|| obj_txt.to_string())
        } else {
            obj_txt.to_string()
        };
        let recv_is_address = obj_txt == "msg.sender"
            || obj_txt.contains("payable")
            || recv_using_ty
                .as_deref()
                .is_some_and(|t| t == "address" || t == "address payable");
        let call_kind = if matches!(method.as_str(), "transfer" | "send") && recv_is_address {
            "low_level_call"
        } else if matches!(
            method.as_str(),
            "safeTransfer" | "safeTransferFrom" | "sendValue"
        ) {
            "library_call"
        } else {
            "state_var_call"
        };
        ctx.cross_calls.push(CrossCallEdge {
            from_contract: ctx.contract_name.to_string(),
            from_fn: ctx.fn_name.to_string(),
            from_file: ctx.file.to_string(),
            line,
            call_kind: call_kind.to_string(),
            target_contract: target,
            target_fn: method,
            resolved_impls: Vec::new(),
            expr: expr.clone(),
        });
        ctx.events.push(SolBodyEvent {
            line,
            branch_path: ctx.branch_path.clone(),
            kind: SolBodyEventKind::Interaction { expr },
        });
        return;
    }

    // 9. `using Lib for Type` extension call (`pos.update(...)` or `recipient.safeSendETH(...)`)
    if !ctx.using_libs.is_empty() {
        let receiver_type = infer_sol_receiver_using_type(obj_unwrapped, ctx);
        let has_candidate_binding = ctx.using_libs.iter().any(|b| {
            b.fn_filter.as_deref().map(|f| f == method).unwrap_or(true)
                && match receiver_type.as_deref() {
                    Some(rt) => {
                        sol_using_types_compatible(&b.target_type, rt, b.lib.as_deref(), None)
                    }
                    None => true,
                }
        });
        if has_candidate_binding {
            let mut using_args = Vec::with_capacity(call_storage_args.len() + 1);
            using_args.push(classify_sol_storage_arg(obj, ctx));
            using_args.extend(call_storage_args);
            ctx.events.push(SolBodyEvent {
                line,
                branch_path: ctx.branch_path.clone(),
                kind: SolBodyEventKind::InternalCall {
                    kind: SolInternalCallKind::UsingLibs { receiver_type },
                    callee_fn: method,
                    args: using_args,
                },
            });
        }
    }
}

fn infer_sol_receiver_using_type(obj: Node, ctx: &SolFnWalkCtx<'_>) -> Option<String> {
    let obj = unwrap_sol_callee(obj);
    let raw_txt = node_text(obj, ctx.src).trim();
    match raw_txt {
        "msg.sender" | "tx.origin" => return Some("address".to_string()),
        "block.coinbase" => return Some("address payable".to_string()),
        "msg.value" | "block.timestamp" | "block.number" | "block.chainid" | "block.basefee"
        | "block.gaslimit" | "block.difficulty" | "block.prevrandao" | "tx.gasprice" => {
            return Some("uint256".to_string())
        }
        "msg.data" => return Some("bytes".to_string()),
        "msg.sig" => return Some("bytes4".to_string()),
        "true" | "false" => return Some("bool".to_string()),
        _ => {}
    }
    match obj.kind() {
        "identifier" => {
            resolve_sol_receiver_raw_type(obj, ctx).map(|rt| normalize_sol_using_type(&rt))
        }
        "number_literal" => Some("@int_literal".to_string()),
        "string_literal" | "hex_string_literal" | "unicode_string_literal" => {
            Some("string".to_string())
        }
        "boolean_literal" => Some("bool".to_string()),
        "array_access" | "subscript_expression" => {
            let base = obj
                .child_by_field_name("base")
                .or_else(|| obj.named_child(0))?;
            let base_ty = infer_sol_receiver_using_type(base, ctx)?;
            if base_ty.starts_with("mapping(") {
                extract_sol_mapping_value_type(&base_ty)
            } else if base_ty.ends_with(']') {
                strip_sol_outer_array_dim(&base_ty)
            } else if base_ty == "bytes" {
                Some("bytes1".to_string())
            } else {
                None
            }
        }
        "call_expression" | "type_cast_expression" => {
            let cast_fn = obj
                .child_by_field_name("function")
                .or_else(|| obj.child_by_field_name("type"))
                .or_else(|| obj.named_child(0))?;
            let cast_fn = unwrap_sol_expr(cast_fn);
            let cast_txt = node_text(cast_fn, ctx.src).trim();
            if cast_txt == "payable" {
                return Some("address payable".to_string());
            }
            let norm = normalize_sol_using_type(cast_txt);
            if is_solidity_builtin_type(&norm)
                || ctx.all_contract_kinds.contains_key(&norm)
                || ctx.struct_enum_names.contains(&norm)
            {
                Some(norm)
            } else {
                None
            }
        }
        _ => None,
    }
}

fn resolve_sol_receiver_raw_type(obj: Node, ctx: &SolFnWalkCtx<'_>) -> Option<String> {
    let obj = unwrap_sol_callee(obj);
    if obj.kind() == "identifier" {
        let nm = node_text(obj, ctx.src).trim();
        if let Some(rt) = ctx.local_raw_types.get(nm) {
            return Some(rt.clone());
        }
        if !ctx.local_vars.contains(nm) {
            if let Some(rt) = ctx.state_vars.get(nm) {
                return Some(rt.clone());
            }
        }
    }
    None
}

fn resolve_sol_receiver_type(obj: Node, ctx: &SolFnWalkCtx<'_>) -> Option<String> {
    let obj = unwrap_sol_callee(obj);
    if obj.kind() == "identifier" {
        let nm = node_text(obj, ctx.src).trim();
        if let Some(ty) = ctx.local_var_types.get(nm) {
            return Some(ty.clone());
        }
        if !ctx.local_vars.contains(nm) {
            if let Some(raw_ty) = ctx.state_vars.get(nm) {
                return clean_sol_type_ident(raw_ty);
            }
        }
    }
    None
}

#[derive(Debug, Clone)]
struct SolFnSummary {
    fn_id: usize,
    contract_name: String,
    contract_kind: String,
    fn_name: String,
    file: String,
    visibility: String,
    mutability: String,
    param_count: usize,
    first_param_type: Option<String>,
    has_reentrancy_guard: bool,
    guard_modifiers: Vec<String>,
    using_libs: Vec<SolUsingBinding>,
    events: Vec<SolBodyEvent>,
}

#[derive(Debug, Clone)]
enum ExpandedEventKind {
    Interaction { expr: String },
    StateWrite { var: String },
}

#[derive(Debug, Clone)]
struct ExpandedEvent {
    kind: ExpandedEventKind,
    file: String,
    line: usize,
    branch_path: Vec<((usize, usize), bool)>,
    chain: Vec<String>,
    chain_contracts: Vec<String>,
    frame_instances: Vec<usize>,
    frame_guards: Vec<(bool, Vec<String>)>,
}

fn compute_linearized_hierarchy(
    direct_bases: &HashMap<String, Vec<String>>,
) -> HashMap<String, Vec<String>> {
    fn dfs_fallback(
        cur: &str,
        direct_bases: &HashMap<String, Vec<String>>,
        visited: &mut HashSet<String>,
        order: &mut Vec<String>,
    ) {
        if !visited.insert(cur.to_string()) {
            return;
        }
        order.push(cur.to_string());
        if let Some(bases) = direct_bases.get(cur) {
            for b in bases.iter().rev() {
                dfs_fallback(b, direct_bases, visited, order);
            }
        }
    }

    fn c3_linearize(
        cur: &str,
        direct_bases: &HashMap<String, Vec<String>>,
        memo: &mut HashMap<String, Vec<String>>,
        visiting: &mut HashSet<String>,
    ) -> Option<Vec<String>> {
        if let Some(cached) = memo.get(cur) {
            return Some(cached.clone());
        }
        if !visiting.insert(cur.to_string()) {
            return None; // inheritance cycle
        }
        let mut res = vec![cur.to_string()];
        if let Some(bases) = direct_bases.get(cur) {
            if !bases.is_empty() {
                // Solidity C3 searches most-derived-first: `contract D is A, B` merges [L(B), L(A), [B, A]]
                let rev_bases: Vec<String> = bases.iter().rev().cloned().collect();
                let mut seqs: Vec<Vec<String>> = Vec::with_capacity(rev_bases.len() + 1);
                for b in &rev_bases {
                    let lin = c3_linearize(b, direct_bases, memo, visiting)?;
                    seqs.push(lin);
                }
                seqs.push(rev_bases);

                while seqs.iter().any(|s| !s.is_empty()) {
                    let mut chosen: Option<String> = None;
                    for s in &seqs {
                        if let Some(head) = s.first() {
                            let in_any_tail = seqs.iter().any(|other| {
                                other.len() > 1 && other[1..].iter().any(|x| x == head)
                            });
                            if !in_any_tail {
                                chosen = Some(head.clone());
                                break;
                            }
                        }
                    }
                    let Some(head) = chosen else {
                        visiting.remove(cur);
                        return None;
                    };
                    if !res.contains(&head) {
                        res.push(head.clone());
                    }
                    for s in &mut seqs {
                        if s.first().map(String::as_str) == Some(head.as_str()) {
                            s.remove(0);
                        }
                    }
                }
            }
        }
        visiting.remove(cur);
        memo.insert(cur.to_string(), res.clone());
        Some(res)
    }

    let mut memo: HashMap<String, Vec<String>> = HashMap::new();
    let mut out = HashMap::new();
    for name in direct_bases.keys() {
        let mut visiting = HashSet::new();
        let order =
            c3_linearize(name, direct_bases, &mut memo, &mut visiting).unwrap_or_else(|| {
                let mut order = Vec::new();
                let mut visited = HashSet::new();
                dfs_fallback(name, direct_bases, &mut visited, &mut order);
                order
            });
        out.insert(name.clone(), order);
    }
    out
}

fn pick_best_overload(
    candidates: &[usize],
    fns: &[SolFnSummary],
    arg_count: usize,
    allow_private_in: Option<&str>,
) -> Option<usize> {
    let mut visible_count = 0usize;
    let mut sole_visible = None;
    for &fid in candidates {
        let f = &fns[fid];
        if f.visibility == "private" && allow_private_in != Some(f.contract_name.as_str()) {
            continue;
        }
        if f.param_count == arg_count {
            return Some(fid);
        }
        visible_count += 1;
        sole_visible = Some(fid);
    }
    if visible_count == 1 {
        sole_visible
    } else {
        None
    }
}

#[allow(clippy::too_many_arguments)]
fn resolve_sol_internal_callee(
    self_contract: &str,
    self_using_libs: &[SolUsingBinding],
    caller: &SolFnSummary,
    kind: &SolInternalCallKind,
    callee_fn: &str,
    arg_count: usize,
    fns: &[SolFnSummary],
    fn_index: &HashMap<(String, String), Vec<usize>>,
    free_fn_by_file: &HashMap<(String, String), Vec<usize>>,
    free_fn_global: &HashMap<String, Vec<usize>>,
    linearized: &HashMap<String, Vec<String>>,
) -> Option<usize> {
    match kind {
        SolInternalCallKind::Unqualified => {
            // 1. Private helper in caller's own defining contract takes lexical precedence
            if let Some(cands) =
                fn_index.get(&(caller.contract_name.clone(), callee_fn.to_string()))
            {
                let priv_only: Vec<usize> = cands
                    .iter()
                    .copied()
                    .filter(|&id| fns[id].visibility == "private")
                    .collect();
                if let Some(id) = pick_best_overload(
                    &priv_only,
                    fns,
                    arg_count,
                    Some(caller.contract_name.as_str()),
                ) {
                    return Some(id);
                }
            }
            // 2. Dynamic dispatch across `self_contract`'s linearized inheritance chain
            if let Some(chain) = linearized.get(self_contract) {
                for anc in chain {
                    if let Some(cands) = fn_index.get(&(anc.clone(), callee_fn.to_string())) {
                        if let Some(id) = pick_best_overload(
                            cands,
                            fns,
                            arg_count,
                            Some(caller.contract_name.as_str()),
                        ) {
                            return Some(id);
                        }
                    }
                }
            } else if let Some(cands) =
                fn_index.get(&(self_contract.to_string(), callee_fn.to_string()))
            {
                if let Some(id) =
                    pick_best_overload(cands, fns, arg_count, Some(caller.contract_name.as_str()))
                {
                    return Some(id);
                }
            }
            // 3. Top-level Solidity free helper function (same file first, then workspace)
            if let Some(cands) = free_fn_by_file.get(&(caller.file.clone(), callee_fn.to_string()))
            {
                if let Some(id) = pick_best_overload(cands, fns, arg_count, Some("<free>")) {
                    return Some(id);
                }
            }
            if let Some(cands) = free_fn_global.get(callee_fn) {
                if let Some(id) = pick_best_overload(cands, fns, arg_count, Some("<free>")) {
                    return Some(id);
                }
            }
            None
        }
        SolInternalCallKind::Super => {
            let chain = linearized.get(self_contract)?;
            let pos = chain
                .iter()
                .position(|c| c == &caller.contract_name)
                .unwrap_or(0);
            for anc in chain.iter().skip(pos + 1) {
                if let Some(cands) = fn_index.get(&(anc.clone(), callee_fn.to_string())) {
                    if let Some(id) = pick_best_overload(cands, fns, arg_count, None) {
                        return Some(id);
                    }
                }
            }
            None
        }
        SolInternalCallKind::ExplicitBase(base_name) => {
            if let Some(chain) = linearized.get(base_name.as_str()) {
                for anc in chain {
                    if let Some(cands) = fn_index.get(&(anc.clone(), callee_fn.to_string())) {
                        if let Some(id) = pick_best_overload(
                            cands,
                            fns,
                            arg_count,
                            Some(caller.contract_name.as_str()),
                        ) {
                            return Some(id);
                        }
                    }
                }
            } else if let Some(cands) = fn_index.get(&(base_name.clone(), callee_fn.to_string())) {
                return pick_best_overload(
                    cands,
                    fns,
                    arg_count,
                    Some(caller.contract_name.as_str()),
                );
            }
            None
        }
        SolInternalCallKind::Library(lib_name) => {
            let cands = fn_index.get(&(lib_name.clone(), callee_fn.to_string()))?;
            pick_best_overload(cands, fns, arg_count, Some(lib_name.as_str()))
        }
        SolInternalCallKind::UsingLibs { receiver_type } => {
            for binding in caller.using_libs.iter().chain(self_using_libs.iter()) {
                if let Some(ref only_fn) = binding.fn_filter {
                    if only_fn != callee_fn {
                        continue;
                    }
                }
                if let Some(ref recv_ty) = receiver_type {
                    if !sol_using_types_compatible(
                        &binding.target_type,
                        recv_ty,
                        binding.lib.as_deref(),
                        Some(linearized),
                    ) {
                        continue;
                    }
                }
                if let Some(ref lib) = binding.lib {
                    if let Some(cands) = fn_index.get(&(lib.clone(), callee_fn.to_string())) {
                        let lib_only: Vec<usize> = cands
                            .iter()
                            .copied()
                            .filter(|&id| {
                                if fns[id].contract_kind != "library" {
                                    return false;
                                }
                                if let Some(ref p0_ty) = fns[id].first_param_type {
                                    if binding.target_type != "*"
                                        && !sol_using_types_compatible(
                                            &binding.target_type,
                                            p0_ty,
                                            Some(lib.as_str()),
                                            Some(linearized),
                                        )
                                    {
                                        return false;
                                    }
                                    if let Some(ref recv_ty) = receiver_type {
                                        if !sol_using_types_compatible(
                                            p0_ty,
                                            recv_ty,
                                            Some(lib.as_str()),
                                            Some(linearized),
                                        ) {
                                            return false;
                                        }
                                    }
                                }
                                true
                            })
                            .collect();
                        if let Some(id) =
                            pick_best_overload(&lib_only, fns, arg_count, Some(lib.as_str()))
                        {
                            return Some(id);
                        }
                    }
                } else {
                    // File-level or contract-level `using { freeFn } for Type;`
                    let free_cands = free_fn_by_file
                        .get(&(caller.file.clone(), callee_fn.to_string()))
                        .or_else(|| free_fn_global.get(callee_fn));
                    if let Some(cands) = free_cands {
                        let typed_free: Vec<usize> = cands
                            .iter()
                            .copied()
                            .filter(|&id| {
                                if let Some(ref p0_ty) = fns[id].first_param_type {
                                    if binding.target_type != "*"
                                        && !sol_using_types_compatible(
                                            &binding.target_type,
                                            p0_ty,
                                            None,
                                            Some(linearized),
                                        )
                                    {
                                        return false;
                                    }
                                    if let Some(ref recv_ty) = receiver_type {
                                        if !sol_using_types_compatible(
                                            p0_ty,
                                            recv_ty,
                                            None,
                                            Some(linearized),
                                        ) {
                                            return false;
                                        }
                                    }
                                }
                                true
                            })
                            .collect();
                        if let Some(id) = pick_best_overload(&typed_free, fns, arg_count, None) {
                            return Some(id);
                        }
                    }
                }
            }
            None
        }
    }
}

struct SolExpandCtx<'a> {
    self_contract: &'a str,
    self_using_libs: &'a [SolUsingBinding],
    fns: &'a [SolFnSummary],
    fn_index: &'a HashMap<(String, String), Vec<usize>>,
    free_fn_by_file: &'a HashMap<(String, String), Vec<usize>>,
    free_fn_global: &'a HashMap<String, Vec<usize>>,
    linearized: &'a HashMap<String, Vec<String>>,
    next_instance_id: usize,
    expansion_steps: usize,
    out_events: Vec<ExpandedEvent>,
    visited_callees: HashSet<usize>,
}

#[allow(clippy::too_many_arguments)]
fn expand_sol_fn_recursive(
    ectx: &mut SolExpandCtx<'_>,
    fn_id: usize,
    depth: usize,
    instance_id: usize,
    param_bindings: &[Option<String>],
    branch_prefix: &[((usize, usize), bool)],
    call_stack_ids: &mut Vec<usize>,
    chain: &mut Vec<String>,
    chain_contracts: &mut Vec<String>,
    frame_instances: &mut Vec<usize>,
    frame_guards: &mut Vec<(bool, Vec<String>)>,
) {
    if ectx.out_events.len() >= MAX_EXPANDED_EVENTS || ectx.expansion_steps >= MAX_EXPANSION_STEPS {
        return;
    }
    ectx.expansion_steps += 1;
    let f = &ectx.fns[fn_id];
    for ev in &f.events {
        if ectx.out_events.len() >= MAX_EXPANDED_EVENTS
            || ectx.expansion_steps >= MAX_EXPANSION_STEPS
        {
            break;
        }
        let mut full_branch = Vec::with_capacity(branch_prefix.len() + ev.branch_path.len());
        full_branch.extend_from_slice(branch_prefix);
        for &(local_if, is_else) in &ev.branch_path {
            full_branch.push(((instance_id, local_if), is_else));
        }

        match &ev.kind {
            SolBodyEventKind::Interaction { expr } => {
                ectx.out_events.push(ExpandedEvent {
                    kind: ExpandedEventKind::Interaction { expr: expr.clone() },
                    file: f.file.clone(),
                    line: ev.line,
                    branch_path: full_branch,
                    chain: chain.clone(),
                    chain_contracts: chain_contracts.clone(),
                    frame_instances: frame_instances.clone(),
                    frame_guards: frame_guards.clone(),
                });
            }
            SolBodyEventKind::StateWrite { var } => {
                ectx.out_events.push(ExpandedEvent {
                    kind: ExpandedEventKind::StateWrite { var: var.clone() },
                    file: f.file.clone(),
                    line: ev.line,
                    branch_path: full_branch,
                    chain: chain.clone(),
                    chain_contracts: chain_contracts.clone(),
                    frame_instances: frame_instances.clone(),
                    frame_guards: frame_guards.clone(),
                });
            }
            SolBodyEventKind::StorageParamWrite { param_idx } => {
                if let Some(Some(sv)) = param_bindings.get(*param_idx) {
                    ectx.out_events.push(ExpandedEvent {
                        kind: ExpandedEventKind::StateWrite { var: sv.clone() },
                        file: f.file.clone(),
                        line: ev.line,
                        branch_path: full_branch,
                        chain: chain.clone(),
                        chain_contracts: chain_contracts.clone(),
                        frame_instances: frame_instances.clone(),
                        frame_guards: frame_guards.clone(),
                    });
                }
            }
            SolBodyEventKind::InternalCall {
                kind,
                callee_fn,
                args,
            } => {
                if depth >= MAX_INTERPROC_DEPTH {
                    continue;
                }
                let Some(callee_id) = resolve_sol_internal_callee(
                    ectx.self_contract,
                    ectx.self_using_libs,
                    f,
                    kind,
                    callee_fn,
                    args.len(),
                    ectx.fns,
                    ectx.fn_index,
                    ectx.free_fn_by_file,
                    ectx.free_fn_global,
                    ectx.linearized,
                ) else {
                    continue;
                };
                if call_stack_ids.contains(&callee_id) {
                    continue;
                }
                let callee = &ectx.fns[callee_id];
                ectx.visited_callees.insert(callee_id);
                if matches!(callee.mutability.as_str(), "view" | "pure") || callee.events.is_empty()
                {
                    continue;
                }

                let mut callee_bindings = Vec::with_capacity(args.len());
                for a in args {
                    match a {
                        SolStorageArg::None => callee_bindings.push(None),
                        SolStorageArg::StateVar(sv) => callee_bindings.push(Some(sv.clone())),
                        SolStorageArg::CallerParam(pidx) => {
                            callee_bindings.push(param_bindings.get(*pidx).cloned().flatten());
                        }
                    }
                }

                let child_instance = ectx.next_instance_id;
                ectx.next_instance_id += 1;
                let hop_label = if callee.contract_name == ectx.self_contract
                    || callee.contract_name == "<free>"
                {
                    callee.fn_name.clone()
                } else {
                    format!("{}.{}", callee.contract_name, callee.fn_name)
                };

                call_stack_ids.push(callee_id);
                chain.push(hop_label);
                chain_contracts.push(callee.contract_name.clone());
                frame_instances.push(child_instance);
                frame_guards.push((callee.has_reentrancy_guard, callee.guard_modifiers.clone()));

                expand_sol_fn_recursive(
                    ectx,
                    callee_id,
                    depth + 1,
                    child_instance,
                    &callee_bindings,
                    &full_branch,
                    call_stack_ids,
                    chain,
                    chain_contracts,
                    frame_instances,
                    frame_guards,
                );

                frame_guards.pop();
                frame_instances.pop();
                chain_contracts.pop();
                chain.pop();
                call_stack_ids.pop();
            }
        }
    }
}

fn active_common_guards(a: &ExpandedEvent, b: &ExpandedEvent) -> (bool, Vec<String>) {
    let mut guarded = false;
    let mut mods = Vec::new();
    let common_len = a
        .frame_instances
        .iter()
        .zip(b.frame_instances.iter())
        .take_while(|(ia, ib)| ia == ib)
        .count();
    for k in 0..common_len {
        if let Some((fg, fm)) = a.frame_guards.get(k) {
            if *fg {
                guarded = true;
                for m in fm {
                    if !mods.contains(m) {
                        mods.push(m.clone());
                    }
                }
            }
        }
    }
    (guarded, mods)
}

fn extract_cei_from_expanded(
    report_contract: &str,
    entry_fn_name: &str,
    entry_file: &str,
    ecosystem: &str,
    events: &[ExpandedEvent],
) -> Vec<(CeiHazard, Vec<String>)> {
    if events.is_empty() {
        return Vec::new();
    }
    // Preserve first-encounter order per `state_var`, upgrading guarded -> unguarded if a later unguarded path writes the same `state_var`
    let mut ordered_vars: Vec<String> = Vec::new();
    let mut per_var: HashMap<String, (CeiHazard, Vec<String>)> = HashMap::new();

    for (wi, wev) in events.iter().enumerate() {
        let ExpandedEventKind::StateWrite { var } = &wev.kind else {
            continue;
        };
        if let Some((existing, _)) = per_var.get(var) {
            if !existing.has_reentrancy_guard {
                continue;
            }
        }

        // Prefer an unguarded preceding non-mutually-exclusive interaction if one exists, else first preceding interaction
        let mut chosen_int: Option<(&ExpandedEvent, bool, Vec<String>)> = None;
        for iev in &events[..wi] {
            if !matches!(iev.kind, ExpandedEventKind::Interaction { .. }) {
                continue;
            }
            if branches_mutually_exclusive(&iev.branch_path, &wev.branch_path) {
                continue;
            }
            let (is_guarded, gmods) = active_common_guards(iev, wev);
            if !is_guarded {
                chosen_int = Some((iev, false, gmods));
                break;
            }
            if chosen_int.is_none() {
                chosen_int = Some((iev, true, gmods));
            }
        }

        let Some((iev, is_guarded, guard_modifiers)) = chosen_int else {
            continue;
        };
        let ExpandedEventKind::Interaction { expr } = &iev.kind else {
            continue;
        };

        if let Some((existing, _)) = per_var.get(var) {
            if existing.has_reentrancy_guard && is_guarded {
                continue;
            }
        }

        let inter_procedural = iev.chain.len() > 1 || wev.chain.len() > 1;
        let int_chain_str = iev.chain.join(" -> ");
        let wr_chain_str = wev.chain.join(" -> ");
        let witness_path = format!(
            "{} [ext-call @ {}:L{}] ; {} [state-write {} @ {}:L{}]",
            int_chain_str, iev.file, iev.line, wr_chain_str, var, wev.file, wev.line
        );

        let mut involved_contracts = iev.chain_contracts.clone();
        for c in &wev.chain_contracts {
            if !involved_contracts.contains(c) {
                involved_contracts.push(c.clone());
            }
        }

        let hazard = CeiHazard {
            contract: report_contract.to_string(),
            fn_name: entry_fn_name.to_string(),
            file: entry_file.to_string(),
            interaction_file: iev.file.clone(),
            interaction_line: iev.line,
            interaction_expr: expr.clone(),
            state_write_file: wev.file.clone(),
            state_write_line: wev.line,
            state_var: var.clone(),
            has_reentrancy_guard: is_guarded,
            reentrancy_guarded: is_guarded,
            guard_modifiers,
            inter_procedural,
            interaction_chain: iev.chain.clone(),
            state_write_chain: wev.chain.clone(),
            witness_path,
            severity: if is_guarded {
                "guarded".to_string()
            } else {
                "high".to_string()
            },
            ecosystem: ecosystem.to_string(),
        };

        if !per_var.contains_key(var) {
            ordered_vars.push(var.clone());
        }
        per_var.insert(var.clone(), (hazard, involved_contracts));
    }

    ordered_vars
        .into_iter()
        .filter_map(|v| per_var.remove(&v))
        .collect()
}

fn analyze_solidity_pass2(
    sol_contracts: &mut [SolParsedContract],
    sol_free_fns: &[SolFreeFnSource],
    all_contract_kinds: &HashMap<String, String>,
    direct_bases: &HashMap<String, Vec<String>>,
    transitive_bases: &HashMap<String, HashSet<String>>,
    interface_impls: &BTreeMap<String, Vec<String>>,
) -> (Vec<CrossCallEdge>, Vec<CeiHazard>, Vec<CallbackEntry>) {
    // Build effective state vars (own + inherited), readonly method signatures & custom mutex modifiers
    let mut own_sv_map: HashMap<String, Vec<(String, String)>> = HashMap::new();
    let mut own_mutex_mods: HashMap<String, HashSet<String>> = HashMap::new();
    let mut ro_methods: HashMap<(String, String), bool> = HashMap::new();
    let mut contract_using_libs: HashMap<String, Vec<SolUsingBinding>> = HashMap::new();
    let mut contract_files: HashMap<String, String> = HashMap::new();
    let mut all_struct_enums: HashSet<String> = HashSet::new();

    for sc in sol_contracts.iter() {
        contract_using_libs.insert(sc.node.name.clone(), sc.using_libs.clone());
        contract_files.insert(sc.node.name.clone(), sc.node.file.clone());
        for se in &sc.struct_enum_names {
            all_struct_enums.insert(se.clone());
            all_struct_enums.insert(format!("{}.{se}", sc.node.name));
        }
        let entry = own_sv_map.entry(sc.node.name.clone()).or_default();
        for sv in &sc.node.state_vars {
            entry.push((sv.name.clone(), sv.var_type.clone()));
        }
        if !sc.mutex_modifiers.is_empty() {
            own_mutex_mods
                .entry(sc.node.name.clone())
                .or_default()
                .extend(sc.mutex_modifiers.iter().cloned());
        }
        for (fname, is_ro) in &sc.fn_ro_sigs {
            let key = (sc.node.name.clone(), fname.clone());
            ro_methods
                .entry(key)
                .and_modify(|prev| *prev = *prev && *is_ro)
                .or_insert(*is_ro);
        }
    }

    // Propagate interface/base readonly declarations down inheritance if not overridden as non-ro
    for sc in sol_contracts.iter() {
        if let Some(bases) = transitive_bases.get(&sc.node.name) {
            for b in bases {
                let inherited_ro: Vec<(String, bool)> = ro_methods
                    .iter()
                    .filter(|((c, _), _)| c == b)
                    .map(|((_, f), &ro)| (f.clone(), ro))
                    .collect();
                for (f, ro) in inherited_ro {
                    ro_methods.entry((sc.node.name.clone(), f)).or_insert(ro);
                }
            }
        }
    }

    let mut all_calls = Vec::new();
    let mut all_cei = Vec::new();
    let mut all_callbacks = Vec::new();

    let mut parser = Parser::new();
    if parser
        .set_language(&tree_sitter_solidity::LANGUAGE.into())
        .is_err()
    {
        return (all_calls, all_cei, all_callbacks);
    }

    let mut parsed_tree_cache: HashMap<String, tree_sitter::Tree> = HashMap::new();
    let mut fn_summaries: Vec<SolFnSummary> = Vec::new();
    let mut fn_index: HashMap<(String, String), Vec<usize>> = HashMap::new();
    let mut free_fn_by_file: HashMap<(String, String), Vec<usize>> = HashMap::new();
    let mut free_fn_global: HashMap<String, Vec<usize>> = HashMap::new();
    let empty_set: HashSet<String> = HashSet::new();
    let empty_map: HashMap<String, String> = HashMap::new();

    // Parse top-level free helper functions
    for ff in sol_free_fns {
        if !parsed_tree_cache.contains_key(&ff.file) {
            if let Some(t) = parser.parse(ff.raw_src.as_ref(), None) {
                parsed_tree_cache.insert(ff.file.clone(), t);
            }
        }
        let Some(tree) = parsed_tree_cache.get(&ff.file) else {
            continue;
        };
        let src = ff.raw_src.as_bytes();
        let root = tree.root_node();
        let fn_node = {
            let mut rcur = root.walk();
            let found = root
                .children(&mut rcur)
                .find(|c| (c.start_byte(), c.end_byte()) == ff.byte_range);
            found
        };
        let Some(member) = fn_node else {
            continue;
        };
        let fn_name = member
            .child_by_field_name("name")
            .map(|n| node_text(n, src).trim().to_string())
            .unwrap_or_default();
        if fn_name.is_empty() {
            continue;
        }
        let mut mutability = String::new();
        let mut local_vars = HashSet::new();
        let mut local_var_types = HashMap::new();
        let mut local_raw_types = HashMap::new();
        let mut storage_params = HashMap::new();
        let mut param_count = 0usize;
        let mut first_param_type: Option<String> = None;
        let mut fn_body: Option<Node> = None;

        let mut fcur = member.walk();
        for sub in member.children(&mut fcur) {
            match sub.kind() {
                "state_mutability" => mutability = node_text(sub, src).trim().to_string(),
                "parameter" => {
                    let pidx = param_count;
                    param_count += 1;
                    let is_storage = node_text(sub, src)
                        .split_whitespace()
                        .any(|t| t == "storage");
                    let pname = sub
                        .child_by_field_name("name")
                        .map(|n| node_text(n, src).trim().to_string())
                        .unwrap_or_default();
                    let raw_ty = sub.child_by_field_name("type").map(|n| {
                        node_text(n, src)
                            .split_whitespace()
                            .collect::<Vec<_>>()
                            .join(" ")
                    });
                    if pidx == 0 {
                        first_param_type = raw_ty
                            .as_deref()
                            .map(normalize_sol_using_type)
                            .filter(|s| !s.is_empty());
                    }
                    let ptype = raw_ty.as_deref().and_then(clean_sol_type_ident);
                    if !pname.is_empty() {
                        if is_storage {
                            storage_params.insert(pname.clone(), pidx);
                        }
                        local_vars.insert(pname.clone());
                        if let Some(rt) = raw_ty {
                            local_raw_types.insert(pname.clone(), rt);
                        }
                        if let Some(pt) = ptype {
                            local_var_types.insert(pname, pt);
                        }
                    }
                }
                "function_body" => fn_body = Some(sub),
                _ => {
                    let txt = node_text(sub, src).trim();
                    if matches!(txt, "view" | "pure" | "payable") && mutability.is_empty() {
                        mutability = txt.to_string();
                    }
                }
            }
        }
        let Some(fb) = fn_body else {
            continue;
        };
        if mutability.is_empty() {
            mutability = "nonpayable".to_string();
        }
        let mut wctx = SolFnWalkCtx {
            src,
            contract_name: "<free>",
            fn_name: &fn_name,
            file: &ff.file,
            bases: &empty_set,
            direct_bases: &[],
            all_contract_kinds,
            ro_methods: &ro_methods,
            interface_impls,
            using_libs: &[],
            struct_enum_names: &empty_set,
            state_vars: &empty_map,
            storage_params,
            param_storage_aliases: HashMap::new(),
            local_vars,
            local_var_types,
            local_raw_types,
            storage_aliases: HashMap::new(),
            reads: BTreeSet::new(),
            writes: BTreeSet::new(),
            cross_calls: Vec::new(),
            events: Vec::new(),
            branch_path: Vec::new(),
        };
        walk_sol_body(fb, &mut wctx);
        all_calls.extend(wctx.cross_calls);
        let fid = fn_summaries.len();
        fn_summaries.push(SolFnSummary {
            fn_id: fid,
            contract_name: "<free>".to_string(),
            contract_kind: "free".to_string(),
            fn_name: fn_name.clone(),
            file: ff.file.clone(),
            visibility: "internal".to_string(),
            mutability,
            param_count,
            first_param_type,
            has_reentrancy_guard: false,
            guard_modifiers: Vec::new(),
            using_libs: Vec::new(),
            events: wctx.events,
        });
        free_fn_by_file
            .entry((ff.file.clone(), fn_name.clone()))
            .or_default()
            .push(fid);
        free_fn_global.entry(fn_name).or_default().push(fid);
    }

    for sc in sol_contracts.iter_mut() {
        if !parsed_tree_cache.contains_key(&sc.node.file) {
            if let Some(t) = parser.parse(sc.raw_src.as_ref(), None) {
                parsed_tree_cache.insert(sc.node.file.clone(), t);
            }
        }
        let Some(tree) = parsed_tree_cache.get(&sc.node.file) else {
            continue;
        };
        let src = sc.raw_src.as_bytes();
        let bases = transitive_bases
            .get(&sc.node.name)
            .cloned()
            .unwrap_or_default();

        let mut eff_sv: HashMap<String, String> = HashMap::new();
        let mut eff_mutex_mods: HashSet<String> = sc.mutex_modifiers.clone();
        for b in &bases {
            if let Some(list) = own_sv_map.get(b) {
                for (n, t) in list {
                    eff_sv.insert(n.clone(), t.clone());
                }
            }
            if let Some(mm) = own_mutex_mods.get(b) {
                eff_mutex_mods.extend(mm.iter().cloned());
            }
        }
        for sv in &sc.node.state_vars {
            eff_sv.insert(sv.name.clone(), sv.var_type.clone());
        }

        // Locate the matching contract AST node by byte range (fallback to name match)
        let root = tree.root_node();
        let contract_node = {
            let mut rcur = root.walk();
            let by_range = root
                .children(&mut rcur)
                .find(|c| (c.start_byte(), c.end_byte()) == sc.byte_range);
            by_range
        }
        .or_else(|| {
            let mut rcur = root.walk();
            let by_name = root.children(&mut rcur).find(|c| {
                matches!(
                    c.kind(),
                    "contract_declaration"
                        | "abstract_contract_declaration"
                        | "interface_declaration"
                        | "library_declaration"
                ) && c
                    .child_by_field_name("name")
                    .map(|n| node_text(n, src).trim() == sc.node.name)
                    .unwrap_or(false)
            });
            by_name
        });
        let Some(cnode) = contract_node else {
            continue;
        };
        let Some(body) = cnode.child_by_field_name("body") else {
            continue;
        };

        let mut bcur = body.walk();
        for member in body.children(&mut bcur) {
            let mkind = member.kind();
            if !matches!(
                mkind,
                "function_definition" | "constructor_definition" | "fallback_receive_definition"
            ) {
                continue;
            }
            let fn_name = match mkind {
                "constructor_definition" => "constructor".to_string(),
                "fallback_receive_definition" => {
                    let mut fc = member.walk();
                    let is_recv = member
                        .children(&mut fc)
                        .take_while(|c| c.kind() != "(" && c.kind() != "parameter")
                        .any(|c| c.kind() == "receive" || node_text(c, src) == "receive");
                    if is_recv { "receive" } else { "fallback" }.to_string()
                }
                _ => member
                    .child_by_field_name("name")
                    .map(|n| node_text(n, src).trim().to_string())
                    .unwrap_or_default(),
            };
            if fn_name.is_empty() {
                continue;
            }

            let mut visibility = String::new();
            let mut mutability = String::new();
            let mut modifiers = Vec::new();
            let mut local_vars = HashSet::new();
            let mut local_var_types = HashMap::new();
            let mut local_raw_types = HashMap::new();
            let mut storage_params = HashMap::new();
            let mut param_count = 0usize;
            let mut first_param_type: Option<String> = None;
            let mut fn_body: Option<Node> = None;

            let mut fcur = member.walk();
            for sub in member.children(&mut fcur) {
                match sub.kind() {
                    "visibility" => visibility = node_text(sub, src).trim().to_string(),
                    "state_mutability" => mutability = node_text(sub, src).trim().to_string(),
                    "modifier_invocation" => {
                        let mname = node_text(sub, src)
                            .split('(')
                            .next()
                            .unwrap_or("")
                            .trim()
                            .to_string();
                        if !mname.is_empty() {
                            modifiers.push(mname);
                        }
                    }
                    "parameter" => {
                        let pidx = param_count;
                        param_count += 1;
                        let is_storage = node_text(sub, src)
                            .split_whitespace()
                            .any(|t| t == "storage");
                        let pname = sub
                            .child_by_field_name("name")
                            .map(|n| node_text(n, src).trim().to_string())
                            .unwrap_or_default();
                        let raw_ty = sub.child_by_field_name("type").map(|n| {
                            node_text(n, src)
                                .split_whitespace()
                                .collect::<Vec<_>>()
                                .join(" ")
                        });
                        if pidx == 0 {
                            first_param_type = raw_ty
                                .as_deref()
                                .map(normalize_sol_using_type)
                                .filter(|s| !s.is_empty());
                        }
                        let ptype = raw_ty.as_deref().and_then(clean_sol_type_ident);
                        if !pname.is_empty() {
                            if is_storage {
                                storage_params.insert(pname.clone(), pidx);
                            }
                            local_vars.insert(pname.clone());
                            if let Some(rt) = raw_ty {
                                local_raw_types.insert(pname.clone(), rt);
                            }
                            if let Some(pt) = ptype {
                                local_var_types.insert(pname, pt);
                            }
                        }
                    }
                    "function_body" => fn_body = Some(sub),
                    _ => {
                        let txt = node_text(sub, src).trim();
                        if matches!(txt, "view" | "pure" | "payable") && mutability.is_empty() {
                            mutability = txt.to_string();
                        }
                        if matches!(txt, "external" | "public" | "internal" | "private")
                            && visibility.is_empty()
                        {
                            visibility = txt.to_string();
                        }
                    }
                }
            }

            if mutability.is_empty() {
                mutability = "nonpayable".to_string();
            }
            let guard_modifiers: Vec<String> = modifiers
                .iter()
                .filter(|m| {
                    let short = m.rsplit('.').next().unwrap_or(m.as_str()).trim();
                    is_reentrancy_modifier(m) || eff_mutex_mods.contains(short)
                })
                .cloned()
                .collect();
            let has_reentrancy_guard = !guard_modifiers.is_empty();

            let mut wctx = SolFnWalkCtx {
                src,
                contract_name: &sc.node.name,
                fn_name: &fn_name,
                file: &sc.node.file,
                bases: &bases,
                direct_bases: &sc.node.bases,
                all_contract_kinds,
                ro_methods: &ro_methods,
                interface_impls,
                using_libs: &sc.using_libs,
                struct_enum_names: &all_struct_enums,
                state_vars: &eff_sv,
                storage_params,
                param_storage_aliases: HashMap::new(),
                local_vars,
                local_var_types,
                local_raw_types,
                storage_aliases: HashMap::new(),
                reads: BTreeSet::new(),
                writes: BTreeSet::new(),
                cross_calls: Vec::new(),
                events: Vec::new(),
                branch_path: Vec::new(),
            };

            if let Some(fb) = fn_body {
                walk_sol_body(fb, &mut wctx);
            }

            // Record callback / hook entrypoints (concrete/abstract contracts, not pure interface declarations)
            if sc.node.kind != "interface" {
                if let Some(cb_kind) = is_callback_name(&fn_name) {
                    all_callbacks.push(CallbackEntry {
                        contract: sc.node.name.clone(),
                        fn_name: fn_name.clone(),
                        kind: cb_kind.to_string(),
                        file: sc.node.file.clone(),
                        line: member.start_position().row + 1,
                        has_reentrancy_guard,
                    });
                }
            }

            if fn_body.is_some() {
                let fid = fn_summaries.len();
                fn_summaries.push(SolFnSummary {
                    fn_id: fid,
                    contract_name: sc.node.name.clone(),
                    contract_kind: sc.node.kind.clone(),
                    fn_name: fn_name.clone(),
                    file: sc.node.file.clone(),
                    visibility: visibility.clone(),
                    mutability: mutability.clone(),
                    param_count,
                    first_param_type,
                    has_reentrancy_guard,
                    guard_modifiers,
                    using_libs: sc.using_libs.clone(),
                    events: wctx.events,
                });
                fn_index
                    .entry((sc.node.name.clone(), fn_name.clone()))
                    .or_default()
                    .push(fid);
            }

            all_calls.extend(wctx.cross_calls);
            let storage_reads: Vec<String> = wctx.reads.into_iter().collect();
            let storage_writes: Vec<String> = wctx.writes.into_iter().collect();
            sc.node.functions.push(ContractFnInfo {
                name: fn_name,
                line: member.start_position().row + 1,
                end_line: member.end_position().row + 1,
                visibility,
                mutability,
                modifiers,
                has_reentrancy_guard,
                storage_reads,
                storage_writes,
            });
        }
    }

    // Inter-procedural bounded (`max_depth = 4`, cycle-safe) CEI analysis across Solidity contracts
    let linearized = compute_linearized_hierarchy(direct_bases);
    let mut visited_by_entrypoints: HashSet<usize> = HashSet::new();
    let mut emitted_keys: HashSet<(String, String, String)> = HashSet::new();

    // Pass A: Direct external/public/receive/fallback entrypoints on their defining contract
    for f in &fn_summaries {
        if matches!(f.contract_kind.as_str(), "interface" | "library" | "free")
            || f.fn_name == "constructor"
            || matches!(f.mutability.as_str(), "view" | "pure")
        {
            continue;
        }
        let is_ext_entry = matches!(f.visibility.as_str(), "external" | "public" | "");
        if !is_ext_entry {
            continue;
        }
        let self_libs = contract_using_libs
            .get(&f.contract_name)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let mut ectx = SolExpandCtx {
            self_contract: &f.contract_name,
            self_using_libs: self_libs,
            fns: &fn_summaries,
            fn_index: &fn_index,
            free_fn_by_file: &free_fn_by_file,
            free_fn_global: &free_fn_global,
            linearized: &linearized,
            next_instance_id: 1,
            expansion_steps: 0,
            out_events: Vec::new(),
            visited_callees: HashSet::new(),
        };
        let mut stack = vec![f.fn_id];
        let mut chain = vec![f.fn_name.clone()];
        let mut chain_contracts = vec![f.contract_name.clone()];
        let mut frame_instances = vec![0usize];
        let mut frame_guards = vec![(f.has_reentrancy_guard, f.guard_modifiers.clone())];
        let empty_bindings = vec![None; f.param_count];

        expand_sol_fn_recursive(
            &mut ectx,
            f.fn_id,
            0,
            0,
            &empty_bindings,
            &[],
            &mut stack,
            &mut chain,
            &mut chain_contracts,
            &mut frame_instances,
            &mut frame_guards,
        );
        visited_by_entrypoints.extend(ectx.visited_callees);

        for (h, _) in extract_cei_from_expanded(
            &f.contract_name,
            &f.fn_name,
            &f.file,
            "solidity",
            &ectx.out_events,
        ) {
            emitted_keys.insert((h.contract.clone(), h.fn_name.clone(), h.state_var.clone()));
            all_cei.push(h);
        }
    }

    // Pass B: Polymorphic template-method dispatch — inherited non-overridden public/external entrypoints
    // executed with `self_contract = DerivedContract` when virtual hooks dispatch into `DerivedContract`
    for (derived_name, chain_bases) in &linearized {
        if all_contract_kinds
            .get(derived_name)
            .map(|k| matches!(k.as_str(), "interface" | "library"))
            .unwrap_or(true)
            || chain_bases.len() <= 1
        {
            continue;
        }
        let derived_file = contract_files
            .get(derived_name)
            .cloned()
            .unwrap_or_default();
        let self_libs = contract_using_libs
            .get(derived_name)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let mut seen_entry_sigs: HashSet<(String, usize)> = HashSet::new();
        if let Some(own_list) = fn_index
            .iter()
            .filter(|((c, _), _)| c == derived_name)
            .map(|((_, _), ids)| ids.clone())
            .reduce(|mut a, b| {
                a.extend(b);
                a
            })
        {
            for id in own_list {
                seen_entry_sigs.insert((
                    fn_summaries[id].fn_name.clone(),
                    fn_summaries[id].param_count,
                ));
            }
        }

        for anc in chain_bases.iter().skip(1) {
            for ((c, _), ids) in &fn_index {
                if c != anc {
                    continue;
                }
                for &fid in ids {
                    let f = &fn_summaries[fid];
                    if f.fn_name == "constructor"
                        || matches!(f.mutability.as_str(), "view" | "pure")
                        || !matches!(f.visibility.as_str(), "external" | "public" | "")
                    {
                        continue;
                    }
                    if !seen_entry_sigs.insert((f.fn_name.clone(), f.param_count)) {
                        continue;
                    }
                    let mut ectx = SolExpandCtx {
                        self_contract: derived_name,
                        self_using_libs: self_libs,
                        fns: &fn_summaries,
                        fn_index: &fn_index,
                        free_fn_by_file: &free_fn_by_file,
                        free_fn_global: &free_fn_global,
                        linearized: &linearized,
                        next_instance_id: 1,
                        expansion_steps: 0,
                        out_events: Vec::new(),
                        visited_callees: HashSet::new(),
                    };
                    let mut stack = vec![f.fn_id];
                    let mut chain = vec![format!("{}.{}", f.contract_name, f.fn_name)];
                    let mut chain_contracts = vec![f.contract_name.clone()];
                    let mut frame_instances = vec![0usize];
                    let mut frame_guards =
                        vec![(f.has_reentrancy_guard, f.guard_modifiers.clone())];
                    let empty_bindings = vec![None; f.param_count];

                    expand_sol_fn_recursive(
                        &mut ectx,
                        f.fn_id,
                        0,
                        0,
                        &empty_bindings,
                        &[],
                        &mut stack,
                        &mut chain,
                        &mut chain_contracts,
                        &mut frame_instances,
                        &mut frame_guards,
                    );
                    visited_by_entrypoints.extend(ectx.visited_callees);

                    for (h, involved) in extract_cei_from_expanded(
                        derived_name,
                        &f.fn_name,
                        if derived_file.is_empty() {
                            &f.file
                        } else {
                            &derived_file
                        },
                        "solidity",
                        &ectx.out_events,
                    ) {
                        // Emit on `DerivedContract` only if dispatch genuinely entered `DerivedContract`
                        // and was not already reported identically on `anc`
                        if involved.iter().any(|ic| ic == derived_name)
                            && !emitted_keys.contains(&(
                                anc.clone(),
                                f.fn_name.clone(),
                                h.state_var.clone(),
                            ))
                            && emitted_keys.insert((
                                h.contract.clone(),
                                h.fn_name.clone(),
                                h.state_var.clone(),
                            ))
                        {
                            all_cei.push(h);
                        }
                    }
                }
            }
        }
    }

    // Pass C: Standalone uncalled `internal` functions (e.g., abstract base contract audited without concrete wrappers)
    for f in &fn_summaries {
        if matches!(f.contract_kind.as_str(), "interface" | "library" | "free")
            || f.fn_name == "constructor"
            || matches!(f.mutability.as_str(), "view" | "pure")
            || !matches!(f.visibility.as_str(), "internal" | "private")
            || visited_by_entrypoints.contains(&f.fn_id)
        {
            continue;
        }
        let self_libs = contract_using_libs
            .get(&f.contract_name)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let mut ectx = SolExpandCtx {
            self_contract: &f.contract_name,
            self_using_libs: self_libs,
            fns: &fn_summaries,
            fn_index: &fn_index,
            free_fn_by_file: &free_fn_by_file,
            free_fn_global: &free_fn_global,
            linearized: &linearized,
            next_instance_id: 1,
            expansion_steps: 0,
            out_events: Vec::new(),
            visited_callees: HashSet::new(),
        };
        let mut stack = vec![f.fn_id];
        let mut chain = vec![f.fn_name.clone()];
        let mut chain_contracts = vec![f.contract_name.clone()];
        let mut frame_instances = vec![0usize];
        let mut frame_guards = vec![(f.has_reentrancy_guard, f.guard_modifiers.clone())];
        let empty_bindings = vec![None; f.param_count];

        expand_sol_fn_recursive(
            &mut ectx,
            f.fn_id,
            0,
            0,
            &empty_bindings,
            &[],
            &mut stack,
            &mut chain,
            &mut chain_contracts,
            &mut frame_instances,
            &mut frame_guards,
        );
        for (h, _) in extract_cei_from_expanded(
            &f.contract_name,
            &f.fn_name,
            &f.file,
            "solidity",
            &ectx.out_events,
        ) {
            if emitted_keys.insert((h.contract.clone(), h.fn_name.clone(), h.state_var.clone())) {
                all_cei.push(h);
            }
        }
    }

    (all_calls, all_cei, all_callbacks)
}

// ============================================================================
// VYPER (.vy / .vyi) ZERO-DEPENDENCY STRUCTURAL PARSER
// ============================================================================

fn strip_vyper_line_comment(line: &str, in_triple: &mut Option<&'static str>) -> String {
    let mut out = String::with_capacity(line.len());
    let mut i = 0;
    let mut quote: Option<char> = None;

    while let Some(rest) = line.get(i..) {
        let Some(ch) = rest.chars().next() else {
            break;
        };
        if let Some(delim) = *in_triple {
            if rest.starts_with(delim) {
                *in_triple = None;
                out.push_str("   ");
                i += delim.len();
            } else {
                out.push(' ');
                i += ch.len_utf8();
            }
            continue;
        }
        if let Some(q) = quote {
            if ch == '\\' {
                out.push(' ');
                i += ch.len_utf8();
                if let Some(next_ch) = line.get(i..).and_then(|s| s.chars().next()) {
                    out.push(' ');
                    i += next_ch.len_utf8();
                }
                continue;
            }
            if ch == q {
                quote = None;
            }
            out.push(' ');
            i += ch.len_utf8();
            continue;
        }
        if rest.starts_with("\"\"\"") {
            *in_triple = Some("\"\"\"");
            out.push_str("   ");
            i += 3;
            continue;
        }
        if rest.starts_with("'''") {
            *in_triple = Some("'''");
            out.push_str("   ");
            i += 3;
            continue;
        }
        if ch == '#' {
            break;
        }
        if ch == '"' || ch == '\'' {
            quote = Some(ch);
            out.push(' ');
            i += ch.len_utf8();
            continue;
        }
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn clean_vyper_var_type(raw: &str) -> String {
    let mut t = raw.split('=').next().unwrap_or(raw).trim().to_string();
    if let Some(inner) = t.strip_prefix("public(").and_then(|s| s.strip_suffix(')')) {
        t = inner.trim().to_string();
    }
    t
}

fn analyze_vyper_file(rel_path: &str, text: &str) -> FileAnalysisOut {
    static STATE_RE: OnceLock<Regex> = OnceLock::new();
    static DEF_RE: OnceLock<Regex> = OnceLock::new();
    static EXTCALL_RE: OnceLock<Regex> = OnceLock::new();
    static STATICCALL_RE: OnceLock<Regex> = OnceLock::new();
    static RAWCALL_RE: OnceLock<Regex> = OnceLock::new();
    static CASTCALL_RE: OnceLock<Regex> = OnceLock::new();
    static SELF_WRITE_RE: OnceLock<Regex> = OnceLock::new();
    static SELF_READ_RE: OnceLock<Regex> = OnceLock::new();
    static SELF_CALL_RE: OnceLock<Regex> = OnceLock::new();
    static MOD_CALL_RE: OnceLock<Regex> = OnceLock::new();

    let state_re =
        STATE_RE.get_or_init(|| Regex::new(r"^([A-Za-z_][A-Za-z0-9_]*)\s*:\s*(.+)$").unwrap());
    let def_re =
        DEF_RE.get_or_init(|| Regex::new(r"^def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(").unwrap());
    let extcall_re = EXTCALL_RE.get_or_init(|| {
        Regex::new(r"\bextcall\s+([A-Za-z_][A-Za-z0-9_.\(\)\[\]]*)\.([A-Za-z_][A-Za-z0-9_]*)\s*\(")
            .unwrap()
    });
    let staticcall_re = STATICCALL_RE.get_or_init(|| {
        Regex::new(
            r"\bstaticcall\s+([A-Za-z_][A-Za-z0-9_.\(\)\[\]]*)\.([A-Za-z_][A-Za-z0-9_]*)\s*\(",
        )
        .unwrap()
    });
    let rawcall_re = RAWCALL_RE.get_or_init(|| Regex::new(r"\b(raw_call|send)\s*\(").unwrap());
    let castcall_re = CASTCALL_RE.get_or_init(|| {
        Regex::new(r"\b([A-Z][A-Za-z0-9_]*)\s*\([^)]*\)\s*\.([A-Za-z_][A-Za-z0-9_]*)\s*\(").unwrap()
    });
    let self_write_re = SELF_WRITE_RE.get_or_init(|| {
        Regex::new(r"\bself\.([A-Za-z_][A-Za-z0-9_]*)(?:\[[^\]]*\]|\.[A-Za-z_][A-Za-z0-9_]*)*\s*(?:(?:\+|-|\*|/|//|%|&|\||\^|<<|>>)?=[^=])").unwrap()
    });
    let self_read_re =
        SELF_READ_RE.get_or_init(|| Regex::new(r"\bself\.([A-Za-z_][A-Za-z0-9_]*)").unwrap());
    let self_call_re =
        SELF_CALL_RE.get_or_init(|| Regex::new(r"\bself\.([A-Za-z_][A-Za-z0-9_]*)\s*\(").unwrap());
    let mod_call_re = MOD_CALL_RE.get_or_init(|| {
        Regex::new(r"\b([a-z_][A-Za-z0-9_]*)\.([A-Za-z_][A-Za-z0-9_]*)\s*\(").unwrap()
    });

    let mut out = FileAnalysisOut {
        scanned: true,
        ecosystem: Some("vyper"),
        ..Default::default()
    };

    let is_iface_file = rel_path.to_ascii_lowercase().ends_with(".vyi");
    let contract_name = Path::new(rel_path)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("VyperContract")
        .to_string();

    let raw_lines: Vec<&str> = text.lines().collect();
    let mut in_triple: Option<&'static str> = None;
    let clean_lines: Vec<String> = raw_lines
        .iter()
        .map(|l| strip_vyper_line_comment(l, &mut in_triple))
        .collect();

    let mut bases: Vec<String> = Vec::new();
    let mut state_vars: Vec<StateVarInfo> = Vec::new();
    let mut state_var_types: HashMap<String, String> = HashMap::new();
    let mut const_imm_vars: HashSet<String> = HashSet::new();
    let mut inline_ifaces: Vec<ContractNode> = Vec::new();
    let mut functions: Vec<ContractFnInfo> = Vec::new();

    // Pass 1: top-level directives, interfaces, state vars
    for (idx, cl) in clean_lines.iter().enumerate() {
        let indent = cl.len() - cl.trim_start().len();
        if indent != 0 {
            continue;
        }
        let t = cl.trim();
        if t.is_empty() {
            continue;
        }
        if let Some(rest) = t.strip_prefix("interface ") {
            let iname = rest.trim_end_matches(':').trim().to_string();
            if !iname.is_empty() {
                inline_ifaces.push(ContractNode {
                    name: iname,
                    kind: "vyper_interface".to_string(),
                    ecosystem: "vyper".to_string(),
                    file: rel_path.to_string(),
                    line: idx + 1,
                    bases: Vec::new(),
                    state_vars: Vec::new(),
                    functions: Vec::new(),
                });
            }
            continue;
        }
        for kw in ["implements:", "uses:", "initializes:", "exports:"] {
            if let Some(rest) = t.strip_prefix(kw) {
                let target = rest
                    .trim()
                    .split('.')
                    .next()
                    .unwrap_or("")
                    .split('[')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .to_string();
                if !target.is_empty() && !bases.contains(&target) {
                    bases.push(target.clone());
                }
                if kw == "implements:" && !target.is_empty() {
                    out.explicit_impls.push((target, contract_name.clone()));
                }
            }
        }
        if t.starts_with("def ")
            || t.starts_with('@')
            || t.starts_with("struct ")
            || t.starts_with("event ")
            || t.starts_with("enum ")
            || t.starts_with("flag ")
            || t.starts_with("from ")
            || t.starts_with("import ")
            || t.starts_with("implements:")
            || t.starts_with("uses:")
            || t.starts_with("initializes:")
            || t.starts_with("exports:")
            || t.starts_with("pragma ")
        {
            continue;
        }
        if let Some(caps) = state_re.captures(t) {
            let vname = caps[1].to_string();
            let raw_ty = caps[2].trim();
            if raw_ty.contains("constant(") || raw_ty.contains("immutable(") {
                const_imm_vars.insert(vname);
                continue;
            }
            let vis = if raw_ty.starts_with("public(") {
                "public"
            } else {
                "internal"
            };
            let cleaned = clean_vyper_var_type(raw_ty);
            state_var_types.insert(vname.clone(), cleaned.clone());
            state_vars.push(StateVarInfo {
                name: vname,
                var_type: cleaned,
                line: idx + 1,
                visibility: vis.to_string(),
            });
        }
    }

    // Pass 2: functions, calls, storage reads/writes, CEI
    let mut i = 0;
    while i < clean_lines.len() {
        let cl = &clean_lines[i];
        let indent = cl.len() - cl.trim_start().len();
        let trimmed = cl.trim();
        if indent == 0 && def_re.is_match(trimmed) {
            let caps = def_re.captures(trimmed).unwrap();
            let fn_name = caps[1].to_string();
            let fn_line = i + 1;

            // Collect leading contiguous decorators
            let mut decorators = Vec::new();
            let mut d = i;
            while d > 0 {
                d -= 1;
                let dt = clean_lines[d].trim();
                if dt.starts_with('@') {
                    decorators.push(dt.to_string());
                } else if dt.is_empty() {
                    continue;
                } else {
                    break;
                }
            }
            decorators.reverse();

            let mut visibility = "internal".to_string();
            let mut mutability = "nonpayable".to_string();
            let mut is_deploy_or_init = fn_name == "__init__";
            let mut guard_modifiers = Vec::new();
            for dec in &decorators {
                if dec.starts_with("@deploy") {
                    visibility = "external".to_string();
                    is_deploy_or_init = true;
                } else if dec.starts_with("@external") {
                    visibility = "external".to_string();
                } else if dec.starts_with("@view") {
                    mutability = "view".to_string();
                } else if dec.starts_with("@pure") {
                    mutability = "pure".to_string();
                } else if dec.starts_with("@payable") {
                    mutability = "payable".to_string();
                } else if dec.starts_with("@nonreentrant") {
                    guard_modifiers.push(dec.clone());
                }
            }
            let has_reentrancy_guard = !guard_modifiers.is_empty();

            // Find function body end
            let mut end_idx = i;
            let mut j = i + 1;
            while j < clean_lines.len() {
                let l = &clean_lines[j];
                let lt = l.trim();
                if !lt.is_empty() && (l.len() - l.trim_start().len()) == 0 {
                    break;
                }
                if !lt.is_empty() {
                    end_idx = j;
                }
                j += 1;
            }

            let mut reads = BTreeSet::new();
            let mut writes = BTreeSet::new();
            let mut raw_events: Vec<VyperRawEvent> = Vec::new();

            for (line_idx, body_line) in
                clean_lines.iter().enumerate().take(end_idx + 1).skip(i + 1)
            {
                let bt = body_line.trim();
                if bt.is_empty() {
                    continue;
                }
                let line_no = line_idx + 1;
                let expr = truncate_expr(raw_lines[line_idx], 96);

                let mut line_has_ext_interaction = false;

                // extcall
                for c in extcall_re.captures_iter(bt) {
                    let recv = c[1].trim();
                    let meth = c[2].trim().to_string();
                    let target = resolve_vyper_target(recv, &state_var_types);
                    out.cross_calls.push(CrossCallEdge {
                        from_contract: contract_name.clone(),
                        from_fn: fn_name.clone(),
                        from_file: rel_path.to_string(),
                        line: line_no,
                        call_kind: "vyper_extcall".to_string(),
                        target_contract: target,
                        target_fn: meth,
                        resolved_impls: Vec::new(),
                        expr: expr.clone(),
                    });
                    line_has_ext_interaction = true;
                }

                // staticcall (read-only, no CEI trigger)
                for c in staticcall_re.captures_iter(bt) {
                    let recv = c[1].trim();
                    let meth = c[2].trim().to_string();
                    let target = resolve_vyper_target(recv, &state_var_types);
                    out.cross_calls.push(CrossCallEdge {
                        from_contract: contract_name.clone(),
                        from_fn: fn_name.clone(),
                        from_file: rel_path.to_string(),
                        line: line_no,
                        call_kind: "vyper_staticcall".to_string(),
                        target_contract: target,
                        target_fn: meth,
                        resolved_impls: Vec::new(),
                        expr: expr.clone(),
                    });
                }

                // raw_call / send
                for c in rawcall_re.captures_iter(bt) {
                    let meth = c[1].to_string();
                    let is_static = bt.contains("is_static_call=True");
                    out.cross_calls.push(CrossCallEdge {
                        from_contract: contract_name.clone(),
                        from_fn: fn_name.clone(),
                        from_file: rel_path.to_string(),
                        line: line_no,
                        call_kind: "vyper_raw_call".to_string(),
                        target_contract: "<low_level>".to_string(),
                        target_fn: meth,
                        resolved_impls: Vec::new(),
                        expr: expr.clone(),
                    });
                    if !is_static {
                        line_has_ext_interaction = true;
                    }
                }

                // Vyper 0.3 style `IVault(addr).deposit(...)` (when not already matched as extcall/staticcall)
                if !bt.contains("extcall ") && !bt.contains("staticcall ") {
                    for c in castcall_re.captures_iter(bt) {
                        let target = c[1].to_string();
                        let meth = c[2].to_string();
                        if !matches!(target.as_str(), "HashMap" | "DynArray" | "Bytes" | "String") {
                            let is_ro = is_standard_readonly_view_method(&meth);
                            out.cross_calls.push(CrossCallEdge {
                                from_contract: contract_name.clone(),
                                from_fn: fn_name.clone(),
                                from_file: rel_path.to_string(),
                                line: line_no,
                                call_kind: "interface_cast".to_string(),
                                target_contract: target,
                                target_fn: meth,
                                resolved_impls: Vec::new(),
                                expr: expr.clone(),
                            });
                            if !is_ro {
                                line_has_ext_interaction = true;
                            }
                        }
                    }
                }

                if line_has_ext_interaction {
                    raw_events.push(VyperRawEvent {
                        line: line_no,
                        kind: VyperRawEventKind::Interaction { expr: expr.clone() },
                    });
                }

                // Internal calls (`self._helper(...)` or `used_mod._helper(...)`)
                if !bt.contains("extcall ") && !bt.contains("staticcall ") {
                    for c in self_call_re.captures_iter(bt) {
                        let callee = c[1].to_string();
                        if !state_var_types.contains_key(&callee)
                            && !const_imm_vars.contains(&callee)
                        {
                            raw_events.push(VyperRawEvent {
                                line: line_no,
                                kind: VyperRawEventKind::InternalCall {
                                    target_module: None,
                                    callee_fn: callee,
                                },
                            });
                        }
                    }
                    for c in mod_call_re.captures_iter(bt) {
                        let mod_nm = &c[1];
                        let callee = c[2].to_string();
                        if mod_nm != "self" && bases.iter().any(|b| b == mod_nm) {
                            raw_events.push(VyperRawEvent {
                                line: line_no,
                                kind: VyperRawEventKind::InternalCall {
                                    target_module: Some(mod_nm.to_string()),
                                    callee_fn: callee,
                                },
                            });
                        }
                    }
                }

                // self.<state_var> writes (evaluated after RHS interactions/calls on the same line)
                let mut written_on_line = HashSet::new();
                for c in self_write_re.captures_iter(bt) {
                    let var = c[1].to_string();
                    if !const_imm_vars.contains(&var) {
                        writes.insert(var.clone());
                        written_on_line.insert(var.clone());
                        raw_events.push(VyperRawEvent {
                            line: line_no,
                            kind: VyperRawEventKind::StateWrite { var },
                        });
                    }
                }

                // self.<state_var> reads
                for c in self_read_re.captures_iter(bt) {
                    let var = c[1].to_string();
                    let is_read = (!written_on_line.contains(&var)
                        && state_var_types.contains_key(&var))
                        || (written_on_line.contains(&var)
                            && (bt.contains("+=")
                                || bt.contains("-=")
                                || bt
                                    .split('=')
                                    .nth(1)
                                    .map(|r| r.contains(&format!("self.{var}")))
                                    .unwrap_or(false)));
                    if !const_imm_vars.contains(&var) && is_read {
                        reads.insert(var);
                    }
                }
            }

            if !is_iface_file {
                if let Some(cb_kind) = is_callback_name(&fn_name) {
                    out.callbacks.push(CallbackEntry {
                        contract: contract_name.clone(),
                        fn_name: fn_name.clone(),
                        kind: cb_kind.to_string(),
                        file: rel_path.to_string(),
                        line: fn_line,
                        has_reentrancy_guard,
                    });
                }
                out.vyper_fns.push(VyperFnSummary {
                    contract_name: contract_name.clone(),
                    file: rel_path.to_string(),
                    fn_name: fn_name.clone(),
                    visibility: visibility.clone(),
                    mutability: mutability.clone(),
                    is_deploy_or_init,
                    has_reentrancy_guard,
                    guard_modifiers,
                    bases: bases.clone(),
                    events: raw_events,
                });
            }

            functions.push(ContractFnInfo {
                name: fn_name,
                line: fn_line,
                end_line: end_idx + 1,
                visibility,
                mutability,
                modifiers: decorators,
                has_reentrancy_guard,
                storage_reads: reads.into_iter().collect(),
                storage_writes: writes.into_iter().collect(),
            });
            i = j;
        } else {
            i += 1;
        }
    }

    out.contracts.push(ContractNode {
        name: contract_name,
        kind: if is_iface_file {
            "vyper_interface".to_string()
        } else {
            "vyper_contract".to_string()
        },
        ecosystem: "vyper".to_string(),
        file: rel_path.to_string(),
        line: 1,
        bases,
        state_vars,
        functions,
    });
    out.contracts.extend(inline_ifaces);
    out
}

fn resolve_vyper_target(recv: &str, state_var_types: &HashMap<String, String>) -> String {
    if let Some(sv) = recv.strip_prefix("self.") {
        let base = sv.split('[').next().unwrap_or(sv).trim();
        if let Some(ty) = state_var_types.get(base) {
            return ty.clone();
        }
        return base.to_string();
    }
    if let Some(idx) = recv.find('(') {
        let cast = recv.get(..idx).unwrap_or(recv).trim();
        if !cast.is_empty() {
            return cast.to_string();
        }
    }
    recv.to_string()
}

fn analyze_vyper_interproc_cei(vyper_fns: &[VyperFnSummary]) -> Vec<CeiHazard> {
    if vyper_fns.is_empty() {
        return Vec::new();
    }
    let mut fn_map: HashMap<(String, String), usize> = HashMap::new();
    let mut ci_contract_names: HashMap<String, String> = HashMap::new();
    for (idx, vf) in vyper_fns.iter().enumerate() {
        fn_map
            .entry((vf.contract_name.clone(), vf.fn_name.clone()))
            .or_insert(idx);
        ci_contract_names
            .entry(vf.contract_name.to_ascii_lowercase())
            .or_insert_with(|| vf.contract_name.clone());
    }

    struct VyExpandCtx<'a> {
        self_contract: &'a str,
        fns: &'a [VyperFnSummary],
        fn_map: &'a HashMap<(String, String), usize>,
        ci_names: &'a HashMap<String, String>,
        next_instance_id: usize,
        expansion_steps: usize,
        out_events: Vec<ExpandedEvent>,
        visited_callees: HashSet<usize>,
    }

    #[allow(clippy::too_many_arguments)]
    fn expand_vy_rec(
        ctx: &mut VyExpandCtx<'_>,
        fn_idx: usize,
        depth: usize,
        call_stack: &mut Vec<usize>,
        chain: &mut Vec<String>,
        chain_contracts: &mut Vec<String>,
        frame_instances: &mut Vec<usize>,
        frame_guards: &mut Vec<(bool, Vec<String>)>,
    ) {
        if ctx.out_events.len() >= MAX_EXPANDED_EVENTS || ctx.expansion_steps >= MAX_EXPANSION_STEPS
        {
            return;
        }
        ctx.expansion_steps += 1;
        let vf = &ctx.fns[fn_idx];
        for ev in &vf.events {
            if ctx.out_events.len() >= MAX_EXPANDED_EVENTS
                || ctx.expansion_steps >= MAX_EXPANSION_STEPS
            {
                break;
            }
            match &ev.kind {
                VyperRawEventKind::Interaction { expr } => {
                    ctx.out_events.push(ExpandedEvent {
                        kind: ExpandedEventKind::Interaction { expr: expr.clone() },
                        file: vf.file.clone(),
                        line: ev.line,
                        branch_path: Vec::new(),
                        chain: chain.clone(),
                        chain_contracts: chain_contracts.clone(),
                        frame_instances: frame_instances.clone(),
                        frame_guards: frame_guards.clone(),
                    });
                }
                VyperRawEventKind::StateWrite { var } => {
                    ctx.out_events.push(ExpandedEvent {
                        kind: ExpandedEventKind::StateWrite { var: var.clone() },
                        file: vf.file.clone(),
                        line: ev.line,
                        branch_path: Vec::new(),
                        chain: chain.clone(),
                        chain_contracts: chain_contracts.clone(),
                        frame_instances: frame_instances.clone(),
                        frame_guards: frame_guards.clone(),
                    });
                }
                VyperRawEventKind::InternalCall {
                    target_module,
                    callee_fn,
                } => {
                    if depth >= MAX_INTERPROC_DEPTH {
                        continue;
                    }
                    let resolved_idx = if let Some(mod_raw) = target_module {
                        let canonical = ctx
                            .ci_names
                            .get(&mod_raw.to_ascii_lowercase())
                            .cloned()
                            .unwrap_or_else(|| mod_raw.clone());
                        ctx.fn_map.get(&(canonical, callee_fn.clone())).copied()
                    } else {
                        ctx.fn_map
                            .get(&(vf.contract_name.clone(), callee_fn.clone()))
                            .copied()
                            .or_else(|| {
                                vf.bases.iter().find_map(|b| {
                                    let canonical = ctx
                                        .ci_names
                                        .get(&b.to_ascii_lowercase())
                                        .cloned()
                                        .unwrap_or_else(|| b.clone());
                                    ctx.fn_map.get(&(canonical, callee_fn.clone())).copied()
                                })
                            })
                    };
                    let Some(callee_idx) = resolved_idx else {
                        continue;
                    };
                    if call_stack.contains(&callee_idx) {
                        continue;
                    }
                    ctx.visited_callees.insert(callee_idx);
                    let callee = &ctx.fns[callee_idx];
                    if matches!(callee.mutability.as_str(), "view" | "pure")
                        || callee.events.is_empty()
                    {
                        continue;
                    }
                    let child_inst = ctx.next_instance_id;
                    ctx.next_instance_id += 1;
                    let hop_label = if callee.contract_name == ctx.self_contract {
                        callee.fn_name.clone()
                    } else {
                        format!("{}.{}", callee.contract_name, callee.fn_name)
                    };
                    call_stack.push(callee_idx);
                    chain.push(hop_label);
                    chain_contracts.push(callee.contract_name.clone());
                    frame_instances.push(child_inst);
                    frame_guards
                        .push((callee.has_reentrancy_guard, callee.guard_modifiers.clone()));

                    expand_vy_rec(
                        ctx,
                        callee_idx,
                        depth + 1,
                        call_stack,
                        chain,
                        chain_contracts,
                        frame_instances,
                        frame_guards,
                    );

                    frame_guards.pop();
                    frame_instances.pop();
                    chain_contracts.pop();
                    chain.pop();
                    call_stack.pop();
                }
            }
        }
    }

    let mut out = Vec::new();
    let mut visited_by_ext: HashSet<usize> = HashSet::new();

    for (idx, vf) in vyper_fns.iter().enumerate() {
        if vf.is_deploy_or_init
            || matches!(vf.mutability.as_str(), "view" | "pure")
            || vf.visibility != "external"
        {
            continue;
        }
        let mut ectx = VyExpandCtx {
            self_contract: &vf.contract_name,
            fns: vyper_fns,
            fn_map: &fn_map,
            ci_names: &ci_contract_names,
            next_instance_id: 1,
            expansion_steps: 0,
            out_events: Vec::new(),
            visited_callees: HashSet::new(),
        };
        let mut stack = vec![idx];
        let mut chain = vec![vf.fn_name.clone()];
        let mut chain_contracts = vec![vf.contract_name.clone()];
        let mut frame_instances = vec![0usize];
        let mut frame_guards = vec![(vf.has_reentrancy_guard, vf.guard_modifiers.clone())];
        expand_vy_rec(
            &mut ectx,
            idx,
            0,
            &mut stack,
            &mut chain,
            &mut chain_contracts,
            &mut frame_instances,
            &mut frame_guards,
        );
        visited_by_ext.extend(ectx.visited_callees);
        for (h, _) in extract_cei_from_expanded(
            &vf.contract_name,
            &vf.fn_name,
            &vf.file,
            "vyper",
            &ectx.out_events,
        ) {
            out.push(h);
        }
    }

    // Standalone uncalled `@internal` functions
    for (idx, vf) in vyper_fns.iter().enumerate() {
        if vf.is_deploy_or_init
            || matches!(vf.mutability.as_str(), "view" | "pure")
            || vf.visibility == "external"
            || visited_by_ext.contains(&idx)
        {
            continue;
        }
        let mut ectx = VyExpandCtx {
            self_contract: &vf.contract_name,
            fns: vyper_fns,
            fn_map: &fn_map,
            ci_names: &ci_contract_names,
            next_instance_id: 1,
            expansion_steps: 0,
            out_events: Vec::new(),
            visited_callees: HashSet::new(),
        };
        let mut stack = vec![idx];
        let mut chain = vec![vf.fn_name.clone()];
        let mut chain_contracts = vec![vf.contract_name.clone()];
        let mut frame_instances = vec![0usize];
        let mut frame_guards = vec![(vf.has_reentrancy_guard, vf.guard_modifiers.clone())];
        expand_vy_rec(
            &mut ectx,
            idx,
            0,
            &mut stack,
            &mut chain,
            &mut chain_contracts,
            &mut frame_instances,
            &mut frame_guards,
        );
        for (h, _) in extract_cei_from_expanded(
            &vf.contract_name,
            &vf.fn_name,
            &vf.file,
            "vyper",
            &ectx.out_events,
        ) {
            out.push(h);
        }
    }

    out
}

// ============================================================================
// SUI / APTOS MOVE (.move) ZERO-DEPENDENCY STRUCTURAL PARSER
// ============================================================================

fn strip_move_comments_and_strings(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    let mut block_depth = 0usize;

    while i < text.len() {
        let rest = &text[i..];
        let Some(ch) = rest.chars().next() else {
            break;
        };
        if block_depth > 0 {
            if rest.starts_with("/*") {
                block_depth += 1;
                out.push_str("  ");
                i += 2;
            } else if rest.starts_with("*/") {
                block_depth -= 1;
                out.push_str("  ");
                i += 2;
            } else if ch == '\n' {
                out.push('\n');
                i += 1;
            } else {
                out.push(' ');
                i += ch.len_utf8();
            }
            continue;
        }
        if rest.starts_with("//") {
            while i < text.len() {
                let Some(c) = text[i..].chars().next() else {
                    break;
                };
                if c == '\n' {
                    break;
                }
                out.push(' ');
                i += c.len_utf8();
            }
            continue;
        }
        if rest.starts_with("/*") {
            block_depth = 1;
            out.push_str("  ");
            i += 2;
            continue;
        }
        if ch == '"' {
            out.push(' ');
            i += 1;
            while i < text.len() {
                let Some(c) = text[i..].chars().next() else {
                    break;
                };
                if c == '\\' {
                    out.push(' ');
                    i += 1;
                    if let Some(esc) = text[i..].chars().next() {
                        out.push(if esc == '\n' { '\n' } else { ' ' });
                        i += esc.len_utf8();
                    }
                } else if c == '"' {
                    out.push(' ');
                    i += 1;
                    break;
                } else if c == '\n' {
                    out.push('\n');
                    i += 1;
                } else {
                    out.push(' ');
                    i += c.len_utf8();
                }
            }
            continue;
        }
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn analyze_move_file(rel_path: &str, text: &str) -> FileAnalysisOut {
    static MOD_RE: OnceLock<Regex> = OnceLock::new();
    static USE_RE: OnceLock<Regex> = OnceLock::new();
    static STRUCT_RE: OnceLock<Regex> = OnceLock::new();
    static FUN_RE: OnceLock<Regex> = OnceLock::new();
    static CALL_RE: OnceLock<Regex> = OnceLock::new();
    static GLOBAL_MUT_RE: OnceLock<Regex> = OnceLock::new();
    static GLOBAL_READ_RE: OnceLock<Regex> = OnceLock::new();
    static MUT_PARAM_RE: OnceLock<Regex> = OnceLock::new();

    let mod_re = MOD_RE.get_or_init(|| {
        Regex::new(r"\bmodule\s+([A-Za-z0-9_@]+::)?([A-Za-z_][A-Za-z0-9_]*)\s*(\{|;)").unwrap()
    });
    let use_re = USE_RE.get_or_init(|| {
        Regex::new(r"\buse\s+[A-Za-z0-9_@]+::([A-Za-z_][A-Za-z0-9_]*)(?:::\{[^}]*\}|::[A-Za-z_][A-Za-z0-9_]*)?(?:\s+as\s+([A-Za-z_][A-Za-z0-9_]*))?\s*;").unwrap()
    });
    let struct_re = STRUCT_RE.get_or_init(|| {
        Regex::new(r"\b(?:public\s+)?struct\s+([A-Za-z_][A-Za-z0-9_]*)(?:<[^>]*>)?\s+has\s+([A-Za-z0-9_,\s]+?)(?:\{|\(|;)").unwrap()
    });
    let fun_re = FUN_RE.get_or_init(|| {
        Regex::new(r"\b((?:(?:public(?:\s*\([^)]*\))?|entry|native|macro)\s+)*)fun\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:<[^>]*>)?\s*\(([^)]*)\)").unwrap()
    });
    let call_re = CALL_RE.get_or_init(|| {
        Regex::new(r"\b([A-Za-z_][A-Za-z0-9_]*)::([A-Za-z_][A-Za-z0-9_]*)\s*(?:<[^>]*>)?\s*\(")
            .unwrap()
    });
    let global_mut_re = GLOBAL_MUT_RE.get_or_init(|| {
        Regex::new(r"\b(borrow_global_mut|move_to|move_from)\s*<\s*([A-Za-z_][A-Za-z0-9_:]*)")
            .unwrap()
    });
    let global_read_re = GLOBAL_READ_RE.get_or_init(|| {
        Regex::new(r"\b(borrow_global|exists)\s*<\s*([A-Za-z_][A-Za-z0-9_:]*)").unwrap()
    });
    let mut_param_re = MUT_PARAM_RE.get_or_init(|| {
        Regex::new(r"([A-Za-z_][A-Za-z0-9_]*)\s*:\s*&mut\s+([A-Za-z_][A-Za-z0-9_:]*)").unwrap()
    });

    let mut out = FileAnalysisOut {
        scanned: true,
        ecosystem: Some("move"),
        ..Default::default()
    };

    let clean = strip_move_comments_and_strings(text);
    let line_starts = build_line_starts(&clean);
    let raw_lines: Vec<&str> = text.lines().collect();

    // Find module declarations (supports both `module a::b { ... }` and Move 2024 `module a::b;`)
    let mod_matches: Vec<_> = mod_re.captures_iter(&clean).collect();
    if mod_matches.is_empty() {
        return out;
    }

    for (mi, mcap) in mod_matches.iter().enumerate() {
        let full_m = mcap.get(0).unwrap();
        let addr_prefix = mcap.get(1).map(|m| m.as_str()).unwrap_or("");
        let mod_short = mcap[2].to_string();
        let mod_name = if addr_prefix.is_empty() {
            mod_short.clone()
        } else {
            format!("{addr_prefix}{mod_short}")
        };
        let mod_line = byte_to_line(&line_starts, full_m.start());
        let is_block = &mcap[3] == "{";
        let (raw_start, raw_end) = if is_block {
            let brace_pos = full_m.end().saturating_sub(1).min(clean.len());
            (
                brace_pos,
                find_matching_brace(&clean, brace_pos).unwrap_or(clean.len()),
            )
        } else {
            let next_start = mod_matches
                .get(mi + 1)
                .map(|nc| nc.get(0).unwrap().start())
                .unwrap_or(clean.len());
            (full_m.end(), next_start)
        };
        let body_start = raw_start.min(clean.len());
        let body_end = raw_end.clamp(body_start, clean.len());
        let slice = &clean[body_start..body_end];

        // Uses & aliases
        let mut bases = Vec::new();
        let mut alias_map: HashMap<String, String> = HashMap::new();
        for ucap in use_re.captures_iter(slice) {
            let target = ucap[1].to_string();
            let alias = ucap
                .get(2)
                .map(|m| m.as_str().to_string())
                .unwrap_or_else(|| target.clone());
            alias_map.insert(alias, target.clone());
            if !bases.contains(&target) {
                bases.push(target);
            }
        }

        // Resource structs (`has key` / `has store`)
        let mut state_vars = Vec::new();
        let mut resource_names = HashSet::new();
        for scap in struct_re.captures_iter(slice) {
            let sname = scap[1].to_string();
            let abilities = scap[2].trim();
            let has_res = abilities
                .split(',')
                .any(|a| matches!(a.trim(), "key" | "store"));
            if has_res {
                let sline = byte_to_line(&line_starts, body_start + scap.get(0).unwrap().start());
                resource_names.insert(sname.clone());
                state_vars.push(StateVarInfo {
                    name: sname,
                    var_type: format!(
                        "struct has {}",
                        abilities.split_whitespace().collect::<Vec<_>>().join(" ")
                    ),
                    line: sline,
                    visibility: "resource".to_string(),
                });
            }
        }

        // Functions
        let mut functions = Vec::new();
        for fcap in fun_re.captures_iter(slice) {
            let ffull = fcap.get(0).unwrap();
            let quals = fcap[1].trim();
            let fn_name = fcap[2].to_string();
            let params_str = &fcap[3];
            let abs_fn_start = body_start + ffull.start();
            let fn_line = byte_to_line(&line_starts, abs_fn_start);

            // Locate function body `{ ... }`
            let after_params = (body_start + ffull.end()).min(body_end);
            let rest = &clean[after_params..body_end];
            let mut fn_end_line = fn_line;
            let fn_body_slice_range = if let Some(rel_brace) = rest.find('{') {
                let semi_before = rest[..rel_brace].contains(';');
                if semi_before {
                    None
                } else {
                    let abs_brace = (after_params + rel_brace).min(body_end);
                    let abs_close = find_matching_brace(&clean, abs_brace)
                        .unwrap_or(body_end)
                        .clamp(abs_brace, body_end);
                    fn_end_line = byte_to_line(&line_starts, abs_close);
                    Some((abs_brace, abs_close))
                }
            } else {
                None
            };

            let visibility = if quals.contains("entry") {
                "entry"
            } else if quals.contains("public(package)") {
                "public(package)"
            } else if quals.contains("public(friend)") {
                "public(friend)"
            } else if quals.contains("public") {
                "public"
            } else {
                "internal"
            };

            let mut reads = BTreeSet::new();
            let mut writes = BTreeSet::new();

            // Sui `&mut Resource` parameters
            let mut mut_param_resources: Vec<(String, String)> = Vec::new();
            for mp in mut_param_re.captures_iter(params_str) {
                let pname = mp[1].to_string();
                let rtype = mp[2].rsplit("::").next().unwrap_or(&mp[2]).to_string();
                if rtype != "TxContext" {
                    mut_param_resources.push((pname, rtype));
                }
            }

            if let Some((fb_start, fb_end)) = fn_body_slice_range {
                let fb = &clean[fb_start..fb_end];

                // Cross-module calls (`other_mod::fn(...)`)
                for ccap in call_re.captures_iter(fb) {
                    let raw_mod = &ccap[1];
                    let target_fn = ccap[2].to_string();
                    if raw_mod == "Self" || raw_mod == "self" {
                        continue;
                    }
                    let resolved_mod = alias_map
                        .get(raw_mod)
                        .cloned()
                        .unwrap_or_else(|| raw_mod.to_string());
                    let call_line =
                        byte_to_line(&line_starts, fb_start + ccap.get(0).unwrap().start());
                    let expr = raw_lines
                        .get(call_line.saturating_sub(1))
                        .map(|l| truncate_expr(l, 96))
                        .unwrap_or_default();
                    out.cross_calls.push(CrossCallEdge {
                        from_contract: mod_name.clone(),
                        from_fn: fn_name.clone(),
                        from_file: rel_path.to_string(),
                        line: call_line,
                        call_kind: "move_cross_module".to_string(),
                        target_contract: resolved_mod,
                        target_fn,
                        resolved_impls: Vec::new(),
                        expr,
                    });
                }

                // Aptos global resource mutations (`borrow_global_mut`, `move_to`, `move_from`)
                for gcap in global_mut_re.captures_iter(fb) {
                    let op = gcap[1].to_string();
                    let res = gcap[2].rsplit("::").next().unwrap_or(&gcap[2]).to_string();
                    writes.insert(res.clone());
                    let call_line =
                        byte_to_line(&line_starts, fb_start + gcap.get(0).unwrap().start());
                    let expr = raw_lines
                        .get(call_line.saturating_sub(1))
                        .map(|l| truncate_expr(l, 96))
                        .unwrap_or_default();
                    out.cross_calls.push(CrossCallEdge {
                        from_contract: mod_name.clone(),
                        from_fn: fn_name.clone(),
                        from_file: rel_path.to_string(),
                        line: call_line,
                        call_kind: "move_resource_mutate".to_string(),
                        target_contract: res,
                        target_fn: op,
                        resolved_impls: Vec::new(),
                        expr,
                    });
                }

                // Aptos global resource reads (`borrow_global`, `exists`)
                for gcap in global_read_re.captures_iter(fb) {
                    let res = gcap[2].rsplit("::").next().unwrap_or(&gcap[2]).to_string();
                    reads.insert(res);
                }

                // Sui `&mut Res` object mutation detection
                for (pname, rtype) in &mut_param_resources {
                    if resource_names.contains(rtype) || fb.contains(&format!("{pname}.")) {
                        if fb.contains(&format!("{pname}.")) && fb.contains('=') {
                            writes.insert(rtype.clone());
                        } else {
                            reads.insert(rtype.clone());
                        }
                    }
                }
            }

            functions.push(ContractFnInfo {
                name: fn_name,
                line: fn_line,
                end_line: fn_end_line,
                visibility: visibility.to_string(),
                mutability: String::new(),
                modifiers: if quals.is_empty() {
                    Vec::new()
                } else {
                    vec![quals.to_string()]
                },
                has_reentrancy_guard: false,
                storage_reads: reads.into_iter().collect(),
                storage_writes: writes.into_iter().collect(),
            });
        }

        out.contracts.push(ContractNode {
            name: mod_name,
            kind: "move_module".to_string(),
            ecosystem: "move".to_string(),
            file: rel_path.to_string(),
            line: mod_line,
            bases,
            state_vars,
            functions,
        });
    }

    out
}

fn build_line_starts(s: &str) -> Vec<usize> {
    let mut starts = vec![0usize];
    for (i, b) in s.bytes().enumerate() {
        if b == b'\n' {
            starts.push(i + 1);
        }
    }
    starts
}

fn byte_to_line(starts: &[usize], byte_pos: usize) -> usize {
    match starts.binary_search(&byte_pos) {
        Ok(idx) => idx + 1,
        Err(idx) => idx,
    }
}

fn find_matching_brace(s: &str, open_pos: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut depth = 0usize;
    for (i, &b) in bytes.iter().enumerate().skip(open_pos) {
        if b == b'{' {
            depth += 1;
        } else if b == b'}' {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                return Some(i + 1);
            }
        }
    }
    None
}

// ============================================================================
// SOLANA / ANCHOR (.rs — STRICT ZERO-FP GATE via tree-sitter-rust)
// ============================================================================

fn collect_rust_non_code_and_test_ranges(
    root: Node,
    src: &[u8],
    skip_cfg_test: bool,
) -> Vec<(usize, usize)> {
    let mut ranges = Vec::new();
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        let k = node.kind();
        if matches!(
            k,
            "line_comment"
                | "block_comment"
                | "string_literal"
                | "raw_string_literal"
                | "char_literal"
        ) {
            ranges.push((node.start_byte(), node.end_byte()));
            continue;
        }
        let mut cur = node.walk();
        let children: Vec<Node> = node.children(&mut cur).collect();
        let mut saw_cfg_test = false;
        for ch in children {
            if skip_cfg_test && ch.kind() == "attribute_item" {
                let compact: String = node_text(ch, src)
                    .chars()
                    .filter(|c| !c.is_whitespace())
                    .collect();
                if compact.contains("cfg(test)") {
                    saw_cfg_test = true;
                }
                continue;
            }
            if skip_cfg_test
                && saw_cfg_test
                && !matches!(
                    ch.kind(),
                    "line_comment" | "block_comment" | "attribute_item"
                )
            {
                ranges.push((ch.start_byte(), ch.end_byte()));
                saw_cfg_test = false;
                continue;
            }
            stack.push(ch);
        }
    }
    ranges
}

fn in_ranges(pos: usize, ranges: &[(usize, usize)]) -> bool {
    ranges.iter().any(|&(s, e)| pos >= s && pos < e)
}

fn is_anchor_rust_file(
    text: &str,
    root: Node,
    src: &[u8],
    non_code: &[(usize, usize)],
    cargo_has_anchor: bool,
) -> bool {
    static CRATE_RE: OnceLock<Regex> = OnceLock::new();
    let crate_re = CRATE_RE.get_or_init(|| {
        Regex::new(
            r"(?:\buse\s+(?:anchor_lang|anchor_spl|solana_program)\b|\b(?:anchor_lang|anchor_spl|solana_program)::)",
        )
        .unwrap()
    });
    for m in crate_re.find_iter(text) {
        if !in_ranges(m.start(), non_code) {
            return true;
        }
    }

    // Structural AST verification: #[program] on mod_item or #[derive(...Accounts...)] on struct_item
    let mut stack = vec![root];
    while let Some(parent) = stack.pop() {
        let mut cur = parent.walk();
        let mut saw_program = false;
        let mut saw_accounts = false;
        let mut saw_account_attr = false;
        for ch in parent.children(&mut cur) {
            if in_ranges(ch.start_byte(), non_code) {
                continue;
            }
            match ch.kind() {
                "attribute_item" => {
                    let compact: String = node_text(ch, src)
                        .chars()
                        .filter(|c| !c.is_whitespace())
                        .collect();
                    if compact == "#[program]" || compact.ends_with("::program]") {
                        saw_program = true;
                    }
                    if compact == "#[account]" || compact.starts_with("#[account(") {
                        saw_account_attr = true;
                    }
                    if let Some(d_idx) = compact.find("derive(") {
                        let args = compact
                            .get(d_idx + 7..)
                            .unwrap_or("")
                            .split(')')
                            .next()
                            .unwrap_or("");
                        if args
                            .split(',')
                            .any(|t| t == "Accounts" || t.ends_with("::Accounts"))
                        {
                            saw_accounts = true;
                        }
                    }
                }
                "mod_item" => {
                    if saw_program {
                        return true;
                    }
                    saw_program = false;
                    saw_accounts = false;
                    saw_account_attr = false;
                    if let Some(body) = ch.child_by_field_name("body") {
                        stack.push(body);
                    }
                }
                "struct_item" => {
                    if saw_accounts || (cargo_has_anchor && saw_account_attr) {
                        return true;
                    }
                    saw_program = false;
                    saw_accounts = false;
                    saw_account_attr = false;
                }
                "line_comment" | "block_comment" | "use_declaration" | "const_item" => {}
                _ => {
                    saw_program = false;
                    saw_accounts = false;
                    saw_account_attr = false;
                }
            }
        }
    }

    if cargo_has_anchor {
        static CPI_RE: OnceLock<Regex> = OnceLock::new();
        let cpi_re = CPI_RE
            .get_or_init(|| Regex::new(r"\b(?:CpiContext::new|invoke_signed|::cpi::)").unwrap());
        for m in cpi_re.find_iter(text) {
            if !in_ranges(m.start(), non_code) {
                return true;
            }
        }
    }
    false
}

fn analyze_anchor_rust_file(rel_path: &str, text: &str, cargo_has_anchor: bool) -> FileAnalysisOut {
    // Fast pre-screen: zero overhead on ordinary Rust files
    if !cargo_has_anchor
        && !text.contains("anchor_lang")
        && !text.contains("anchor_spl")
        && !text.contains("solana_program")
        && !text.contains("#[program]")
        && !text.contains("Accounts")
    {
        return FileAnalysisOut::default();
    }

    let mut parser = Parser::new();
    if parser
        .set_language(&tree_sitter_rust::LANGUAGE.into())
        .is_err()
    {
        return FileAnalysisOut::default();
    }
    let Some(tree) = parser.parse(text, None) else {
        return FileAnalysisOut::default();
    };
    let src = text.as_bytes();
    let root = tree.root_node();
    let non_code = collect_rust_non_code_and_test_ranges(root, src, !cargo_has_anchor);

    if !is_anchor_rust_file(text, root, src, &non_code, cargo_has_anchor) {
        return FileAnalysisOut::default();
    }

    let mut out = FileAnalysisOut {
        scanned: true,
        ecosystem: Some("anchor"),
        ..Default::default()
    };

    // Map #[derive(Accounts)] struct -> (mut_accounts, read_accounts)
    let mut accounts_mut_map: HashMap<String, (Vec<String>, Vec<String>)> = HashMap::new();
    let mut program_mods: Vec<(String, usize, Node)> = Vec::new();
    let mut free_fns: Vec<Node> = Vec::new();

    // First collect Accounts & State structs and locate #[program] modules
    let mut stack = vec![root];
    while let Some(parent) = stack.pop() {
        let mut cur = parent.walk();
        let mut attrs: Vec<String> = Vec::new();
        for ch in parent.children(&mut cur) {
            if in_ranges(ch.start_byte(), &non_code) {
                continue;
            }
            match ch.kind() {
                "attribute_item" => {
                    attrs.push(node_text(ch, src).trim().to_string());
                }
                "struct_item" => {
                    let sname = ch
                        .child_by_field_name("name")
                        .map(|n| node_text(n, src).trim().to_string())
                        .unwrap_or_default();
                    let is_accounts = attrs.iter().any(|a| {
                        let c: String = a.chars().filter(|x| !x.is_whitespace()).collect();
                        c.contains("derive(") && c.contains("Accounts")
                    });
                    let is_state = attrs.iter().any(|a| {
                        let c: String = a.chars().filter(|x| !x.is_whitespace()).collect();
                        c == "#[account]" || c.starts_with("#[account(")
                    });
                    if is_accounts && !sname.is_empty() {
                        let (svs, mut_names, read_names) = extract_anchor_accounts_fields(ch, src);
                        accounts_mut_map.insert(sname.clone(), (mut_names, read_names));
                        out.contracts.push(ContractNode {
                            name: sname,
                            kind: "anchor_accounts".to_string(),
                            ecosystem: "anchor".to_string(),
                            file: rel_path.to_string(),
                            line: ch.start_position().row + 1,
                            bases: Vec::new(),
                            state_vars: svs,
                            functions: Vec::new(),
                        });
                    } else if is_state && !sname.is_empty() {
                        let svs = extract_rust_struct_fields(ch, src, "state_field");
                        out.contracts.push(ContractNode {
                            name: sname,
                            kind: "anchor_state".to_string(),
                            ecosystem: "anchor".to_string(),
                            file: rel_path.to_string(),
                            line: ch.start_position().row + 1,
                            bases: Vec::new(),
                            state_vars: svs,
                            functions: Vec::new(),
                        });
                    }
                    attrs.clear();
                }
                "mod_item" => {
                    let is_prog = attrs.iter().any(|a| {
                        let c: String = a.chars().filter(|x| !x.is_whitespace()).collect();
                        c == "#[program]" || c.ends_with("::program]")
                    });
                    let mname = ch
                        .child_by_field_name("name")
                        .map(|n| node_text(n, src).trim().to_string())
                        .unwrap_or_default();
                    if is_prog && !mname.is_empty() {
                        if let Some(body) = ch.child_by_field_name("body") {
                            program_mods.push((mname, ch.start_position().row + 1, body));
                        }
                    } else if let Some(body) = ch.child_by_field_name("body") {
                        stack.push(body);
                    }
                    attrs.clear();
                }
                "function_item" => {
                    free_fns.push(ch);
                    attrs.clear();
                }
                "line_comment" | "block_comment" | "use_declaration" | "const_item" => {}
                _ => {
                    attrs.clear();
                }
            }
        }
    }

    let line_starts = build_line_starts(text);
    let raw_lines: Vec<&str> = text.lines().collect();

    // Extract instructions inside #[program] modules
    for (prog_name, prog_line, body) in program_mods {
        let mut fns = Vec::new();
        let mut bcur = body.walk();
        for ch in body.children(&mut bcur) {
            if ch.kind() == "function_item" && !in_ranges(ch.start_byte(), &non_code) {
                let (fi, cpis) = extract_anchor_fn(
                    ch,
                    src,
                    &prog_name,
                    rel_path,
                    &accounts_mut_map,
                    &non_code,
                    &line_starts,
                    &raw_lines,
                );
                if let Some(f) = fi {
                    fns.push(f);
                }
                out.cross_calls.extend(cpis);
            }
        }
        out.contracts.push(ContractNode {
            name: prog_name,
            kind: "anchor_program".to_string(),
            ecosystem: "anchor".to_string(),
            file: rel_path.to_string(),
            line: prog_line,
            bases: Vec::new(),
            state_vars: Vec::new(),
            functions: fns,
        });
    }

    // Extract free helper functions in Anchor instruction files (e.g. `instructions/withdraw.rs`)
    if !free_fns.is_empty() {
        let mod_name = Path::new(rel_path)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("anchor_mod")
            .to_string();
        let mut fns = Vec::new();
        for fnode in free_fns {
            let (fi, cpis) = extract_anchor_fn(
                fnode,
                src,
                &mod_name,
                rel_path,
                &accounts_mut_map,
                &non_code,
                &line_starts,
                &raw_lines,
            );
            let has_cpi = !cpis.is_empty();
            out.cross_calls.extend(cpis);
            if let Some(f) = fi {
                if has_cpi || !f.storage_writes.is_empty() || !f.storage_reads.is_empty() {
                    fns.push(f);
                }
            }
        }
        if !fns.is_empty() {
            out.contracts.push(ContractNode {
                name: mod_name,
                kind: "anchor_program".to_string(),
                ecosystem: "anchor".to_string(),
                file: rel_path.to_string(),
                line: fns[0].line,
                bases: Vec::new(),
                state_vars: Vec::new(),
                functions: fns,
            });
        }
    }

    out
}

fn extract_anchor_accounts_fields(
    struct_node: Node,
    src: &[u8],
) -> (Vec<StateVarInfo>, Vec<String>, Vec<String>) {
    let mut svs = Vec::new();
    let mut mut_names = Vec::new();
    let mut read_names = Vec::new();
    let Some(body) = struct_node.child_by_field_name("body") else {
        return (svs, mut_names, read_names);
    };
    let mut cur = body.walk();
    let mut field_attrs: Vec<String> = Vec::new();
    for ch in body.children(&mut cur) {
        match ch.kind() {
            "attribute_item" => field_attrs.push(node_text(ch, src).trim().to_string()),
            "field_declaration" => {
                // In tree-sitter-rust, field attributes can be children of field_declaration OR siblings
                let mut fcur = ch.walk();
                for sub in ch.children(&mut fcur) {
                    if sub.kind() == "attribute_item" {
                        field_attrs.push(node_text(sub, src).trim().to_string());
                    }
                }
                let fname = ch
                    .child_by_field_name("name")
                    .map(|n| node_text(n, src).trim().to_string())
                    .unwrap_or_default();
                let ftype = ch
                    .child_by_field_name("type")
                    .map(|n| {
                        node_text(n, src)
                            .split_whitespace()
                            .collect::<Vec<_>>()
                            .join(" ")
                    })
                    .unwrap_or_default();
                let is_mut = field_attrs.iter().any(|a| {
                    let low = a.to_ascii_lowercase();
                    low.contains("account(")
                        && (low.contains("mut") || low.contains("init") || low.contains("close"))
                });
                if !fname.is_empty() {
                    if is_mut {
                        mut_names.push(fname.clone());
                    } else {
                        read_names.push(fname.clone());
                    }
                    svs.push(StateVarInfo {
                        name: fname,
                        var_type: ftype,
                        line: ch.start_position().row + 1,
                        visibility: if is_mut {
                            "mut_account".to_string()
                        } else {
                            "account".to_string()
                        },
                    });
                }
                field_attrs.clear();
            }
            _ => {}
        }
    }
    (svs, mut_names, read_names)
}

fn extract_rust_struct_fields(struct_node: Node, src: &[u8], vis: &str) -> Vec<StateVarInfo> {
    let mut svs = Vec::new();
    let Some(body) = struct_node.child_by_field_name("body") else {
        return svs;
    };
    let mut cur = body.walk();
    for ch in body.children(&mut cur) {
        if ch.kind() == "field_declaration" {
            let fname = ch
                .child_by_field_name("name")
                .map(|n| node_text(n, src).trim().to_string())
                .unwrap_or_default();
            let ftype = ch
                .child_by_field_name("type")
                .map(|n| {
                    node_text(n, src)
                        .split_whitespace()
                        .collect::<Vec<_>>()
                        .join(" ")
                })
                .unwrap_or_default();
            if !fname.is_empty() {
                svs.push(StateVarInfo {
                    name: fname,
                    var_type: ftype,
                    line: ch.start_position().row + 1,
                    visibility: vis.to_string(),
                });
            }
        }
    }
    svs
}

#[allow(clippy::too_many_arguments)]
fn extract_anchor_fn(
    fnode: Node,
    src: &[u8],
    prog_name: &str,
    rel_path: &str,
    accounts_mut_map: &HashMap<String, (Vec<String>, Vec<String>)>,
    non_code: &[(usize, usize)],
    line_starts: &[usize],
    raw_lines: &[&str],
) -> (Option<ContractFnInfo>, Vec<CrossCallEdge>) {
    static CTX_RE: OnceLock<Regex> = OnceLock::new();
    static CPI_PATH_RE: OnceLock<Regex> = OnceLock::new();
    static CPI_CTX_RE: OnceLock<Regex> = OnceLock::new();
    static INVOKE_RE: OnceLock<Regex> = OnceLock::new();
    static SPL_CPI_RE: OnceLock<Regex> = OnceLock::new();

    let ctx_re = CTX_RE.get_or_init(|| {
        Regex::new(r"Context\s*<(?:'[A-Za-z_]+,\s*)*([A-Za-z_][A-Za-z0-9_]*)>").unwrap()
    });
    let cpi_path_re = CPI_PATH_RE.get_or_init(|| {
        Regex::new(
            r"\b([A-Za-z_][A-Za-z0-9_]*)::cpi::([A-Za-z_][A-Za-z0-9_]*)\s*(?:::<[^>]*>)?\s*\(",
        )
        .unwrap()
    });
    let cpi_ctx_re =
        CPI_CTX_RE.get_or_init(|| Regex::new(r"\bCpiContext::(new_with_signer|new)\s*\(").unwrap());
    let invoke_re = INVOKE_RE.get_or_init(|| {
        Regex::new(r"(?:\bsolana_program::program::)?\b(invoke_signed|invoke)\s*\(").unwrap()
    });
    let spl_cpi_re = SPL_CPI_RE.get_or_init(|| {
        Regex::new(r"\b(token|token_2022|token_interface|system_program|associated_token)::(transfer_checked|transfer|mint_to|burn|close_account|create|create_account)\s*\(").unwrap()
    });

    let fn_name = fnode
        .child_by_field_name("name")
        .map(|n| node_text(n, src).trim().to_string())
        .unwrap_or_default();
    if fn_name.is_empty() {
        return (None, Vec::new());
    }

    let params_txt = fnode
        .child_by_field_name("parameters")
        .map(|n| node_text(n, src))
        .unwrap_or("");

    let mut reads = BTreeSet::new();
    let mut writes = BTreeSet::new();
    let mut modifiers = Vec::new();
    if let Some(cap) = ctx_re.captures(params_txt) {
        let acc_struct = cap[1].to_string();
        modifiers.push(format!("Context<{acc_struct}>"));
        if let Some((muts, rds)) = accounts_mut_map.get(&acc_struct) {
            for m in muts {
                writes.insert(format!("{acc_struct}.{m}"));
            }
            for r in rds {
                reads.insert(format!("{acc_struct}.{r}"));
            }
        }
    }

    let mut cpis = Vec::new();

    if let Some(body) = fnode.child_by_field_name("body") {
        let bstart = body.start_byte();
        let btxt = node_text(body, src);

        let mut seen_cpi_lines: HashSet<(usize, String, String)> = HashSet::new();

        for cap in cpi_path_re.captures_iter(btxt) {
            let abs = bstart + cap.get(0).unwrap().start();
            if in_ranges(abs, non_code) {
                continue;
            }
            let target = cap[1].to_string();
            let meth = cap[2].to_string();
            let line = byte_to_line(line_starts, abs);
            if seen_cpi_lines.insert((line, target.clone(), meth.clone())) {
                cpis.push(CrossCallEdge {
                    from_contract: prog_name.to_string(),
                    from_fn: fn_name.clone(),
                    from_file: rel_path.to_string(),
                    line,
                    call_kind: "anchor_cpi".to_string(),
                    target_contract: target,
                    target_fn: meth,
                    resolved_impls: Vec::new(),
                    expr: raw_lines
                        .get(line.saturating_sub(1))
                        .map(|l| truncate_expr(l, 96))
                        .unwrap_or_default(),
                });
            }
        }

        let has_cpi_ctx = btxt.contains("CpiContext::new");
        if has_cpi_ctx {
            for cap in spl_cpi_re.captures_iter(btxt) {
                let abs = bstart + cap.get(0).unwrap().start();
                if in_ranges(abs, non_code) {
                    continue;
                }
                let target = cap[1].to_string();
                let meth = cap[2].to_string();
                let line = byte_to_line(line_starts, abs);
                if seen_cpi_lines.insert((line, target.clone(), meth.clone())) {
                    cpis.push(CrossCallEdge {
                        from_contract: prog_name.to_string(),
                        from_fn: fn_name.clone(),
                        from_file: rel_path.to_string(),
                        line,
                        call_kind: "anchor_cpi".to_string(),
                        target_contract: target,
                        target_fn: meth,
                        resolved_impls: Vec::new(),
                        expr: raw_lines
                            .get(line.saturating_sub(1))
                            .map(|l| truncate_expr(l, 96))
                            .unwrap_or_default(),
                    });
                }
            }
        }

        for cap in cpi_ctx_re.captures_iter(btxt) {
            let abs = bstart + cap.get(0).unwrap().start();
            if in_ranges(abs, non_code) {
                continue;
            }
            let meth = format!("CpiContext::{}", &cap[1]);
            let line = byte_to_line(line_starts, abs);
            if seen_cpi_lines.insert((line, "cpi_program".to_string(), meth.clone())) {
                cpis.push(CrossCallEdge {
                    from_contract: prog_name.to_string(),
                    from_fn: fn_name.clone(),
                    from_file: rel_path.to_string(),
                    line,
                    call_kind: "anchor_cpi".to_string(),
                    target_contract: "cpi_program".to_string(),
                    target_fn: meth,
                    resolved_impls: Vec::new(),
                    expr: raw_lines
                        .get(line.saturating_sub(1))
                        .map(|l| truncate_expr(l, 96))
                        .unwrap_or_default(),
                });
            }
        }

        for cap in invoke_re.captures_iter(btxt) {
            let abs = bstart + cap.get(0).unwrap().start();
            if in_ranges(abs, non_code) {
                continue;
            }
            let meth = cap[1].to_string();
            let line = byte_to_line(line_starts, abs);
            if seen_cpi_lines.insert((line, "solana_program".to_string(), meth.clone())) {
                cpis.push(CrossCallEdge {
                    from_contract: prog_name.to_string(),
                    from_fn: fn_name.clone(),
                    from_file: rel_path.to_string(),
                    line,
                    call_kind: "anchor_cpi".to_string(),
                    target_contract: "solana_program".to_string(),
                    target_fn: meth,
                    resolved_impls: Vec::new(),
                    expr: raw_lines
                        .get(line.saturating_sub(1))
                        .map(|l| truncate_expr(l, 96))
                        .unwrap_or_default(),
                });
            }
        }
    }

    let vis = if node_text(fnode, src).trim_start().starts_with("pub") {
        "pub"
    } else {
        "private"
    };
    (
        Some(ContractFnInfo {
            name: fn_name,
            line: fnode.start_position().row + 1,
            end_line: fnode.end_position().row + 1,
            visibility: vis.to_string(),
            mutability: String::new(),
            modifiers,
            has_reentrancy_guard: false,
            storage_reads: reads.into_iter().collect(),
            storage_writes: writes.into_iter().collect(),
        }),
        cpis,
    )
}

// ============================================================================
// ORCHESTRATION, INHERITANCE CLOSURE, FILTERING & MARKDOWN RENDERING
// ============================================================================

fn analyze_candidate_file(
    cand: &CandidateFile,
    anchor_cargo_cache: &HashMap<PathBuf, bool>,
) -> FileAnalysisOut {
    let Ok(text) = fs::read_to_string(&cand.abs_path) else {
        return FileAnalysisOut::default();
    };
    if text.len() > 2_000_000 {
        return FileAnalysisOut::default();
    }
    match cand.eco {
        EcoKind::Solidity => parse_solidity_file_pass1(&cand.rel_path, &text),
        EcoKind::Vyper => analyze_vyper_file(&cand.rel_path, &text),
        EcoKind::Move => analyze_move_file(&cand.rel_path, &text),
        EcoKind::RustCandidate => {
            let cargo_anchor = cand
                .abs_path
                .parent()
                .and_then(|p| anchor_cargo_cache.get(p))
                .copied()
                .unwrap_or(false);
            analyze_anchor_rust_file(&cand.rel_path, &text, cargo_anchor)
        }
    }
}

fn compute_transitive_bases(
    direct_bases: &HashMap<String, Vec<String>>,
) -> HashMap<String, HashSet<String>> {
    let mut out = HashMap::new();
    for name in direct_bases.keys() {
        let mut seen = HashSet::new();
        let mut q = VecDeque::new();
        if let Some(bs) = direct_bases.get(name) {
            for b in bs {
                if seen.insert(b.clone()) {
                    q.push_back(b.clone());
                }
            }
        }
        while let Some(cur) = q.pop_front() {
            if let Some(nexts) = direct_bases.get(&cur) {
                for n in nexts {
                    if n != name && seen.insert(n.clone()) {
                        q.push_back(n.clone());
                    }
                }
            }
        }
        out.insert(name.clone(), seen);
    }
    out
}

pub fn analyze_cross_contract(
    root: &Path,
    symbol_filter: Option<&str>,
    contract_filter: Option<&str>,
    depth: usize,
) -> CrossContractReport {
    let t0 = Instant::now();
    let depth = depth.clamp(1, 64);
    let (candidates, anchor_cargo_cache) = collect_candidates(root);

    let per_file: Vec<FileAnalysisOut> = if candidates.len() > 16 {
        let nthreads = std::thread::available_parallelism()
            .map(|n| n.get().min(8))
            .unwrap_or(4);
        let chunk_size = candidates.len().div_ceil(nthreads);
        std::thread::scope(|s| {
            let handles: Vec<_> = candidates
                .chunks(chunk_size)
                .map(|chunk| {
                    let cache_ref = &anchor_cargo_cache;
                    s.spawn(move || {
                        chunk
                            .iter()
                            .map(|c| analyze_candidate_file(c, cache_ref))
                            .collect::<Vec<_>>()
                    })
                })
                .collect();
            handles
                .into_iter()
                .flat_map(|h| h.join().unwrap_or_default())
                .collect()
        })
    } else {
        candidates
            .iter()
            .map(|c| analyze_candidate_file(c, &anchor_cargo_cache))
            .collect()
    };

    let mut scanned_files = 0usize;
    let mut eco_set: BTreeSet<String> = BTreeSet::new();
    let mut sol_contracts: Vec<SolParsedContract> = Vec::new();
    let mut sol_free_fns: Vec<SolFreeFnSource> = Vec::new();
    let mut vyper_fns: Vec<VyperFnSummary> = Vec::new();
    let mut contracts: Vec<ContractNode> = Vec::new();
    let mut cross_calls: Vec<CrossCallEdge> = Vec::new();
    let mut cei_hazards: Vec<CeiHazard> = Vec::new();
    let mut callbacks: Vec<CallbackEntry> = Vec::new();
    let mut interface_impls_set: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut sol_global_using: Vec<SolUsingBinding> = Vec::new();

    for f in per_file {
        if f.scanned {
            scanned_files += 1;
            if let Some(eco) = f.ecosystem {
                eco_set.insert(eco.to_string());
            }
        }
        sol_contracts.extend(f.sol_contracts);
        sol_free_fns.extend(f.sol_free_fns);
        for gb in f.sol_global_using {
            if !sol_global_using.contains(&gb) {
                sol_global_using.push(gb);
            }
        }
        vyper_fns.extend(f.vyper_fns);
        contracts.extend(f.contracts);
        cross_calls.extend(f.cross_calls);
        cei_hazards.extend(f.cei_hazards);
        callbacks.extend(f.callbacks);
        for (iface, imp) in f.explicit_impls {
            interface_impls_set.entry(iface).or_default().insert(imp);
        }
    }
    if !sol_global_using.is_empty() {
        for sc in &mut sol_contracts {
            for gb in &sol_global_using {
                if !sc.using_libs.contains(gb) {
                    sc.using_libs.push(gb.clone());
                }
            }
        }
    }

    if !vyper_fns.is_empty() {
        cei_hazards.extend(analyze_vyper_interproc_cei(&vyper_fns));
    }

    // Build global contract kind map, explicit cast targets & inheritance closure for Solidity
    let mut all_contract_kinds: HashMap<String, String> = HashMap::new();
    let mut direct_bases: HashMap<String, Vec<String>> = HashMap::new();
    let mut explicit_cast_targets: HashSet<String> = HashSet::new();
    for sc in &sol_contracts {
        all_contract_kinds.insert(sc.node.name.clone(), sc.node.kind.clone());
        direct_bases.insert(sc.node.name.clone(), sc.node.bases.clone());
        explicit_cast_targets.extend(sc.cast_targets.iter().cloned());
    }
    for c in &contracts {
        all_contract_kinds.insert(c.name.clone(), c.kind.clone());
    }
    let transitive_bases = compute_transitive_bases(&direct_bases);

    for sc in &sol_contracts {
        if sc.node.kind == "interface" {
            continue;
        }
        if let Some(tb) = transitive_bases.get(&sc.node.name) {
            for base in tb {
                let base_is_iface = match all_contract_kinds.get(base).map(String::as_str) {
                    Some("interface" | "vyper_interface" | "abstract contract") => true,
                    Some(_) => false,
                    None => explicit_cast_targets.contains(base),
                };
                if base_is_iface {
                    interface_impls_set
                        .entry(base.clone())
                        .or_default()
                        .insert(sc.node.name.clone());
                }
            }
        }
    }

    let interface_impls: BTreeMap<String, Vec<String>> = interface_impls_set
        .into_iter()
        .map(|(k, v)| (k, v.into_iter().collect()))
        .collect();

    // Solidity Pass 2 (now with complete interface_impls, inherited state variables & depth-4 inter-procedural CEI)
    if !sol_contracts.is_empty() {
        let (sol_calls, sol_cei, sol_cbs) = analyze_solidity_pass2(
            &mut sol_contracts,
            &sol_free_fns,
            &all_contract_kinds,
            &direct_bases,
            &transitive_bases,
            &interface_impls,
        );
        cross_calls.extend(sol_calls);
        cei_hazards.extend(sol_cei);
        callbacks.extend(sol_cbs);
        contracts.extend(sol_contracts.into_iter().map(|sc| sc.node));
    }

    // Backfill resolved_impls for Vyper/other calls referencing known interfaces
    for edge in &mut cross_calls {
        if edge.resolved_impls.is_empty() {
            if let Some(impls) = interface_impls.get(&edge.target_contract) {
                edge.resolved_impls = impls.clone();
            }
        }
    }

    // Build shared storage map across all contracts
    let mut shared_storage = build_shared_storage(&contracts, &transitive_bases);

    // Optional --contract / --symbol subgraph filtering (BFS up to `depth` hops)
    let filter_contract = contract_filter
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from);
    let filter_symbol = symbol_filter
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from);

    if filter_contract.is_some() || filter_symbol.is_some() {
        apply_subgraph_filter(
            filter_contract.as_deref(),
            filter_symbol.as_deref(),
            depth,
            &interface_impls,
            &mut contracts,
            &mut cross_calls,
            &mut shared_storage,
            &mut cei_hazards,
            &mut callbacks,
        );
    }

    // Deterministic sorting
    contracts.sort_by(|a, b| {
        a.file
            .cmp(&b.file)
            .then(a.line.cmp(&b.line))
            .then(a.name.cmp(&b.name))
    });
    cross_calls.sort_by(|a, b| {
        a.from_file
            .cmp(&b.from_file)
            .then(a.line.cmp(&b.line))
            .then(a.target_contract.cmp(&b.target_contract))
            .then(a.target_fn.cmp(&b.target_fn))
    });
    // Sort CEI hazards: unguarded high-severity first, then file/line
    cei_hazards.sort_by(|a, b| {
        a.has_reentrancy_guard
            .cmp(&b.has_reentrancy_guard)
            .then(a.file.cmp(&b.file))
            .then(a.interaction_line.cmp(&b.interaction_line))
            .then(a.state_write_line.cmp(&b.state_write_line))
    });
    callbacks.sort_by(|a, b| a.file.cmp(&b.file).then(a.line.cmp(&b.line)));
    shared_storage.sort_by(|a, b| {
        (b.writers.len() + b.readers.len())
            .cmp(&(a.writers.len() + a.readers.len()))
            .then(a.contract.cmp(&b.contract))
            .then(a.state_var.cmp(&b.state_var))
    });

    let unguarded_cei = cei_hazards
        .iter()
        .filter(|h| !h.has_reentrancy_guard)
        .count();
    let inter_proc_cei = cei_hazards.iter().filter(|h| h.inter_procedural).count();
    let unguarded_inter_proc_cei = cei_hazards
        .iter()
        .filter(|h| h.inter_procedural && !h.has_reentrancy_guard)
        .count();
    let summary = CrossContractSummary {
        total_contracts: contracts
            .iter()
            .filter(|c| !matches!(c.kind.as_str(), "interface" | "vyper_interface" | "library"))
            .count(),
        total_interfaces: contracts
            .iter()
            .filter(|c| matches!(c.kind.as_str(), "interface" | "vyper_interface"))
            .count(),
        total_libraries: contracts.iter().filter(|c| c.kind == "library").count(),
        total_functions: contracts.iter().map(|c| c.functions.len()).sum(),
        total_state_vars: contracts.iter().map(|c| c.state_vars.len()).sum(),
        total_cross_calls: cross_calls.len(),
        total_cei_hazards: cei_hazards.len(),
        unguarded_cei_hazards: unguarded_cei,
        guarded_cei_hazards: cei_hazards.len().saturating_sub(unguarded_cei),
        inter_procedural_cei_hazards: inter_proc_cei,
        unguarded_inter_procedural_cei_hazards: unguarded_inter_proc_cei,
        total_callbacks: callbacks.len(),
        total_shared_storage: shared_storage.len(),
    };

    let raw_ms = (t0.elapsed().as_secs_f64() * 1000.0 * 10.0).round() / 10.0;
    let elapsed_ms = if raw_ms.is_finite() { raw_ms } else { 0.0 };

    CrossContractReport {
        root: root.to_string_lossy().replace('\\', "/"),
        elapsed_ms,
        scanned_files,
        ecosystems: eco_set.into_iter().collect(),
        filter_contract,
        filter_symbol,
        depth,
        contracts,
        interface_impls,
        cross_calls,
        shared_storage,
        cei_hazards,
        callbacks,
        summary,
    }
}

fn build_shared_storage(
    contracts: &[ContractNode],
    transitive_bases: &HashMap<String, HashSet<String>>,
) -> Vec<SharedStorageSlot> {
    let mut slots: BTreeMap<(String, String), SharedStorageSlot> = BTreeMap::new();
    let mut known_owners: HashSet<String> = HashSet::new();

    for c in contracts {
        known_owners.insert(c.name.clone());
        for sv in &c.state_vars {
            let key = (c.name.clone(), sv.name.clone());
            slots.insert(
                key,
                SharedStorageSlot {
                    contract: c.name.clone(),
                    state_var: sv.name.clone(),
                    var_type: sv.var_type.clone(),
                    file: c.file.clone(),
                    line: sv.line,
                    readers: Vec::new(),
                    writers: Vec::new(),
                },
            );
        }
    }

    for c in contracts {
        let bases = transitive_bases.get(&c.name);
        for f in &c.functions {
            let f_label = format!("{}.{}", c.name, f.name);
            for r in &f.storage_reads {
                if let Some(slot) =
                    find_storage_slot_mut(&mut slots, &known_owners, &c.name, bases, r)
                {
                    if !slot.readers.contains(&f_label) {
                        slot.readers.push(f_label.clone());
                    }
                }
            }
            for w in &f.storage_writes {
                if let Some(slot) =
                    find_storage_slot_mut(&mut slots, &known_owners, &c.name, bases, w)
                {
                    if !slot.writers.contains(&f_label) {
                        slot.writers.push(f_label.clone());
                    }
                }
            }
        }
    }

    slots
        .into_values()
        .filter(|s| !s.readers.is_empty() || !s.writers.is_empty())
        .collect()
}

fn find_storage_slot_mut<'a>(
    slots: &'a mut BTreeMap<(String, String), SharedStorageSlot>,
    known_owners: &HashSet<String>,
    contract: &str,
    bases: Option<&HashSet<String>>,
    var_ref: &str,
) -> Option<&'a mut SharedStorageSlot> {
    // Handle `AccountsStruct.field` (Anchor) only when `owner` is a known contract/Accounts struct
    if let Some((owner, field)) = var_ref.split_once('.') {
        if known_owners.contains(owner) {
            let key = (owner.to_string(), field.to_string());
            if slots.contains_key(&key) {
                return slots.get_mut(&key);
            }
        }
        return None;
    }
    let own_key = (contract.to_string(), var_ref.to_string());
    if slots.contains_key(&own_key) {
        return slots.get_mut(&own_key);
    }
    if let Some(bs) = bases {
        for b in bs {
            let bkey = (b.clone(), var_ref.to_string());
            if slots.contains_key(&bkey) {
                return slots.get_mut(&bkey);
            }
        }
    }
    None
}

fn is_synthetic_target(name: &str) -> bool {
    name.starts_with('<') || matches!(name, "address" | "cpi_program" | "solana_program" | "super")
}

#[allow(clippy::too_many_arguments)]
fn apply_subgraph_filter(
    contract_filter: Option<&str>,
    symbol_filter: Option<&str>,
    depth: usize,
    interface_impls: &BTreeMap<String, Vec<String>>,
    contracts: &mut Vec<ContractNode>,
    cross_calls: &mut Vec<CrossCallEdge>,
    shared_storage: &mut Vec<SharedStorageSlot>,
    cei_hazards: &mut Vec<CeiHazard>,
    callbacks: &mut Vec<CallbackEntry>,
) {
    let mut seed_contracts: HashSet<String> = HashSet::new();
    let mut seed_fns: HashSet<(String, String)> = HashSet::new();

    // Support qualified `Contract.fn` inside `--symbol`
    let (sym_contract_hint, sym_fn_name) = match symbol_filter {
        Some(s) => match s.split_once('.') {
            Some((c, f)) => (Some(c.to_ascii_lowercase()), Some(f.to_ascii_lowercase())),
            None => (None, Some(s.to_ascii_lowercase())),
        },
        None => (None, None),
    };
    let cf_low = contract_filter
        .map(|s| s.to_ascii_lowercase())
        .or(sym_contract_hint);

    for c in contracts.iter() {
        let c_match = cf_low
            .as_ref()
            .map(|cf| {
                c.name.to_ascii_lowercase() == *cf
                    || c.name.to_ascii_lowercase().ends_with(&format!("::{cf}"))
            })
            .unwrap_or(true);
        if !c_match {
            continue;
        }
        if let Some(ref sf) = sym_fn_name {
            for f in &c.functions {
                if f.name.to_ascii_lowercase() == *sf {
                    seed_contracts.insert(c.name.clone());
                    seed_fns.insert((c.name.clone(), f.name.clone()));
                }
            }
        } else {
            seed_contracts.insert(c.name.clone());
            for f in &c.functions {
                seed_fns.insert((c.name.clone(), f.name.clone()));
            }
        }
    }

    // Pre-build adjacency indexes for O(V + E) BFS up to clamped `depth` hops
    let max_depth = depth.clamp(1, 64);
    let mut outgoing: HashMap<String, Vec<usize>> = HashMap::new();
    let mut incoming: HashMap<String, Vec<usize>> = HashMap::new();
    for (idx, e) in cross_calls.iter().enumerate() {
        outgoing
            .entry(e.from_contract.clone())
            .or_default()
            .push(idx);
        if !is_synthetic_target(&e.target_contract) {
            incoming
                .entry(e.target_contract.clone())
                .or_default()
                .push(idx);
        }
        for imp in &e.resolved_impls {
            if !is_synthetic_target(imp) {
                incoming.entry(imp.clone()).or_default().push(idx);
            }
        }
    }

    let mut reachable_contracts = seed_contracts.clone();
    let mut reachable_fns = seed_fns.clone();
    let mut frontier_contracts: VecDeque<(String, usize)> =
        seed_contracts.iter().map(|c| (c.clone(), 0)).collect();

    while let Some((cur, d)) = frontier_contracts.pop_front() {
        if d >= max_depth {
            continue;
        }
        if let Some(out_edges) = outgoing.get(&cur) {
            for &idx in out_edges {
                let e = &cross_calls[idx];
                let from_matches = if sym_fn_name.is_some() && d == 0 {
                    reachable_fns.contains(&(e.from_contract.clone(), e.from_fn.clone()))
                } else {
                    true
                };
                if from_matches {
                    if !is_synthetic_target(&e.target_contract) {
                        if reachable_contracts.insert(e.target_contract.clone()) {
                            frontier_contracts.push_back((e.target_contract.clone(), d + 1));
                        }
                        reachable_fns.insert((e.target_contract.clone(), e.target_fn.clone()));
                    }
                    for imp in &e.resolved_impls {
                        if reachable_contracts.insert(imp.clone()) {
                            frontier_contracts.push_back((imp.clone(), d + 1));
                        }
                        reachable_fns.insert((imp.clone(), e.target_fn.clone()));
                    }
                    if let Some(impls) = interface_impls.get(&e.target_contract) {
                        for imp in impls {
                            if reachable_contracts.insert(imp.clone()) {
                                frontier_contracts.push_back((imp.clone(), d + 1));
                            }
                        }
                    }
                }
            }
        }
        if let Some(in_edges) = incoming.get(&cur) {
            for &idx in in_edges {
                let e = &cross_calls[idx];
                let fn_ok = if sym_fn_name.is_some() && d == 0 {
                    sym_fn_name
                        .as_deref()
                        .map(|sf| e.target_fn.to_ascii_lowercase() == sf)
                        .unwrap_or(true)
                } else {
                    true
                };
                if fn_ok {
                    if reachable_contracts.insert(e.from_contract.clone()) {
                        frontier_contracts.push_back((e.from_contract.clone(), d + 1));
                    }
                    reachable_fns.insert((e.from_contract.clone(), e.from_fn.clone()));
                }
            }
        }
    }

    contracts.retain(|c| reachable_contracts.contains(&c.name));
    if sym_fn_name.is_some() {
        for c in contracts.iter_mut() {
            if seed_contracts.contains(&c.name) {
                c.functions
                    .retain(|f| reachable_fns.contains(&(c.name.clone(), f.name.clone())));
            }
        }
    }
    cross_calls.retain(|e| {
        if sym_fn_name.is_some() {
            reachable_fns.contains(&(e.from_contract.clone(), e.from_fn.clone()))
                || reachable_fns.contains(&(e.target_contract.clone(), e.target_fn.clone()))
                || e.resolved_impls
                    .iter()
                    .any(|imp| reachable_fns.contains(&(imp.clone(), e.target_fn.clone())))
        } else {
            reachable_contracts.contains(&e.from_contract)
                || reachable_contracts.contains(&e.target_contract)
                || e.resolved_impls
                    .iter()
                    .any(|imp| reachable_contracts.contains(imp))
        }
    });
    cei_hazards.retain(|h| {
        if let Some(ref sf) = sym_fn_name {
            reachable_fns.contains(&(h.contract.clone(), h.fn_name.clone()))
                || h.interaction_chain
                    .iter()
                    .chain(h.state_write_chain.iter())
                    .any(|hop| {
                        hop.rsplit('.')
                            .next()
                            .unwrap_or(hop.as_str())
                            .eq_ignore_ascii_case(sf)
                    })
        } else {
            reachable_contracts.contains(&h.contract)
        }
    });
    callbacks.retain(|cb| reachable_contracts.contains(&cb.contract));
    shared_storage.retain(|s| {
        reachable_contracts.contains(&s.contract)
            || s.readers.iter().any(|r| {
                r.split('.')
                    .next()
                    .map(|c| reachable_contracts.contains(c))
                    .unwrap_or(false)
            })
            || s.writers.iter().any(|w| {
                w.split('.')
                    .next()
                    .map(|c| reachable_contracts.contains(c))
                    .unwrap_or(false)
            })
    });
}

pub fn render_cross_contract_md(rep: &CrossContractReport) -> String {
    let mut out = String::new();
    let ecos = if rep.ecosystems.is_empty() {
        "none".to_string()
    } else {
        rep.ecosystems.join(",")
    };
    out.push_str(&format!(
        "# CROSS-CONTRACT TRACE `{}` ({ecos} | {} files | {:.1}ms)\n",
        rep.root, rep.scanned_files, rep.elapsed_ms
    ));
    if rep.filter_contract.is_some() || rep.filter_symbol.is_some() {
        out.push_str(&format!(
            "Filter: contract={} symbol={} depth={}\n",
            rep.filter_contract.as_deref().unwrap_or("*"),
            rep.filter_symbol.as_deref().unwrap_or("*"),
            rep.depth
        ));
    }
    let s = &rep.summary;
    out.push_str(&format!(
        "Summary: {} contracts, {} interfaces, {} libraries, {} functions, {} mutable state vars | {} cross-calls | {} CEI hazards ({} unguarded, {} guarded, {} inter-procedural, {} unguarded inter-procedural) | {} callbacks\n",
        s.total_contracts,
        s.total_interfaces,
        s.total_libraries,
        s.total_functions,
        s.total_state_vars,
        s.total_cross_calls,
        s.total_cei_hazards,
        s.unguarded_cei_hazards,
        s.guarded_cei_hazards,
        s.inter_procedural_cei_hazards,
        s.unguarded_inter_procedural_cei_hazards,
        s.total_callbacks
    ));

    if !rep.cei_hazards.is_empty() {
        if rep.cei_hazards.len() < s.total_cei_hazards {
            out.push_str(&format!(
                "\n## CEI Reentrancy Hazards (filtered: showing {} of {} total)\n",
                rep.cei_hazards.len(),
                s.total_cei_hazards
            ));
        } else {
            out.push_str("\n## CEI Reentrancy Hazards\n");
        }
        for h in rep.cei_hazards.iter().take(40) {
            let tag = if h.has_reentrancy_guard {
                "GUARDED"
            } else {
                "HIGH/UNGUARDED"
            };
            let scope = if h.inter_procedural {
                " [inter-proc]"
            } else {
                ""
            };
            let int_loc = if !h.interaction_file.is_empty() && h.interaction_file != h.file {
                format!("{}:L{}", h.interaction_file, h.interaction_line)
            } else {
                format!("{}:L{}", h.file, h.interaction_line)
            };
            let wr_loc =
                if !h.state_write_file.is_empty() && h.state_write_file != h.interaction_file {
                    format!("{}:L{}", h.state_write_file, h.state_write_line)
                } else {
                    format!("L{}", h.state_write_line)
                };
            let guard_note = if !h.guard_modifiers.is_empty() {
                format!(" (guard: `{}`)", h.guard_modifiers.join(", "))
            } else {
                String::new()
            };
            let witness_note = if h.inter_procedural && !h.witness_path.is_empty() {
                format!(" | witness: `{}`", h.witness_path)
            } else {
                String::new()
            };
            out.push_str(&format!(
                "- [{tag}]{scope} `{}.{}` ({int_loc} -> {wr_loc}) writes `{}` after `{}`{guard_note}{witness_note}\n",
                h.contract,
                h.fn_name,
                h.state_var,
                h.interaction_expr
            ));
        }
        if rep.cei_hazards.len() > 40 {
            out.push_str(&format!(
                "... +{} more CEI hazards\n",
                rep.cei_hazards.len() - 40
            ));
        }
    }

    if !rep.interface_impls.is_empty() {
        out.push_str("\n## Interface -> Implementations\n");
        for (iface, impls) in rep.interface_impls.iter().take(30) {
            out.push_str(&format!("- `{iface}` -> {}\n", impls.join(", ")));
        }
        if rep.interface_impls.len() > 30 {
            out.push_str(&format!(
                "... +{} more interface bindings\n",
                rep.interface_impls.len() - 30
            ));
        }
    }

    if !rep.cross_calls.is_empty() {
        out.push_str("\n## Cross-Contract Call Graph\n");
        for e in rep.cross_calls.iter().take(60) {
            let impl_str = if e.resolved_impls.is_empty() {
                String::new()
            } else {
                format!(" [impls: {}]", e.resolved_impls.join(", "))
            };
            out.push_str(&format!(
                "- `{}.{}` ({}:{}) --({})--> `{}.{}`{}\n",
                e.from_contract,
                e.from_fn,
                e.from_file,
                e.line,
                e.call_kind,
                e.target_contract,
                e.target_fn,
                impl_str
            ));
        }
        if rep.cross_calls.len() > 60 {
            out.push_str(&format!(
                "... +{} more cross-contract edges\n",
                rep.cross_calls.len() - 60
            ));
        }
    }

    if !rep.shared_storage.is_empty() {
        out.push_str("\n## Storage State Map\n");
        for slot in rep.shared_storage.iter().take(40) {
            out.push_str(&format!(
                "- `{}.{}` (`{}` @ {}:{}) | W:[{}] R:[{}]\n",
                slot.contract,
                slot.state_var,
                slot.var_type,
                slot.file,
                slot.line,
                slot.writers.join(", "),
                slot.readers.join(", ")
            ));
        }
        if rep.shared_storage.len() > 40 {
            out.push_str(&format!(
                "... +{} more storage slots\n",
                rep.shared_storage.len() - 40
            ));
        }
    }

    if !rep.callbacks.is_empty() {
        out.push_str("\n## Callback & Hook Entrypoints\n");
        for cb in rep.callbacks.iter().take(30) {
            let g = if cb.has_reentrancy_guard {
                "guarded"
            } else {
                "unguarded"
            };
            out.push_str(&format!(
                "- `{}.{}` ({}, {g}) @ {}:{}\n",
                cb.contract, cb.fn_name, cb.kind, cb.file, cb.line
            ));
        }
        if rep.callbacks.len() > 30 {
            out.push_str(&format!(
                "... +{} more callbacks\n",
                rep.callbacks.len() - 30
            ));
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_tmp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("ap_xcontract_{tag}_{nanos}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn solidity_interface_impl_inheritance_storage_cei_and_callbacks() {
        let dir = make_tmp_dir("sol");
        fs::write(
            dir.join("IVault.sol"),
            r#"// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IVault {
    function deposit(uint256 amount) external;
    function withdraw(uint256 amount) external;
}

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
}
"#,
        )
        .unwrap();

        fs::write(
            dir.join("Vault.sol"),
            r#"// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

abstract contract BaseVault {
    uint256 public constant MAX_FEE = 1000;
    address public immutable factory;
    mapping(address => uint256) public balances;
    uint256 public totalAssets;

    modifier nonReentrant() {
        _;
    }

    function _hookDeposit(uint256 amount) internal virtual {
        totalAssets += amount;
    }
}

contract Vault is BaseVault, IVault {
    IERC20 public asset;

    function deposit(uint256 amount) external override {
        balances[msg.sender] += amount;
        super._hookDeposit(amount);
    }

    function withdrawUnsafe(uint256 amount) external {
        uint256 bal = balances[msg.sender];
        require(bal >= amount, "low");
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "fail");
        balances[msg.sender] -= amount;
        totalAssets -= amount;
    }

    function withdrawSafe(uint256 amount) external nonReentrant {
        asset.transfer(msg.sender, amount);
        balances[msg.sender] -= amount;
    }

    function previewBalance(address user) external view returns (uint256) {
        return balances[user];
    }

    function localShadowOnly() external {
        uint256 balances = 1;
        balances += 2;
        asset.transfer(msg.sender, balances);
    }

    receive() external payable {}
    function onFlashLoan(address, address, uint256, uint256, bytes calldata) external returns (bytes32) {
        return bytes32(0);
    }
}

contract Router {
    function zap(address vaultAddr, uint256 amt) external {
        IVault(vaultAddr).deposit(amt);
    }
}
"#,
        )
        .unwrap();

        let rep = analyze_cross_contract(&dir, None, None, 3);
        assert_eq!(rep.ecosystems, vec!["solidity"]);
        assert_eq!(
            rep.interface_impls.get("IVault"),
            Some(&vec!["Vault".to_string()])
        );

        // constant/immutable MUST be excluded from mutable state vars
        let base = rep
            .contracts
            .iter()
            .find(|c| c.name == "BaseVault")
            .unwrap();
        let sv_names: Vec<&str> = base.state_vars.iter().map(|v| v.name.as_str()).collect();
        assert!(sv_names.contains(&"balances"));
        assert!(sv_names.contains(&"totalAssets"));
        assert!(!sv_names.contains(&"MAX_FEE"), "constant must be excluded");
        assert!(!sv_names.contains(&"factory"), "immutable must be excluded");

        // Cross-contract calls: interface cast with resolved impls, super call, low-level call, state_var call
        assert!(rep.cross_calls.iter().any(|e| e.from_contract == "Router"
            && e.call_kind == "interface_cast"
            && e.target_contract == "IVault"
            && e.target_fn == "deposit"
            && e.resolved_impls == vec!["Vault".to_string()]));
        assert!(rep.cross_calls.iter().any(|e| e.from_contract == "Vault"
            && e.call_kind == "super_call"
            && e.target_fn == "_hookDeposit"));
        assert!(rep.cross_calls.iter().any(|e| e.from_contract == "Vault"
            && e.from_fn == "withdrawUnsafe"
            && e.call_kind == "low_level_call"
            && e.target_fn == "call"));
        assert!(rep.cross_calls.iter().any(|e| e.from_contract == "Vault"
            && e.from_fn == "withdrawSafe"
            && e.call_kind == "state_var_call"
            && e.target_contract == "IERC20"
            && e.target_fn == "transfer"));

        // CEI hazards: withdrawUnsafe -> high/unguarded on balances & totalAssets; withdrawSafe -> guarded; localShadowOnly -> 0 hazards
        let unsafe_hazards: Vec<&CeiHazard> = rep
            .cei_hazards
            .iter()
            .filter(|h| h.fn_name == "withdrawUnsafe")
            .collect();
        assert_eq!(unsafe_hazards.len(), 2);
        assert!(unsafe_hazards
            .iter()
            .all(|h| !h.has_reentrancy_guard && h.severity == "high"));

        let safe_hazards: Vec<&CeiHazard> = rep
            .cei_hazards
            .iter()
            .filter(|h| h.fn_name == "withdrawSafe")
            .collect();
        assert_eq!(safe_hazards.len(), 1);
        assert!(safe_hazards[0].has_reentrancy_guard);
        assert_eq!(safe_hazards[0].severity, "guarded");

        assert!(
            !rep.cei_hazards
                .iter()
                .any(|h| h.fn_name == "localShadowOnly"),
            "local variable shadowing state var must not trigger CEI"
        );

        // Callbacks: receive + onFlashLoan
        assert!(rep
            .callbacks
            .iter()
            .any(|cb| cb.contract == "Vault" && cb.fn_name == "receive" && cb.kind == "receive"));
        assert!(rep.callbacks.iter().any(|cb| cb.contract == "Vault"
            && cb.fn_name == "onFlashLoan"
            && cb.kind == "flash_loan"));

        // Shared storage map tracks cross-function readers & writers
        let bal_slot = rep
            .shared_storage
            .iter()
            .find(|s| s.state_var == "balances")
            .unwrap();
        assert!(bal_slot.writers.iter().any(|w| w == "Vault.withdrawUnsafe"));
        assert!(bal_slot.readers.iter().any(|r| r == "Vault.previewBalance"));

        // JSON schema verification (including `fn` rename on CeiHazard)
        let j = serde_json::to_value(&rep).unwrap();
        assert_eq!(j["cei_hazards"][0]["fn"], "withdrawUnsafe");
        assert!(j["cei_hazards"][0]["interaction_line"].as_u64().unwrap() > 0);
        assert!(j["cei_hazards"][0]["state_write_line"].as_u64().unwrap() > 0);

        // --contract and --symbol filters
        let filtered = analyze_cross_contract(&dir, Some("zap"), Some("Router"), 2);
        assert!(filtered.contracts.iter().any(|c| c.name == "Router"));
        assert!(filtered.contracts.iter().any(|c| c.name == "Vault"));
        assert!(filtered.cross_calls.iter().any(|e| e.from_fn == "zap"));

        let md = render_cross_contract_md(&rep);
        assert!(md.contains("CEI Reentrancy Hazards"));
        assert!(md.contains("Interface -> Implementations"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn solidity_if_else_mutually_exclusive_no_false_cei() {
        let dir = make_tmp_dir("sol_ifelse");
        fs::write(
            dir.join("Branch.sol"),
            r#"pragma solidity ^0.8.20;
contract Branch {
    uint256 public count;
    function act(bool externalMode, address target) external {
        if (externalMode) {
            (bool ok,) = target.call("");
            require(ok);
        } else {
            count += 1;
        }
    }
}
"#,
        )
        .unwrap();
        let rep = analyze_cross_contract(&dir, None, None, 3);
        assert!(
            rep.cei_hazards.is_empty(),
            "mutually exclusive if/else branches must not trigger CEI"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn vyper_implements_extcall_storage_and_cei() {
        let dir = make_tmp_dir("vyper");
        fs::write(
            dir.join("Vault.vy"),
            r#"# @version ^0.4.0
interface IERC20:
    def transfer(to: address, amount: uint256) -> bool: nonpayable

implements: IERC20
uses: ownable
initializes: ownable

FEE_BPS: constant(uint256) = 30
OWNER: public(immutable(address))
token: public(IERC20)
balances: public(HashMap[address, uint256])

@external
def withdraw_unsafe(amount: uint256):
    bal: uint256 = self.balances[msg.sender]
    assert bal >= amount
    extcall self.token.transfer(msg.sender, amount)
    self.balances[msg.sender] -= amount

@external
@nonreentrant
def withdraw_guarded(amount: uint256):
    raw_call(msg.sender, b"", value=amount)
    self.balances[msg.sender] -= amount

@view
@external
def balance_of(user: address) -> uint256:
    return self.balances[user]
"#,
        )
        .unwrap();

        let rep = analyze_cross_contract(&dir, None, None, 3);
        assert_eq!(rep.ecosystems, vec!["vyper"]);
        assert_eq!(
            rep.interface_impls.get("IERC20"),
            Some(&vec!["Vault".to_string()])
        );

        let vault = rep.contracts.iter().find(|c| c.name == "Vault").unwrap();
        let svs: Vec<&str> = vault.state_vars.iter().map(|s| s.name.as_str()).collect();
        assert!(svs.contains(&"balances"));
        assert!(svs.contains(&"token"));
        assert!(!svs.contains(&"FEE_BPS"));
        assert!(!svs.contains(&"OWNER"));
        assert!(vault.bases.iter().any(|b| b == "ownable"));

        assert!(rep
            .cross_calls
            .iter()
            .any(|e| e.call_kind == "vyper_extcall"
                && e.target_contract == "IERC20"
                && e.target_fn == "transfer"));
        assert!(rep
            .cross_calls
            .iter()
            .any(|e| e.call_kind == "vyper_raw_call" && e.target_fn == "raw_call"));

        let unguarded = rep
            .cei_hazards
            .iter()
            .find(|h| h.fn_name == "withdraw_unsafe")
            .unwrap();
        assert!(!unguarded.has_reentrancy_guard);
        assert_eq!(unguarded.state_var, "balances");

        let guarded = rep
            .cei_hazards
            .iter()
            .find(|h| h.fn_name == "withdraw_guarded")
            .unwrap();
        assert!(guarded.has_reentrancy_guard);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn move_cross_module_and_resource_mutations() {
        let dir = make_tmp_dir("move");
        fs::write(
            dir.join("vault.move"),
            r#"module defi::vault {
    use defi::treasury as tr;

    struct VaultState has key, store {
        total: u64,
    }

    public entry fun settle(admin: &signer, addr: address, amt: u64) {
        let st = borrow_global_mut<VaultState>(addr);
        st.total = st.total - amt;
        tr::payout<u64>(admin, amt);
        move_to<VaultState>(admin, VaultState { total: amt });
    }
}
"#,
        )
        .unwrap();

        let rep = analyze_cross_contract(&dir, None, None, 3);
        assert_eq!(rep.ecosystems, vec!["move"]);
        let m = rep
            .contracts
            .iter()
            .find(|c| c.name == "defi::vault")
            .unwrap();
        assert!(m.state_vars.iter().any(|v| v.name == "VaultState"));
        assert!(rep
            .cross_calls
            .iter()
            .any(|e| e.call_kind == "move_cross_module"
                && e.target_contract == "treasury"
                && e.target_fn == "payout"));
        assert!(rep
            .cross_calls
            .iter()
            .any(|e| e.call_kind == "move_resource_mutate"
                && e.target_contract == "VaultState"
                && e.target_fn == "borrow_global_mut"));
        assert!(rep
            .cross_calls
            .iter()
            .any(|e| e.call_kind == "move_resource_mutate"
                && e.target_contract == "VaultState"
                && e.target_fn == "move_to"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn anchor_cpi_and_ordinary_rust_zero_false_positives() {
        // 1. Ordinary Rust crate mentioning anchor strings in comments/strings -> ZERO matches
        let ordinary_dir = make_tmp_dir("ordinary_rs");
        fs::write(
            ordinary_dir.join("Cargo.toml"),
            "[package]\nname = \"plain\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        fs::write(
            ordinary_dir.join("lib.rs"),
            r#"//! Doc comment mentioning anchor_lang #[program] CpiContext::new invoke_signed
pub fn helper() -> &'static str {
    let _s = "use anchor_lang::prelude::*; #[derive(Accounts)]";
    "ok"
}
"#,
        )
        .unwrap();

        let ord_rep = analyze_cross_contract(&ordinary_dir, None, None, 3);
        assert_eq!(ord_rep.scanned_files, 0);
        assert!(ord_rep.contracts.is_empty());
        assert!(ord_rep.cross_calls.is_empty());
        assert!(ord_rep.ecosystems.is_empty());

        // 2. Real Solana / Anchor program -> full extraction
        let anchor_dir = make_tmp_dir("anchor_rs");
        fs::write(
            anchor_dir.join("Cargo.toml"),
            "[package]\nname = \"vault_prog\"\nversion = \"0.1.0\"\n[dependencies]\nanchor-lang = \"0.30\"\n",
        )
        .unwrap();
        fs::write(
            anchor_dir.join("lib.rs"),
            r#"use anchor_lang::prelude::*;

#[program]
pub mod vault_program {
    use super::*;

    pub fn withdraw(ctx: Context<Withdraw>, amount: u64) -> Result<()> {
        let cpi_ctx = CpiContext::new_with_signer(
            ctx.accounts.token_program.to_account_info(),
            Transfer {},
            &[],
        );
        vault_cpi::cpi::execute_transfer(cpi_ctx, amount)?;
        Ok(())
    }
}

#[derive(Accounts)]
pub struct Withdraw<'info> {
    #[account(mut)]
    pub vault: Account<'info, VaultAccount>,
    pub authority: Signer<'info>,
    pub token_program: Program<'info, Token>,
}

#[account]
pub struct VaultAccount {
    pub total_deposited: u64,
}
"#,
        )
        .unwrap();

        let anc_rep = analyze_cross_contract(&anchor_dir, None, None, 3);
        assert_eq!(anc_rep.ecosystems, vec!["anchor"]);
        assert!(anc_rep
            .contracts
            .iter()
            .any(|c| c.name == "vault_program" && c.kind == "anchor_program"));
        assert!(anc_rep
            .contracts
            .iter()
            .any(|c| c.name == "Withdraw" && c.kind == "anchor_accounts"));
        assert!(anc_rep
            .contracts
            .iter()
            .any(|c| c.name == "VaultAccount" && c.kind == "anchor_state"));
        let w_acc = anc_rep
            .contracts
            .iter()
            .find(|c| c.name == "Withdraw")
            .unwrap();
        assert!(w_acc
            .state_vars
            .iter()
            .any(|v| v.name == "vault" && v.visibility == "mut_account"));
        assert!(anc_rep
            .cross_calls
            .iter()
            .any(|e| e.call_kind == "anchor_cpi"
                && e.target_contract == "vault_cpi"
                && e.target_fn == "execute_transfer"));
        assert!(anc_rep
            .cross_calls
            .iter()
            .any(|e| e.call_kind == "anchor_cpi" && e.target_fn == "CpiContext::new_with_signer"));

        let _ = fs::remove_dir_all(&ordinary_dir);
        let _ = fs::remove_dir_all(&anchor_dir);
    }

    #[test]
    fn solidity_storage_pointer_alias_base_call_and_library_distinction() {
        let dir = make_tmp_dir("sol_alias_lib");
        fs::write(
            dir.join("Pool.sol"),
            r#"// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

library MathLib {
    function mulDiv(uint256 a, uint256 b, uint256 c) internal pure returns (uint256) {
        return (a * b) / c;
    }
}

library SafeERC20 {
    function safeTransfer(address token, address to, uint256 amt) internal {
        (bool ok, ) = token.call(abi.encodeWithSignature("transfer(address,uint256)", to, amt));
        require(ok);
    }
}

contract BasePool {
    function _settle(uint256 x) internal virtual returns (uint256) {
        return x;
    }
}

contract Pool is BasePool {
    using SafeERC20 for address;
    struct Position { uint256 amount; }
    mapping(address => Position) public positions;
    address public token;

    function pureMathThenWrite(uint256 a) external {
        uint256 v = MathLib.mulDiv(a, 2, 1);
        uint256 s = BasePool._settle(v);
        positions[msg.sender].amount = s;
    }

    function storageAliasReentrancy(uint256 amt) external {
        Position storage pos = positions[msg.sender];
        token.safeTransfer(msg.sender, amt);
        pos.amount -= amt;
    }
}
"#,
        )
        .unwrap();

        let rep = analyze_cross_contract(&dir, None, None, 3);
        assert!(rep.cross_calls.iter().any(|e| e.from_contract == "Pool"
            && e.from_fn == "pureMathThenWrite"
            && e.call_kind == "library_call"
            && e.target_contract == "MathLib"));
        assert!(rep.cross_calls.iter().any(|e| e.from_contract == "Pool"
            && e.from_fn == "pureMathThenWrite"
            && e.call_kind == "base_call"
            && e.target_contract == "BasePool"));
        // Pure MathLib + BasePool._settle must NOT trigger CEI
        assert!(!rep
            .cei_hazards
            .iter()
            .any(|h| h.fn_name == "pureMathThenWrite"));
        // Storage pointer alias `pos.amount -= amt` after `safeTransfer` MUST trigger CEI on `positions`
        assert!(rep.cei_hazards.iter().any(|h| h.contract == "Pool"
            && h.fn_name == "storageAliasReentrancy"
            && h.state_var == "positions"
            && !h.has_reentrancy_guard));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ordinary_polyglot_repo_zero_fp_and_cli_integration() {
        let dir = make_tmp_dir("polyglot");
        fs::write(
            dir.join("app.ts"),
            "export function withdraw() { return 1; }\n",
        )
        .unwrap();
        fs::write(dir.join("svc.py"), "def transfer(x):\n    return x\n").unwrap();
        fs::write(dir.join("main.go"), "package main\nfunc main() {}\n").unwrap();
        fs::write(
            dir.join("core.cpp"),
            "int compute(int a) { return a + 1; }\n",
        )
        .unwrap();
        fs::write(
            dir.join("util.rs"),
            "pub fn add(a: u64, b: u64) -> u64 { a + b }\n",
        )
        .unwrap();

        let rep = analyze_cross_contract(&dir, None, None, 3);
        assert_eq!(rep.scanned_files, 0);
        assert!(rep.ecosystems.is_empty());
        assert!(rep.contracts.is_empty());
        assert!(rep.cross_calls.is_empty());
        assert!(rep.cei_hazards.is_empty());

        // CLI invocation smoke test (`ap atlas trace [ROOT] --cross-contract --json`)
        let rc = crate::run_cli(&[
            "atlas".to_string(),
            "trace".to_string(),
            dir.to_string_lossy().into_owned(),
            "--cross-contract".to_string(),
            "--depth".to_string(),
            "2".to_string(),
            "--json".to_string(),
        ]);
        assert_eq!(rc, 0);

        // Missing path must fail cleanly with exit 1
        let bad_rc = crate::run_cli(&[
            "atlas".to_string(),
            "trace".to_string(),
            dir.join("nonexistent_dir").to_string_lossy().into_owned(),
            "--cross-contract".to_string(),
            "--json".to_string(),
        ]);
        assert_eq!(bad_rc, 1);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn vyper_and_move_non_ascii_utf8_and_readonly_view_no_panic_no_false_cei() {
        let dir = make_tmp_dir("utf8_boundary");
        // Vyper with multi-byte UTF-8 inside single/double/triple strings & comments + Vyper 0.3 read-only view call
        fs::write(
            dir.join("UtfVault.vy"),
            r#"# @version ^0.3.10
"""中文文档字符串 🚀 multi-byte"""
label: public(String[64])
balances: public(HashMap[address, uint256])

@external
def sync_balance(token: address):
    note: String[32] = "提现检查 🔒 \"quoted\""
    bal: uint256 = IERC20(token).balanceOf(msg.sender)
    self.balances[msg.sender] = bal
"#,
        )
        .unwrap();

        // Move with multi-byte UTF-8 inside comments/strings + Move 2024 header + EOF boundary
        fs::write(
            dir.join("utf_mod.move"),
            r#"module demo::utf_mod;
/* 嵌套中文注释 /* 安全审计 🔥 */ 结束 */
public fun ping() {
    let _msg = b"中文字符串 \"转义\" 🚀";
    other::call_utf();
}
public fun truncated_decl("#,
        )
        .unwrap();

        let rep = analyze_cross_contract(&dir, None, None, 999);
        assert_eq!(rep.depth, 64, "depth must be clamped to 64");
        assert!(rep.elapsed_ms.is_finite());
        assert!(rep.ecosystems.contains(&"vyper".to_string()));
        assert!(rep.ecosystems.contains(&"move".to_string()));
        assert!(
            rep.cei_hazards.is_empty(),
            "read-only IERC20.balanceOf in Vyper must not emit CEI hazard: {:?}",
            rep.cei_hazards
        );
        assert!(rep
            .cross_calls
            .iter()
            .any(|e| e.call_kind == "move_cross_module" && e.target_fn == "call_utf"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn solidity_item_base_not_interface_and_qualified_reentrancy_guard() {
        let dir = make_tmp_dir("sol_item_guard");
        fs::write(
            dir.join("Widget.sol"),
            r#"// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract Item {
    uint256 public id;
}

contract Widget is Item {
    address public recipient;
    uint256 public pending;

    function payout(uint256 amt) external ReentrancyGuard.nonReentrant {
        recipient.transfer(amt);
        pending -= amt;
    }
}
"#,
        )
        .unwrap();

        let rep = analyze_cross_contract(&dir, None, None, 3);
        assert!(
            !rep.interface_impls.contains_key("Item"),
            "concrete base `Item` must not be misclassified as an interface"
        );
        assert!(
            rep.cross_calls.iter().any(|e| e.from_contract == "Widget"
                && e.call_kind == "low_level_call"
                && e.target_fn == "transfer"),
            "address.transfer must be classified as low_level_call: {:?}",
            rep.cross_calls
        );
        let h = rep
            .cei_hazards
            .iter()
            .find(|h| h.contract == "Widget" && h.fn_name == "payout")
            .expect("expected CEI hazard on pending");
        assert!(
            h.has_reentrancy_guard,
            "qualified ReentrancyGuard.nonReentrant must mark has_reentrancy_guard=true"
        );
        assert_eq!(h.severity, "guarded");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cli_cross_contract_unknown_positional_returns_error() {
        let rc = crate::run_cli(&[
            "atlas".to_string(),
            "trace".to_string(),
            "nonexistent_symbol_or_path_xyz".to_string(),
            "--cross-contract".to_string(),
            "--json".to_string(),
        ]);
        assert_eq!(rc, 1);
    }

    #[test]
    fn solidity_inter_procedural_cei_across_internal_inherited_overloaded_and_library_storage() {
        let dir = make_tmp_dir("sol_interproc_cei");
        fs::write(
            dir.join("DeFiVault.sol"),
            r#"// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IERC20View {
    function balanceOf(address who) external view returns (uint256);
    function transfer(address to, uint256 amt) external returns (bool);
}

library AccountLib {
    struct Account {
        uint256 shares;
    }

    function debit(Account storage self, uint256 s) internal {
        self.shares -= s;
    }
}

abstract contract BaseVault {
    uint256 private _unlocked = 1;
    mapping(address => uint256) public balances;
    uint256 public totalAssets;

    modifier nonReentrant() {
        _;
    }

    modifier customMutex() {
        require(_unlocked == 1, "LOCKED");
        _unlocked = 0;
        _;
        _unlocked = 1;
    }

    function _payoutETH(address to, uint256 amt) internal virtual {
        // 中文与 Emoji UTF-8 安全检查 🚀🔒
        (bool ok, ) = to.call{value: amt}("");
        require(ok, "eth_fail");
    }

    function _burnBalance(address user, uint256 amt) internal virtual {
        balances[user] -= amt;
    }
}

contract DeFiVault is BaseVault {
    using AccountLib for AccountLib.Account;
    mapping(address => AccountLib.Account) public accounts;
    IERC20View public asset;
    uint256 public lastSnapshot;

    function _syncAccounting(uint256 amt) private {
        totalAssets -= amt;
    }

    // 1. Helper ext-call -> helper state-write + parent state-write (UNGUARDED INTER-PROC)
    function withdrawSplit(uint256 amt) external {
        _payoutETH(msg.sender, amt);
        _syncAccounting(amt);
        balances[msg.sender] -= amt;
    }

    // 2. Arity-overloaded entrypoint -> parent ext-call -> super._burnBalance (UNGUARDED INTER-PROC)
    function redeem(uint256 amt) external {
        redeem(amt, msg.sender);
    }

    function redeem(uint256 amt, address receiver) public {
        (bool ok, ) = receiver.call{value: amt}("");
        require(ok);
        super._burnBalance(msg.sender, amt);
    }

    // 3. Library `storage` parameter mutation after external call (UNGUARDED INTER-PROC)
    function exitAccount(uint256 s) external {
        asset.transfer(msg.sender, s);
        accounts[msg.sender].debit(s);
    }

    // 4. Internal helper wrapped ONLY by `nonReentrant` external entrypoint -> MUST be GUARDED (0 unguarded FP on helper!)
    function _internalCore(address to, uint256 amt) internal {
        (bool ok, ) = to.call{value: amt}("");
        require(ok);
        balances[to] -= amt;
    }

    function guardedWithdraw(uint256 amt) external nonReentrant {
        _internalCore(msg.sender, amt);
    }

    // 5. Custom AST mutex modifier (`write -> _; -> write`) -> MUST be recognized as GUARDED
    function customGuardedWithdraw(uint256 amt) external customMutex {
        _payoutETH(msg.sender, amt);
        balances[msg.sender] -= amt;
    }

    // 6. Read-only `external view` STATICCALL (`balanceOf`) before state write -> ZERO false CEI
    function syncSnapshot() external {
        uint256 b = asset.balanceOf(address(this));
        lastSnapshot = b;
    }
}
"#,
        )
        .unwrap();

        let rep = analyze_cross_contract(&dir, None, None, 4);

        // 1. `withdrawSplit` catches both `totalAssets` (via `_syncAccounting`) and `balances` (after `BaseVault._payoutETH`)
        let split_tot = rep
            .cei_hazards
            .iter()
            .find(|h| h.fn_name == "withdrawSplit" && h.state_var == "totalAssets")
            .expect("missing inter-procedural CEI on totalAssets");
        assert!(!split_tot.reentrancy_guarded);
        assert!(split_tot.inter_procedural);
        assert!(
            split_tot.witness_path.contains("BaseVault._payoutETH")
                && split_tot.witness_path.contains("_syncAccounting"),
            "unexpected witness_path: {}",
            split_tot.witness_path
        );

        // 2. Overloaded `redeem(uint256)` -> `redeem(uint256, address)` -> `BaseVault._burnBalance`
        let redeem_1 = rep
            .cei_hazards
            .iter()
            .find(|h| h.fn_name == "redeem" && h.inter_procedural && !h.reentrancy_guarded)
            .expect("missing overloaded redeem inter-procedural CEI");
        assert_eq!(redeem_1.state_var, "balances");
        assert!(
            redeem_1.witness_path.contains("BaseVault._burnBalance"),
            "expected inherited helper in witness: {}",
            redeem_1.witness_path
        );

        // 3. `exitAccount` library `storage` struct mutation
        let lib_h = rep
            .cei_hazards
            .iter()
            .find(|h| h.fn_name == "exitAccount" && h.state_var == "accounts")
            .expect("missing library storage-param inter-procedural CEI");
        assert!(lib_h.inter_procedural);
        assert!(!lib_h.reentrancy_guarded);
        assert!(lib_h.witness_path.contains("AccountLib.debit"));

        // 4. `_internalCore` must NOT appear as a false unguarded standalone hazard, and `guardedWithdraw` must be guarded
        assert!(
            !rep.cei_hazards.iter().any(|h| h.fn_name == "_internalCore"),
            "called internal helper must not emit duplicate false-unguarded CEI"
        );
        let gw = rep
            .cei_hazards
            .iter()
            .find(|h| h.fn_name == "guardedWithdraw")
            .expect("expected guarded entry on guardedWithdraw");
        assert!(gw.reentrancy_guarded);
        assert_eq!(gw.severity, "guarded");
        assert!(gw.guard_modifiers.iter().any(|m| m == "nonReentrant"));

        // 5. Custom AST mutex modifier recognized automatically
        let cgw = rep
            .cei_hazards
            .iter()
            .find(|h| h.fn_name == "customGuardedWithdraw")
            .expect("expected guarded entry on customGuardedWithdraw");
        assert!(cgw.reentrancy_guarded);
        assert_eq!(cgw.severity, "guarded");
        assert!(cgw.guard_modifiers.iter().any(|m| m == "customMutex"));

        // 6. `syncSnapshot` (`external view` STATICCALL) must produce ZERO CEI hazards
        assert!(
            !rep.cei_hazards.iter().any(|h| h.fn_name == "syncSnapshot"),
            "external view STATICCALL must not trigger CEI"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn solidity_and_vyper_interproc_cycle_safety_branch_exclusivity_and_vyper_internal() {
        let dir = make_tmp_dir("interproc_cycle_vyper");
        fs::write(
            dir.join("CycleAndBranch.sol"),
            r#"pragma solidity ^0.8.20;
contract CycleAndBranch {
    uint256 public counter;

    function _ping(address a) internal {
        _pong(a);
    }
    function _pong(address a) internal {
        _ping(a);
        (bool ok, ) = a.call("");
        require(ok);
    }

    function _doCall(address a) internal {
        (bool ok, ) = a.call("");
        require(ok);
    }
    function _doWrite() internal {
        counter += 1;
    }

    function exclusiveBranches(bool mode, address a) external {
        if (mode) {
            _doCall(a);
        } else {
            _doWrite();
        }
    }

    function cyclicThenWrite(address a) external {
        _ping(a);
        _doWrite();
    }
}
"#,
        )
        .unwrap();

        fs::write(
            dir.join("VyPool.vy"),
            r#"# @version ^0.4.0
shares: public(HashMap[address, uint256])

@internal
def _push_eth(to: address, amt: uint256):
    # UTF-8 注释测试 🚀
    raw_call(to, b"", value=amt)

@internal
def _burn_shares(u: address, amt: uint256):
    self.shares[u] -= amt

@external
def exit_unsafe(amt: uint256):
    self._push_eth(msg.sender, amt)
    self._burn_shares(msg.sender, amt)

@external
@nonreentrant
def exit_safe(amt: uint256):
    self._push_eth(msg.sender, amt)
    self._burn_shares(msg.sender, amt)
"#,
        )
        .unwrap();

        let rep = analyze_cross_contract(&dir, None, None, 4);
        assert!(
            !rep.cei_hazards
                .iter()
                .any(|h| h.fn_name == "exclusiveBranches"),
            "if/else mutually exclusive helpers must not emit false CEI"
        );
        let cyc = rep
            .cei_hazards
            .iter()
            .find(|h| h.fn_name == "cyclicThenWrite")
            .expect("cycle-safe helper should still trace reachable interaction -> write");
        assert!(cyc.inter_procedural && !cyc.reentrancy_guarded);

        let vy_unsafe = rep
            .cei_hazards
            .iter()
            .find(|h| h.contract == "VyPool" && h.fn_name == "exit_unsafe")
            .expect("missing Vyper inter-procedural CEI on exit_unsafe");
        assert!(vy_unsafe.inter_procedural);
        assert!(!vy_unsafe.reentrancy_guarded);
        assert!(
            vy_unsafe.witness_path.contains("_push_eth")
                && vy_unsafe.witness_path.contains("_burn_shares"),
            "unexpected Vyper witness: {}",
            vy_unsafe.witness_path
        );

        let vy_safe = rep
            .cei_hazards
            .iter()
            .find(|h| h.contract == "VyPool" && h.fn_name == "exit_safe")
            .expect("missing Vyper guarded entry on exit_safe");
        assert!(vy_safe.reentrancy_guarded);
        assert_eq!(vy_safe.severity, "guarded");
        assert!(
            !rep.cei_hazards
                .iter()
                .any(|h| h.fn_name == "_push_eth" || h.fn_name == "_burn_shares"),
            "called Vyper @internal helpers must not emit duplicate unguarded CEI"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_c3_diamond_linearization_and_overload_step_bound() {
        // Diamond: contract D is B, C; B is A; C is A -> Solidity C3 order must be [D, C, B, A]
        // (unlike naive rightmost DFS pre-order which yields [D, C, A, B]!)
        let mut bases: HashMap<String, Vec<String>> = HashMap::new();
        bases.insert("A".to_string(), vec![]);
        bases.insert("B".to_string(), vec!["A".to_string()]);
        bases.insert("C".to_string(), vec!["A".to_string()]);
        bases.insert("D".to_string(), vec!["B".to_string(), "C".to_string()]);
        let lin = compute_linearized_hierarchy(&bases);
        assert_eq!(
            lin.get("D").map(Vec::as_slice),
            Some(
                [
                    "D".to_string(),
                    "C".to_string(),
                    "B".to_string(),
                    "A".to_string()
                ]
                .as_slice()
            )
        );

        // Multi-overload mismatch must return None instead of silently binding wrong arity
        let fns = vec![
            SolFnSummary {
                fn_id: 0,
                contract_name: "Lib".to_string(),
                contract_kind: "library".to_string(),
                fn_name: "update".to_string(),
                file: "Lib.sol".to_string(),
                visibility: "internal".to_string(),
                mutability: String::new(),
                param_count: 1,
                first_param_type: Some("uint256".to_string()),
                has_reentrancy_guard: false,
                guard_modifiers: vec![],
                using_libs: vec![],
                events: vec![],
            },
            SolFnSummary {
                fn_id: 1,
                contract_name: "Lib".to_string(),
                contract_kind: "library".to_string(),
                fn_name: "update".to_string(),
                file: "Lib.sol".to_string(),
                visibility: "internal".to_string(),
                mutability: String::new(),
                param_count: 3,
                first_param_type: Some("uint256".to_string()),
                has_reentrancy_guard: false,
                guard_modifiers: vec![],
                using_libs: vec![],
                events: vec![],
            },
        ];
        assert_eq!(pick_best_overload(&[0, 1], &fns, 2, Some("Lib")), None);
        assert_eq!(pick_best_overload(&[0, 1], &fns, 3, Some("Lib")), Some(1));
        assert_eq!(pick_best_overload(&[0], &fns, 2, Some("Lib")), Some(0));
    }

    #[test]
    fn solidity_using_for_type_binding_wildcard_and_function_list_zero_fp() {
        let dir =
            std::env::temp_dir().join(format!("ap_xcontract_using_for_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("UsingBindings.sol"),
            r#"pragma solidity ^0.8.20;

library UintExt {
    // Pure math helper with same name `dispatch` as AddressExt
    function dispatch(uint256 x) internal pure returns (uint256) {
        return x + 1;
    }
    // Helper that performs an external call ONLY when bound to address — never callable via `using UintExt for uint256`
    function badCall(address target) internal {
        (bool ok, ) = target.call("");
        require(ok);
    }
}

library AddressExt {
    function dispatch(address to, uint256 amt) internal {
        (bool ok, ) = to.call{value: amt}("");
        require(ok);
    }
    function dispatch(address to) internal {
        (bool ok, ) = to.call("");
        require(ok);
    }
}

library WildLib {
    function pingUint(uint256 v) internal pure returns (uint256) {
        return v * 2;
    }
    function notifyAddr(address who) internal {
        (bool ok, ) = who.call("");
        require(ok);
    }
}

library PosLib {
    struct Position {
        uint256 debt;
    }
    function settle(Position storage self, uint256 paid) internal {
        self.debt -= paid;
    }
    function unexposedPoke(Position storage self) internal {
        self.debt = 0;
    }
}

using { PosLib.settle } for PosLib.Position;

contract TypeBoundVault {
    using UintExt for uint256;
    using AddressExt for address;
    using WildLib for *;

    mapping(address => uint256) public credits;
    mapping(address => PosLib.Position) internal positions;

    // 1. `amt` is `uint` (alias for `uint256`): `amt.dispatch()` MUST bind to `UintExt.dispatch(uint256)` (pure), NOT `AddressExt.dispatch(address)` -> ZERO CEI!
    function safeUintDispatch(uint amt) external {
        amt.dispatch();
        credits[msg.sender] += amt;
    }

    // 2. `using UintExt for uint256` MUST NOT allow `address` receiver `who.badCall()` -> ZERO CEI!
    //    `using WildLib for *` MUST NOT match `who.pingUint()` (1st param is uint256, receiver is address)!
    //    `using { PosLib.settle } for PosLib.Position` MUST NOT expose `pos.unexposedPoke()`!
    function mismatchedReceiverZeroFp(address who, uint256 amt) external {
        who.badCall();
        who.pingUint();
        amt.pingUint();
        PosLib.Position storage pos = positions[who];
        pos.unexposedPoke();
        credits[who] += amt;
    }

    // 3. `msg.sender` / `address` receiver `recipient.dispatch(amt)` MUST bind to `AddressExt.dispatch(address,uint256)` -> TRUE inter-proc CEI!
    function unsafeAddressDispatch(address payable recipient, uint256 amt) external {
        recipient.dispatch(amt);
        credits[msg.sender] -= amt;
    }

    // 4. `using WildLib for *` with `address` receiver `who.notifyAddr()` + file-level `using { PosLib.settle } for PosLib.Position` on local storage pointer -> TRUE inter-proc CEI!
    function unsafeWildcardAndLocalStorageStruct(address who, uint256 paid) external {
        who.notifyAddr();
        PosLib.Position storage pos = positions[who];
        pos.settle(paid);
    }
}
"#,
        )
        .unwrap();

        let rep = analyze_cross_contract(&dir, None, None, 4);
        let _ = fs::remove_dir_all(&dir);

        let fn_names: Vec<&str> = rep.cei_hazards.iter().map(|h| h.fn_name.as_str()).collect();
        assert!(
            !fn_names.contains(&"safeUintDispatch"),
            "uint256 receiver must not misbind to AddressExt: {:?}",
            rep.cei_hazards
        );
        assert!(
            !fn_names.contains(&"mismatchedReceiverZeroFp"),
            "mismatched receiver types must produce 0 false positives: {:?}",
            rep.cei_hazards
        );
        assert!(
            fn_names.contains(&"unsafeAddressDispatch"),
            "address payable receiver must match `for address` binding: {:?}",
            rep.cei_hazards
        );
        assert!(
            fn_names.contains(&"unsafeWildcardAndLocalStorageStruct"),
            "wildcard `for *` + file-level `{{PosLib.settle}}` on local storage struct must detect inter-proc CEI: {:?}",
            rep.cei_hazards
        );
    }
}
