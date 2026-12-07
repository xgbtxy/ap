use ignore::WalkBuilder;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Instant;
use tree_sitter::{Node, Parser};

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
    pub interaction_line: usize,
    pub interaction_expr: String,
    pub state_write_line: usize,
    pub state_var: String,
    pub has_reentrancy_guard: bool,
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

#[derive(Debug, Clone)]
struct SolParsedContract {
    node: ContractNode,
    using_libs: Vec<String>,
    struct_enum_names: HashSet<String>,
    cast_targets: HashSet<String>,
    raw_src: String,
    byte_range: (usize, usize),
}

#[derive(Debug, Default)]
struct FileAnalysisOut {
    scanned: bool,
    ecosystem: Option<&'static str>,
    sol_contracts: Vec<SolParsedContract>,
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
        || low == "lock"
        || low == "locked"
        || low == "mutex"
        || low == "nonreentrant"
        || low == "noreentrant"
}

fn is_vyper_readonly_view_method(m: &str) -> bool {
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
    ) || base.starts_with("uint") && base[4..].chars().all(|c| c.is_ascii_digit())
        || base.starts_with("int") && base[3..].chars().all(|c| c.is_ascii_digit())
        || base.starts_with("bytes") && base[5..].chars().all(|c| c.is_ascii_digit())
        || base.starts_with("mapping")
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
    let src = text.as_bytes();
    let root = tree.root_node();
    let mut cur = root.walk();

    for child in root.children(&mut cur) {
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
                        let lib_opt = {
                            let mut uc = sub.walk();
                            let found = sub
                                .children(&mut uc)
                                .find(|n| matches!(n.kind(), "user_defined_type" | "identifier"));
                            found
                        };
                        if let Some(lib_n) = lib_opt {
                            let lib_nm = node_text(lib_n, src)
                                .trim()
                                .rsplit('.')
                                .next()
                                .unwrap_or("")
                                .to_string();
                            if !lib_nm.is_empty() && !using_libs.contains(&lib_nm) {
                                using_libs.push(lib_nm);
                            }
                        }
                    }
                    "struct_declaration" | "enum_declaration" => {
                        if let Some(sn) = sub.child_by_field_name("name") {
                            struct_enum_names.insert(node_text(sn, src).trim().to_string());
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
            raw_src: text.to_string(),
            byte_range: (child.start_byte(), child.end_byte()),
        });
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
enum SolBodyEventKind {
    Interaction { expr: String },
    StateWrite { var: String },
}

#[derive(Debug, Clone)]
struct SolBodyEvent {
    line: usize,
    byte_pos: usize,
    branch_path: Vec<(usize, bool)>,
    kind: SolBodyEventKind,
}

fn branches_mutually_exclusive(a: &[(usize, bool)], b: &[(usize, bool)]) -> bool {
    for &(if_id, branch_a) in a {
        for &(other_id, branch_b) in b {
            if if_id == other_id && branch_a != branch_b {
                return true;
            }
        }
    }
    false
}

struct SolFnWalkCtx<'a> {
    src: &'a [u8],
    contract_name: &'a str,
    fn_name: &'a str,
    file: &'a str,
    bases: &'a HashSet<String>,
    direct_bases: &'a [String],
    all_contract_kinds: &'a HashMap<String, String>,
    interface_impls: &'a BTreeMap<String, Vec<String>>,
    using_libs: &'a [String],
    struct_enum_names: &'a HashSet<String>,
    state_vars: &'a HashMap<String, String>,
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
            "expression" | "parenthesized_expression" => {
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
                        byte_pos: node.start_byte(),
                        branch_path: ctx.branch_path.clone(),
                        kind: SolBodyEventKind::StateWrite { var: sv },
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
                        byte_pos: node.start_byte(),
                        branch_path: ctx.branch_path.clone(),
                        kind: SolBodyEventKind::StateWrite { var: sv },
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
                            byte_pos: node.start_byte(),
                            branch_path: ctx.branch_path.clone(),
                            kind: SolBodyEventKind::StateWrite { var: sv },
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
    if callee.kind() != "member_expression" {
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
    let line = call_node.start_position().row + 1;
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
                    byte_pos: call_node.start_byte(),
                    branch_path: ctx.branch_path.clone(),
                    kind: SolBodyEventKind::StateWrite { var: sv },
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
                byte_pos: call_node.start_byte(),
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
            target_fn: method,
            resolved_impls: resolved,
            expr,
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
            target_fn: method,
            resolved_impls: Vec::new(),
            expr,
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
                byte_pos: call_node.start_byte(),
                branch_path: ctx.branch_path.clone(),
                kind: SolBodyEventKind::Interaction { expr },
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
                    byte_pos: call_node.start_byte(),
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
                if !is_lib || is_external_transfer_method(&method) {
                    ctx.events.push(SolBodyEvent {
                        line,
                        byte_pos: call_node.start_byte(),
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
        ctx.events.push(SolBodyEvent {
            line,
            byte_pos: call_node.start_byte(),
            branch_path: ctx.branch_path.clone(),
            kind: SolBodyEventKind::Interaction { expr },
        });
        return;
    }

    // 7. Typed state variable / parameter / local external call (`vault.deposit(...)`)
    if let Some(target_ty) = resolve_sol_receiver_type(obj_unwrapped, ctx) {
        if !ctx.struct_enum_names.contains(&target_ty) && !is_solidity_builtin_type(&target_ty) {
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
                target_contract: target_ty,
                target_fn: method.clone(),
                resolved_impls,
                expr: expr.clone(),
            });
            if !is_known_lib || is_external_transfer_method(&method) {
                ctx.events.push(SolBodyEvent {
                    line,
                    byte_pos: call_node.start_byte(),
                    branch_path: ctx.branch_path.clone(),
                    kind: SolBodyEventKind::Interaction { expr },
                });
            }
            return;
        }
    }

    // 8. Known external transfer/send helpers even on untyped/address/SafeERC20 receivers
    if is_external_transfer_method(&method) {
        let using_safe_lib = ctx.using_libs.iter().find(|l| {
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
            || resolve_sol_receiver_raw_type(obj_unwrapped, ctx)
                .map(|t| t == "address" || t.starts_with("address ") || t == "payable")
                .unwrap_or(false);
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
            byte_pos: call_node.start_byte(),
            branch_path: ctx.branch_path.clone(),
            kind: SolBodyEventKind::Interaction { expr },
        });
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

fn analyze_solidity_pass2(
    sol_contracts: &mut [SolParsedContract],
    all_contract_kinds: &HashMap<String, String>,
    transitive_bases: &HashMap<String, HashSet<String>>,
    interface_impls: &BTreeMap<String, Vec<String>>,
) -> (Vec<CrossCallEdge>, Vec<CeiHazard>, Vec<CallbackEntry>) {
    // Build effective state vars (own + inherited) per contract
    let mut own_sv_map: HashMap<String, Vec<(String, String)>> = HashMap::new();
    for sc in sol_contracts.iter() {
        let entry = own_sv_map.entry(sc.node.name.clone()).or_default();
        for sv in &sc.node.state_vars {
            entry.push((sv.name.clone(), sv.var_type.clone()));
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

    for sc in sol_contracts.iter_mut() {
        let Some(tree) = parser.parse(&sc.raw_src, None) else {
            continue;
        };
        let src = sc.raw_src.as_bytes();
        let bases = transitive_bases
            .get(&sc.node.name)
            .cloned()
            .unwrap_or_default();

        let mut eff_sv: HashMap<String, String> = HashMap::new();
        for b in &bases {
            if let Some(list) = own_sv_map.get(b) {
                for (n, t) in list {
                    eff_sv.insert(n.clone(), t.clone());
                }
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
                        let ptype = raw_ty.as_deref().and_then(clean_sol_type_ident);
                        if !pname.is_empty() {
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
            let has_reentrancy_guard = modifiers.iter().any(|m| is_reentrancy_modifier(m));

            let mut wctx = SolFnWalkCtx {
                src,
                contract_name: &sc.node.name,
                fn_name: &fn_name,
                file: &sc.node.file,
                bases: &bases,
                direct_bases: &sc.node.bases,
                all_contract_kinds,
                interface_impls,
                using_libs: &sc.using_libs,
                struct_enum_names: &sc.struct_enum_names,
                state_vars: &eff_sv,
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

            // CEI hazard detection (non-view, non-pure)
            if !matches!(mutability.as_str(), "view" | "pure") && !wctx.events.is_empty() {
                let mut reported_vars: HashSet<String> = HashSet::new();
                for (wi, wev) in wctx.events.iter().enumerate() {
                    let SolBodyEventKind::StateWrite { var } = &wev.kind else {
                        continue;
                    };
                    if reported_vars.contains(var) {
                        continue;
                    }
                    // Find earliest preceding non-mutually-exclusive external interaction
                    if let Some(iev) = wctx.events[..wi].iter().find(|e| {
                        matches!(e.kind, SolBodyEventKind::Interaction { .. })
                            && e.byte_pos < wev.byte_pos
                            && !branches_mutually_exclusive(&e.branch_path, &wev.branch_path)
                    }) {
                        if let SolBodyEventKind::Interaction { expr } = &iev.kind {
                            reported_vars.insert(var.clone());
                            all_cei.push(CeiHazard {
                                contract: sc.node.name.clone(),
                                fn_name: fn_name.clone(),
                                file: sc.node.file.clone(),
                                interaction_line: iev.line,
                                interaction_expr: expr.clone(),
                                state_write_line: wev.line,
                                state_var: var.clone(),
                                has_reentrancy_guard,
                                severity: if has_reentrancy_guard {
                                    "guarded".to_string()
                                } else {
                                    "high".to_string()
                                },
                                ecosystem: "solidity".to_string(),
                            });
                        }
                    }
                }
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

    (all_calls, all_cei, all_callbacks)
}

// ============================================================================
// VYPER (.vy / .vyi) ZERO-DEPENDENCY STRUCTURAL PARSER
// ============================================================================

fn strip_vyper_line_comment(line: &str, in_triple: &mut Option<&'static str>) -> String {
    let mut out = String::with_capacity(line.len());
    let mut i = 0;
    let mut quote: Option<char> = None;

    while i < line.len() {
        let rest = &line[i..];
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
                if let Some(next_ch) = line[i..].chars().next() {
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
            let mut has_reentrancy_guard = false;
            for dec in &decorators {
                if dec.starts_with("@external") || dec.starts_with("@deploy") {
                    visibility = "external".to_string();
                } else if dec.starts_with("@view") {
                    mutability = "view".to_string();
                } else if dec.starts_with("@pure") {
                    mutability = "pure".to_string();
                } else if dec.starts_with("@payable") {
                    mutability = "payable".to_string();
                } else if dec.starts_with("@nonreentrant") {
                    has_reentrancy_guard = true;
                }
            }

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
            let mut first_interaction: Option<(usize, String)> = None;
            let mut reported_cei_vars: HashSet<String> = HashSet::new();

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
                            let is_ro = is_vyper_readonly_view_method(&meth);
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

                if line_has_ext_interaction && first_interaction.is_none() {
                    first_interaction = Some((line_no, expr.clone()));
                }

                // self.<state_var> writes
                let mut written_on_line = HashSet::new();
                for c in self_write_re.captures_iter(bt) {
                    let var = c[1].to_string();
                    if !const_imm_vars.contains(&var) {
                        writes.insert(var.clone());
                        written_on_line.insert(var.clone());
                        if !matches!(mutability.as_str(), "view" | "pure") {
                            if let Some((int_line, ref int_expr)) = first_interaction {
                                if line_no > int_line && !reported_cei_vars.contains(&var) {
                                    reported_cei_vars.insert(var.clone());
                                    out.cei_hazards.push(CeiHazard {
                                        contract: contract_name.clone(),
                                        fn_name: fn_name.clone(),
                                        file: rel_path.to_string(),
                                        interaction_line: int_line,
                                        interaction_expr: int_expr.clone(),
                                        state_write_line: line_no,
                                        state_var: var,
                                        has_reentrancy_guard,
                                        severity: if has_reentrancy_guard {
                                            "guarded".to_string()
                                        } else {
                                            "high".to_string()
                                        },
                                        ecosystem: "vyper".to_string(),
                                    });
                                }
                            }
                        }
                    }
                }

                // self.<state_var> reads
                for c in self_read_re.captures_iter(bt) {
                    let var = c[1].to_string();
                    if !const_imm_vars.contains(&var)
                        && (!written_on_line.contains(&var)
                            || bt.contains("+=")
                            || bt.contains("-=")
                            || bt
                                .split('=')
                                .nth(1)
                                .map(|r| r.contains(&format!("self.{var}")))
                                .unwrap_or(false))
                    {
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
        let cast = recv[..idx].trim();
        if !cast.is_empty() {
            return cast.to_string();
        }
    }
    recv.to_string()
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
                        let args = compact[d_idx + 7..].split(')').next().unwrap_or("");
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
    let mut contracts: Vec<ContractNode> = Vec::new();
    let mut cross_calls: Vec<CrossCallEdge> = Vec::new();
    let mut cei_hazards: Vec<CeiHazard> = Vec::new();
    let mut callbacks: Vec<CallbackEntry> = Vec::new();
    let mut interface_impls_set: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    for f in per_file {
        if f.scanned {
            scanned_files += 1;
            if let Some(eco) = f.ecosystem {
                eco_set.insert(eco.to_string());
            }
        }
        sol_contracts.extend(f.sol_contracts);
        contracts.extend(f.contracts);
        cross_calls.extend(f.cross_calls);
        cei_hazards.extend(f.cei_hazards);
        callbacks.extend(f.callbacks);
        for (iface, imp) in f.explicit_impls {
            interface_impls_set.entry(iface).or_default().insert(imp);
        }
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

    // Solidity Pass 2 (now with complete interface_impls & inherited state variables)
    if !sol_contracts.is_empty() {
        let (sol_calls, sol_cei, sol_cbs) = analyze_solidity_pass2(
            &mut sol_contracts,
            &all_contract_kinds,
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
        unguarded_cei_hazards: cei_hazards
            .iter()
            .filter(|h| !h.has_reentrancy_guard)
            .count(),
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
        if sym_fn_name.is_some() {
            reachable_fns.contains(&(h.contract.clone(), h.fn_name.clone()))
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
        "Summary: {} contracts, {} interfaces, {} libraries, {} functions, {} mutable state vars | {} cross-calls | {} CEI hazards ({} unguarded) | {} callbacks\n",
        s.total_contracts,
        s.total_interfaces,
        s.total_libraries,
        s.total_functions,
        s.total_state_vars,
        s.total_cross_calls,
        s.total_cei_hazards,
        s.unguarded_cei_hazards,
        s.total_callbacks
    ));

    if !rep.cei_hazards.is_empty() {
        out.push_str("\n## CEI Reentrancy Hazards\n");
        for h in rep.cei_hazards.iter().take(40) {
            let tag = if h.has_reentrancy_guard {
                "GUARDED"
            } else {
                "HIGH/UNGUARDED"
            };
            out.push_str(&format!(
                "- [{tag}] `{}.{}` ({}:L{} -> L{}) writes `{}` after `{}`\n",
                h.contract,
                h.fn_name,
                h.file,
                h.interaction_line,
                h.state_write_line,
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
}
