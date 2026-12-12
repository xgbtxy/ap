use clap::{Parser, Subcommand};
use regex::Regex;
use serde::Serialize;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::OnceLock;
use std::time::Instant;

pub const VALID_MOD_KINDS: &[&str] = &["harness", "tool", "pack"];
pub const VALID_TOOL_CATEGORIES: &[&str] = &[
    "cli", "browser", "database", "gui", "debugger", "office", "build", "cloud", "mcp", "custom",
];
pub const VALID_TOOL_MODES: &[&str] = &["filter", "sieve", "wrapper", "bridge", "mcp"];
pub const VALID_MCP_PROFILES: &[&str] = &["full", "core", "scoped", "audit", "deferred"];

const VERIFY_BENCH_ITERS: usize = 40;
const FILTER_MIN_REDUCTION_FLOOR_PCT: f64 = 60.0;
const FILTER_MAX_P95_CEILING_MS: f64 = 5.0;
const DEFAULT_NEGATIVE_RETENTION_PCT: f64 = 80.0;

#[derive(Parser, Debug)]
#[command(
    name = "mod",
    about = "Declarative 3-layer Mod engine for Process-RSI harnesses, agentified tools, and model packs"
)]
struct ModCli {
    #[command(subcommand)]
    cmd: ModSubCmd,
}

#[derive(Subcommand, Debug)]
enum ModSubCmd {
    /// List discovered declarative mods under a repository or mods root
    List {
        #[arg(long)]
        dir: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Verify mod schema, zero-leak privacy, deterministic fixtures, negative control, and <5ms p95 budget
    Verify {
        /// Specific mod directory (or collection root) to verify
        target: Option<String>,
        /// Verify all discovered mods under `--dir` (default: `./mods`)
        #[arg(long)]
        all: bool,
        #[arg(long)]
        dir: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Scaffold a clean, immediately verifiable Mod (`harness`, `tool`, or `pack`)
    Init {
        /// Mod slot kind (`harness`, `tool`, or `pack`)
        kind: String,
        /// Lowercase slug (`a-z`, `0-9`, `-`, `_`)
        name: String,
        /// Required category for `tool` mods (`cli`, `browser`, `database`, `gui`, `debugger`, `office`, `build`, `cloud`, `mcp`, `custom`)
        #[arg(long)]
        category: Option<String>,
        #[arg(long)]
        dir: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Verify and install a local Mod directory into `.ap/mods` (or `--dir <DEST>`)
    Install {
        /// Path to source Mod directory containing `ap-mod.toml`
        path: String,
        #[arg(long)]
        dir: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Check mod tree health, duplicate slot IDs, symlink safety, and compatibility contracts
    Check {
        #[arg(long)]
        dir: Option<String>,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ModKind {
    Harness,
    Tool,
    Pack,
}

impl ModKind {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "harness" => Ok(Self::Harness),
            "tool" => Ok(Self::Tool),
            "pack" => Ok(Self::Pack),
            other => Err(format!(
                "invalid mod.kind '{other}'; expected one of {:?}",
                VALID_MOD_KINDS
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Harness => "harness",
            Self::Tool => "tool",
            Self::Pack => "pack",
        }
    }

    pub fn slot_dir_name(self) -> &'static str {
        match self {
            Self::Harness => "harnesses",
            Self::Tool => "tools",
            Self::Pack => "packs",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ModMetaSection {
    pub name: String,
    pub version: String,
    pub kind: ModKind,
    pub summary: String,
    pub schema_version: i64,
    pub license: Option<String>,
    pub authors: Vec<String>,
    pub tags: Vec<String>,
    pub min_ap_version: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct HarnessSection {
    pub target: String,
    pub upstream_compat: String,
    pub config_paths: Vec<String>,
    pub relay_wire: String,
    pub cli_bin: Option<String>,
    pub hook_wire: Option<String>,
    pub extension_wire: Option<String>,
    pub mcp_wire: Option<String>,
    pub patch_check: Option<String>,
    pub hook_events: Vec<String>,
    pub capabilities: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ToolSection {
    pub category: String,
    pub mode: String,
    pub target_commands: Vec<String>,
    pub entrypoint: Option<String>,
    pub mcp_tool: Option<String>,
    pub preserve_signals: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PackSection {
    pub model_family: String,
    pub context_budget_tokens: i64,
    pub strict_json_schema: bool,
    pub mcp_profile: Option<String>,
    pub verify_gates: Vec<String>,
    pub reasoning_preset: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct TransformSection {
    pub drop_line_regexes: Vec<String>,
    pub keep_line_regexes: Vec<String>,
    pub collapse_repeats: bool,
    pub max_lines: Option<usize>,
    pub json_keep_keys: Vec<String>,
}

impl TransformSection {
    pub fn has_rules(&self) -> bool {
        !self.drop_line_regexes.is_empty()
            || !self.keep_line_regexes.is_empty()
            || self.collapse_repeats
            || self.max_lines.is_some()
            || !self.json_keep_keys.is_empty()
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct VerifySection {
    pub min_token_reduction_pct: f64,
    pub max_p95_ms: f64,
    pub min_negative_retention_pct: f64,
    pub must_contain: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ApModManifest {
    pub mod_meta: ModMetaSection,
    pub harness: Option<HarnessSection>,
    pub tool: Option<ToolSection>,
    pub pack: Option<PackSection>,
    pub transform: TransformSection,
    pub verify: VerifySection,
}

impl ApModManifest {
    pub fn is_filter_or_sieve(&self) -> bool {
        if let Some(tool) = &self.tool {
            matches!(tool.mode.as_str(), "filter" | "sieve")
        } else {
            false
        }
    }

    pub fn slot_or_category(&self) -> &str {
        if let Some(t) = &self.tool {
            &t.category
        } else if let Some(h) = &self.harness {
            &h.target
        } else if let Some(p) = &self.pack {
            &p.model_family
        } else {
            self.mod_meta.kind.as_str()
        }
    }
}

#[derive(Debug, Clone)]
enum TomlVal {
    Str(String),
    Int(i64),
    Float(f64),
    Bool(bool),
    StrArray(Vec<String>),
}

impl TomlVal {
    fn as_str(&self, ctx: &str) -> Result<String, String> {
        match self {
            Self::Str(s) => Ok(s.clone()),
            _ => Err(format!("expected string for '{ctx}'")),
        }
    }

    fn as_int(&self, ctx: &str) -> Result<i64, String> {
        match self {
            Self::Int(n) => Ok(*n),
            _ => Err(format!("expected integer for '{ctx}'")),
        }
    }

    fn as_float(&self, ctx: &str) -> Result<f64, String> {
        match self {
            Self::Float(v) => Ok(*v),
            Self::Int(n) => Ok(*n as f64),
            _ => Err(format!("expected number for '{ctx}'")),
        }
    }

    fn as_bool(&self, ctx: &str) -> Result<bool, String> {
        match self {
            Self::Bool(b) => Ok(*b),
            _ => Err(format!("expected boolean for '{ctx}'")),
        }
    }

    fn as_str_array(&self, ctx: &str) -> Result<Vec<String>, String> {
        match self {
            Self::StrArray(v) => Ok(v.clone()),
            _ => Err(format!("expected string array for '{ctx}'")),
        }
    }
}

type RawTomlTable = BTreeMap<String, TomlVal>;

fn strip_toml_comment(line: &str) -> Result<String, String> {
    let mut out = String::with_capacity(line.len());
    let chars: Vec<char> = line.chars().collect();
    let mut i = 0usize;
    let mut in_double = false;
    let mut in_single = false;

    while i < chars.len() {
        let ch = chars[i];
        if in_double {
            out.push(ch);
            if ch == '\\' {
                if i + 1 >= chars.len() {
                    return Err("unterminated escape sequence in string".to_string());
                }
                i += 1;
                out.push(chars[i]);
            } else if ch == '"' {
                in_double = false;
            }
        } else if in_single {
            out.push(ch);
            if ch == '\'' {
                in_single = false;
            }
        } else if ch == '"' {
            in_double = true;
            out.push(ch);
        } else if ch == '\'' {
            in_single = true;
            out.push(ch);
        } else if ch == '#' {
            break;
        } else {
            out.push(ch);
        }
        i += 1;
    }

    if in_double || in_single {
        return Err("unterminated string literal".to_string());
    }
    Ok(out)
}

fn unquote_toml_string(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if let Some(inner) = trimmed
        .strip_prefix('\'')
        .and_then(|s| s.strip_suffix('\''))
    {
        if inner.contains('\'') {
            return Err("unescaped single quote inside literal string".to_string());
        }
        return Ok(inner.to_string());
    }

    let Some(inner) = trimmed.strip_prefix('"').and_then(|s| s.strip_suffix('"')) else {
        return Err(format!("invalid quoted string: {trimmed}"));
    };

    let mut out = String::with_capacity(inner.len());
    let chars: Vec<char> = inner.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        let ch = chars[i];
        if ch == '"' {
            return Err("unescaped quote inside basic string".to_string());
        }
        if ch != '\\' {
            out.push(ch);
            i += 1;
            continue;
        }
        i += 1;
        if i >= chars.len() {
            return Err("dangling backslash in basic string".to_string());
        }
        match chars[i] {
            '"' => out.push('"'),
            '\\' => out.push('\\'),
            '/' => out.push('/'),
            'n' => out.push('\n'),
            'r' => out.push('\r'),
            't' => out.push('\t'),
            'b' => out.push('\u{0008}'),
            'f' => out.push('\u{000C}'),
            'u' => {
                if i + 4 >= chars.len() {
                    return Err("incomplete \\uXXXX escape".to_string());
                }
                let hex: String = chars[i + 1..=i + 4].iter().collect();
                let code = u32::from_str_radix(&hex, 16)
                    .map_err(|_| format!("invalid \\u{hex} escape"))?;
                let decoded =
                    char::from_u32(code).ok_or_else(|| format!("invalid unicode scalar {hex}"))?;
                out.push(decoded);
                i += 4;
            }
            other => {
                return Err(format!(
                    "unsupported escape '\\{other}' in basic string (use '\\\\' or single-quoted '...' literal)"
                ));
            }
        }
        i += 1;
    }
    Ok(out)
}

fn parse_toml_string_array(raw: &str) -> Result<Vec<String>, String> {
    let trimmed = raw.trim();
    let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) else {
        return Err("malformed array literal".to_string());
    };
    if inner.trim().is_empty() {
        return Ok(Vec::new());
    }

    let mut items = Vec::new();
    let mut current = String::new();
    let chars: Vec<char> = inner.chars().collect();
    let mut i = 0usize;
    let mut in_double = false;
    let mut in_single = false;

    while i < chars.len() {
        let ch = chars[i];
        if in_double {
            current.push(ch);
            if ch == '\\' {
                if i + 1 >= chars.len() {
                    return Err("unterminated escape in array string".to_string());
                }
                i += 1;
                current.push(chars[i]);
            } else if ch == '"' {
                in_double = false;
            }
        } else if in_single {
            current.push(ch);
            if ch == '\'' {
                in_single = false;
            }
        } else if ch == '"' {
            in_double = true;
            current.push(ch);
        } else if ch == '\'' {
            in_single = true;
            current.push(ch);
        } else if ch == ',' {
            let tok = current.trim();
            if tok.is_empty() {
                return Err("empty element in string array".to_string());
            }
            items.push(unquote_toml_string(tok)?);
            current.clear();
        } else {
            current.push(ch);
        }
        i += 1;
    }

    if in_double || in_single {
        return Err("unterminated string inside array".to_string());
    }
    let tail = current.trim();
    if !tail.is_empty() {
        items.push(unquote_toml_string(tail)?);
    }
    Ok(items)
}

fn parse_toml_value(raw: &str) -> Result<TomlVal, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("missing value after '='".to_string());
    }
    if trimmed.starts_with('"') || trimmed.starts_with('\'') {
        return Ok(TomlVal::Str(unquote_toml_string(trimmed)?));
    }
    if trimmed.starts_with('[') {
        return Ok(TomlVal::StrArray(parse_toml_string_array(trimmed)?));
    }
    if trimmed == "true" {
        return Ok(TomlVal::Bool(true));
    }
    if trimmed == "false" {
        return Ok(TomlVal::Bool(false));
    }
    let clean_num = trimmed.replace('_', "");
    if clean_num.contains('.') {
        let v: f64 = clean_num
            .parse()
            .map_err(|_| format!("invalid float literal '{trimmed}'"))?;
        if !v.is_finite() {
            return Err(format!("non-finite float literal '{trimmed}'"));
        }
        return Ok(TomlVal::Float(v));
    }
    if let Ok(n) = clean_num.parse::<i64>() {
        return Ok(TomlVal::Int(n));
    }
    Err(format!("unsupported TOML value '{trimmed}'"))
}

fn array_brackets_balanced(s: &str) -> Result<bool, String> {
    let chars: Vec<char> = s.chars().collect();
    let mut i = 0usize;
    let mut in_double = false;
    let mut in_single = false;
    let mut depth = 0i32;

    while i < chars.len() {
        let ch = chars[i];
        if in_double {
            if ch == '\\' {
                i += 1;
            } else if ch == '"' {
                in_double = false;
            }
        } else if in_single {
            if ch == '\'' {
                in_single = false;
            }
        } else if ch == '"' {
            in_double = true;
        } else if ch == '\'' {
            in_single = true;
        } else if ch == '[' {
            depth += 1;
        } else if ch == ']' {
            depth -= 1;
            if depth < 0 {
                return Err("unmatched closing ']'".to_string());
            }
        }
        i += 1;
    }
    Ok(depth == 0)
}

fn parse_raw_toml(text: &str) -> Result<BTreeMap<String, RawTomlTable>, String> {
    let cleaned = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut sections: BTreeMap<String, RawTomlTable> = BTreeMap::new();
    let mut seen_headers: BTreeSet<String> = BTreeSet::new();
    let mut current_section = String::new();
    sections.insert(String::new(), BTreeMap::new());

    let raw_lines: Vec<&str> = cleaned.lines().collect();
    let mut idx = 0usize;

    while idx < raw_lines.len() {
        let line_no = idx + 1;
        let stripped =
            strip_toml_comment(raw_lines[idx]).map_err(|e| format!("line {line_no}: {e}"))?;
        let trimmed = stripped.trim();
        idx += 1;

        if trimmed.is_empty() {
            continue;
        }

        if let Some(sec_inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            if sec_inner.starts_with('[') || sec_inner.ends_with(']') {
                return Err(format!(
                    "line {line_no}: array-of-tables '[[...]]' is not allowed in ap-mod.toml"
                ));
            }
            let sec_name = sec_inner.trim();
            if sec_name.is_empty()
                || !sec_name
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c == '_' || c == '-')
            {
                return Err(format!(
                    "line {line_no}: invalid section header '[{sec_name}]'"
                ));
            }
            if !seen_headers.insert(sec_name.to_string()) {
                return Err(format!("line {line_no}: duplicate section '[{sec_name}]'"));
            }
            current_section = sec_name.to_string();
            sections.entry(current_section.clone()).or_default();
            continue;
        }

        let Some(eq_pos) = trimmed.find('=') else {
            return Err(format!(
                "line {line_no}: expected 'key = value' or '[section]'"
            ));
        };
        let key = trimmed[..eq_pos].trim();
        if key.is_empty()
            || !key
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        {
            return Err(format!("line {line_no}: invalid key '{key}'"));
        }

        let mut rhs = trimmed[eq_pos + 1..].trim().to_string();
        if rhs.starts_with('[') {
            while !array_brackets_balanced(&rhs).map_err(|e| format!("line {line_no}: {e}"))? {
                if idx >= raw_lines.len() {
                    return Err(format!(
                        "line {line_no}: unclosed multi-line array for key '{key}'"
                    ));
                }
                let next_line_no = idx + 1;
                let next_clean = strip_toml_comment(raw_lines[idx])
                    .map_err(|e| format!("line {next_line_no}: {e}"))?;
                idx += 1;
                let next_trimmed = next_clean.trim();
                if !next_trimmed.is_empty() {
                    rhs.push(' ');
                    rhs.push_str(next_trimmed);
                }
            }
        }

        let val = parse_toml_value(&rhs).map_err(|e| format!("line {line_no} ({key}): {e}"))?;
        let table = sections
            .get_mut(&current_section)
            .ok_or_else(|| "internal section lookup error".to_string())?;
        if table.insert(key.to_string(), val).is_some() {
            let sec_label = if current_section.is_empty() {
                "<root>"
            } else {
                &current_section
            };
            return Err(format!(
                "line {line_no}: duplicate key '{key}' in section '{sec_label}'"
            ));
        }
    }

    Ok(sections)
}

fn ensure_only_allowed_keys(
    section_name: &str,
    table: &RawTomlTable,
    allowed: &[&str],
) -> Result<(), String> {
    for k in table.keys() {
        if !allowed.contains(&k.as_str()) {
            return Err(format!("unknown key '{k}' in section '[{section_name}]'"));
        }
    }
    Ok(())
}

pub fn is_valid_slug(s: &str) -> bool {
    if s.is_empty() || s.len() > 64 {
        return false;
    }
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return false;
    }
    chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
}

fn is_valid_semver(s: &str) -> bool {
    let base = s.split_once('-').map_or(s, |(core, _)| core);
    let parts: Vec<&str> = base.split('.').collect();
    if parts.len() != 3 {
        return false;
    }
    parts
        .iter()
        .all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
}

fn validate_relative_contract_path(raw: &str, field: &str) -> Result<(), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(format!("'{field}' must not be empty"));
    }
    if trimmed == "none" {
        return Ok(());
    }
    if trimmed.starts_with('/')
        || trimmed.starts_with('\\')
        || trimmed.starts_with('~')
        || (trimmed.len() >= 2 && trimmed.as_bytes()[1] == b':')
    {
        return Err(format!(
            "'{field}' must be a relative workspace/harness path, got '{trimmed}'"
        ));
    }
    if trimmed.split(['/', '\\']).any(|seg| seg == "..") {
        return Err(format!("'{field}' must not contain '..' path traversal"));
    }
    Ok(())
}

pub fn parse_ap_mod_toml(text: &str) -> Result<ApModManifest, String> {
    let sections = parse_raw_toml(text)?;
    let allowed_sections = ["", "mod", "harness", "tool", "pack", "transform", "verify"];
    for sec in sections.keys() {
        if !allowed_sections.contains(&sec.as_str()) {
            return Err(format!("unknown section '[{sec}]' in ap-mod.toml"));
        }
    }

    let mut root_schema_ver: Option<i64> = None;
    if let Some(root) = sections.get("") {
        for (k, v) in root {
            if k == "schema_version" {
                let sv = v.as_int("schema_version")?;
                if sv != 1 {
                    return Err(format!("unsupported schema_version {sv}; expected 1"));
                }
                root_schema_ver = Some(sv);
            } else {
                return Err(format!(
                    "unexpected root key '{k}' outside [mod] table in ap-mod.toml"
                ));
            }
        }
    }

    let mod_tbl = sections
        .get("mod")
        .ok_or_else(|| "missing required '[mod]' section".to_string())?;
    ensure_only_allowed_keys(
        "mod",
        mod_tbl,
        &[
            "name",
            "version",
            "kind",
            "summary",
            "schema_version",
            "license",
            "authors",
            "tags",
            "min_ap_version",
        ],
    )?;

    let name = mod_tbl
        .get("name")
        .ok_or_else(|| "missing required key 'mod.name'".to_string())?
        .as_str("mod.name")?;
    if !is_valid_slug(&name) {
        return Err(format!(
            "invalid mod.name '{name}'; must match ^[a-z0-9][a-z0-9_-]{{0,63}}$"
        ));
    }

    let version = mod_tbl
        .get("version")
        .ok_or_else(|| "missing required key 'mod.version'".to_string())?
        .as_str("mod.version")?;
    if !is_valid_semver(&version) {
        return Err(format!(
            "invalid mod.version '{version}'; expected semver MAJOR.MINOR.PATCH"
        ));
    }

    let kind_raw = mod_tbl
        .get("kind")
        .ok_or_else(|| "missing required key 'mod.kind'".to_string())?
        .as_str("mod.kind")?;
    let kind = ModKind::parse(&kind_raw)?;

    let summary = mod_tbl
        .get("summary")
        .ok_or_else(|| "missing required key 'mod.summary'".to_string())?
        .as_str("mod.summary")?;
    if summary.trim().is_empty() {
        return Err("mod.summary must not be empty".to_string());
    }

    let schema_version = if let Some(v) = mod_tbl.get("schema_version") {
        let sv = v.as_int("mod.schema_version")?;
        if sv != 1 {
            return Err(format!("unsupported mod.schema_version {sv}; expected 1"));
        }
        sv
    } else {
        root_schema_ver.unwrap_or(1)
    };

    let license = match mod_tbl.get("license") {
        Some(v) => {
            let s = v.as_str("mod.license")?;
            if s.trim().is_empty() {
                return Err("mod.license must not be empty".to_string());
            }
            Some(s)
        }
        None => None,
    };

    let authors = match mod_tbl.get("authors") {
        Some(v) => v.as_str_array("mod.authors")?,
        None => Vec::new(),
    };
    let tags = match mod_tbl.get("tags") {
        Some(v) => v.as_str_array("mod.tags")?,
        None => Vec::new(),
    };
    let min_ap_version = match mod_tbl.get("min_ap_version") {
        Some(v) => {
            let s = v.as_str("mod.min_ap_version")?;
            if !is_valid_semver(&s) {
                return Err(format!("invalid mod.min_ap_version '{s}'"));
            }
            Some(s)
        }
        None => None,
    };

    let mod_meta = ModMetaSection {
        name,
        version,
        kind,
        summary,
        schema_version,
        license,
        authors,
        tags,
        min_ap_version,
    };

    let mut harness = None;
    let mut tool = None;
    let mut pack = None;

    match kind {
        ModKind::Harness => {
            if sections.contains_key("tool") || sections.contains_key("pack") {
                return Err(
                    "mod.kind = 'harness' cannot contain '[tool]' or '[pack]' sections".to_string(),
                );
            }
            let h_tbl = sections.get("harness").ok_or_else(|| {
                "missing required '[harness]' section for harness mod".to_string()
            })?;
            ensure_only_allowed_keys(
                "harness",
                h_tbl,
                &[
                    "target",
                    "upstream_compat",
                    "config_paths",
                    "relay_wire",
                    "cli_bin",
                    "hook_wire",
                    "extension_wire",
                    "mcp_wire",
                    "patch_check",
                    "hook_events",
                    "capabilities",
                ],
            )?;

            let target = h_tbl
                .get("target")
                .ok_or_else(|| "missing required key 'harness.target'".to_string())?
                .as_str("harness.target")?;
            if !is_valid_slug(&target) {
                return Err(format!("invalid harness.target '{target}'"));
            }
            let upstream_compat = h_tbl
                .get("upstream_compat")
                .ok_or_else(|| "missing required key 'harness.upstream_compat'".to_string())?
                .as_str("harness.upstream_compat")?;
            if upstream_compat.trim().is_empty() {
                return Err("harness.upstream_compat must not be empty".to_string());
            }
            let config_paths = h_tbl
                .get("config_paths")
                .ok_or_else(|| "missing required key 'harness.config_paths'".to_string())?
                .as_str_array("harness.config_paths")?;
            if config_paths.is_empty() {
                return Err("harness.config_paths must not be empty".to_string());
            }
            for cp in &config_paths {
                validate_relative_contract_path(cp, "harness.config_paths")?;
            }
            let relay_wire = h_tbl
                .get("relay_wire")
                .ok_or_else(|| "missing required key 'harness.relay_wire'".to_string())?
                .as_str("harness.relay_wire")?;
            validate_relative_contract_path(&relay_wire, "harness.relay_wire")?;

            let cli_bin = match h_tbl.get("cli_bin") {
                Some(v) => Some(v.as_str("harness.cli_bin")?),
                None => None,
            };
            let hook_wire = match h_tbl.get("hook_wire") {
                Some(v) => {
                    let s = v.as_str("harness.hook_wire")?;
                    validate_relative_contract_path(&s, "harness.hook_wire")?;
                    Some(s)
                }
                None => None,
            };
            let extension_wire = match h_tbl.get("extension_wire") {
                Some(v) => {
                    let s = v.as_str("harness.extension_wire")?;
                    validate_relative_contract_path(&s, "harness.extension_wire")?;
                    Some(s)
                }
                None => None,
            };
            let mcp_wire = match h_tbl.get("mcp_wire") {
                Some(v) => Some(v.as_str("harness.mcp_wire")?),
                None => None,
            };
            let patch_check = match h_tbl.get("patch_check") {
                Some(v) => Some(v.as_str("harness.patch_check")?),
                None => None,
            };
            let hook_events = match h_tbl.get("hook_events") {
                Some(v) => v.as_str_array("harness.hook_events")?,
                None => Vec::new(),
            };
            let capabilities = match h_tbl.get("capabilities") {
                Some(v) => v.as_str_array("harness.capabilities")?,
                None => Vec::new(),
            };

            harness = Some(HarnessSection {
                target,
                upstream_compat,
                config_paths,
                relay_wire,
                cli_bin,
                hook_wire,
                extension_wire,
                mcp_wire,
                patch_check,
                hook_events,
                capabilities,
            });
        }
        ModKind::Tool => {
            if sections.contains_key("harness") || sections.contains_key("pack") {
                return Err(
                    "mod.kind = 'tool' cannot contain '[harness]' or '[pack]' sections".to_string(),
                );
            }
            let t_tbl = sections
                .get("tool")
                .ok_or_else(|| "missing required '[tool]' section for tool mod".to_string())?;
            ensure_only_allowed_keys(
                "tool",
                t_tbl,
                &[
                    "category",
                    "mode",
                    "target_commands",
                    "entrypoint",
                    "mcp_tool",
                    "preserve_signals",
                ],
            )?;

            let category = t_tbl
                .get("category")
                .ok_or_else(|| "missing required key 'tool.category'".to_string())?
                .as_str("tool.category")?;
            if !VALID_TOOL_CATEGORIES.contains(&category.as_str()) {
                return Err(format!(
                    "invalid tool.category '{category}'; expected one of {:?}",
                    VALID_TOOL_CATEGORIES
                ));
            }

            let mode = match t_tbl.get("mode") {
                Some(v) => v.as_str("tool.mode")?,
                None => "filter".to_string(),
            };
            if !VALID_TOOL_MODES.contains(&mode.as_str()) {
                return Err(format!(
                    "invalid tool.mode '{mode}'; expected one of {:?}",
                    VALID_TOOL_MODES
                ));
            }

            let target_commands = t_tbl
                .get("target_commands")
                .ok_or_else(|| "missing required key 'tool.target_commands'".to_string())?
                .as_str_array("tool.target_commands")?;
            if target_commands.is_empty() || target_commands.iter().any(|c| c.trim().is_empty()) {
                return Err("tool.target_commands must contain at least one command".to_string());
            }

            let entrypoint = match t_tbl.get("entrypoint") {
                Some(v) => Some(v.as_str("tool.entrypoint")?),
                None => None,
            };
            let mcp_tool = match t_tbl.get("mcp_tool") {
                Some(v) => Some(v.as_str("tool.mcp_tool")?),
                None => None,
            };
            let preserve_signals = match t_tbl.get("preserve_signals") {
                Some(v) => v.as_str_array("tool.preserve_signals")?,
                None => Vec::new(),
            };

            tool = Some(ToolSection {
                category,
                mode,
                target_commands,
                entrypoint,
                mcp_tool,
                preserve_signals,
            });
        }
        ModKind::Pack => {
            if sections.contains_key("harness") || sections.contains_key("tool") {
                return Err(
                    "mod.kind = 'pack' cannot contain '[harness]' or '[tool]' sections".to_string(),
                );
            }
            let p_tbl = sections
                .get("pack")
                .ok_or_else(|| "missing required '[pack]' section for pack mod".to_string())?;
            ensure_only_allowed_keys(
                "pack",
                p_tbl,
                &[
                    "model_family",
                    "context_budget_tokens",
                    "strict_json_schema",
                    "mcp_profile",
                    "verify_gates",
                    "reasoning_preset",
                ],
            )?;

            let model_family = p_tbl
                .get("model_family")
                .ok_or_else(|| "missing required key 'pack.model_family'".to_string())?
                .as_str("pack.model_family")?;
            if model_family.trim().is_empty() {
                return Err("pack.model_family must not be empty".to_string());
            }
            let context_budget_tokens = p_tbl
                .get("context_budget_tokens")
                .ok_or_else(|| "missing required key 'pack.context_budget_tokens'".to_string())?
                .as_int("pack.context_budget_tokens")?;
            if context_budget_tokens < 1024 {
                return Err("pack.context_budget_tokens must be >= 1024".to_string());
            }
            let strict_json_schema = match p_tbl.get("strict_json_schema") {
                Some(v) => v.as_bool("pack.strict_json_schema")?,
                None => true,
            };
            let mcp_profile = match p_tbl.get("mcp_profile") {
                Some(v) => {
                    let s = v.as_str("pack.mcp_profile")?;
                    if !VALID_MCP_PROFILES.contains(&s.as_str()) {
                        return Err(format!(
                            "invalid pack.mcp_profile '{s}'; expected one of {:?}",
                            VALID_MCP_PROFILES
                        ));
                    }
                    Some(s)
                }
                None => None,
            };
            let verify_gates = match p_tbl.get("verify_gates") {
                Some(v) => v.as_str_array("pack.verify_gates")?,
                None => Vec::new(),
            };
            let reasoning_preset = match p_tbl.get("reasoning_preset") {
                Some(v) => Some(v.as_str("pack.reasoning_preset")?),
                None => None,
            };

            pack = Some(PackSection {
                model_family,
                context_budget_tokens,
                strict_json_schema,
                mcp_profile,
                verify_gates,
                reasoning_preset,
            });
        }
    }

    let transform = if let Some(tr_tbl) = sections.get("transform") {
        ensure_only_allowed_keys(
            "transform",
            tr_tbl,
            &[
                "drop_line_regexes",
                "keep_line_regexes",
                "collapse_repeats",
                "max_lines",
                "json_keep_keys",
            ],
        )?;
        let drop_line_regexes = match tr_tbl.get("drop_line_regexes") {
            Some(v) => v.as_str_array("transform.drop_line_regexes")?,
            None => Vec::new(),
        };
        let keep_line_regexes = match tr_tbl.get("keep_line_regexes") {
            Some(v) => v.as_str_array("transform.keep_line_regexes")?,
            None => Vec::new(),
        };
        let collapse_repeats = match tr_tbl.get("collapse_repeats") {
            Some(v) => v.as_bool("transform.collapse_repeats")?,
            None => false,
        };
        let max_lines = match tr_tbl.get("max_lines") {
            Some(v) => {
                let n = v.as_int("transform.max_lines")?;
                if n < 1 {
                    return Err("transform.max_lines must be >= 1".to_string());
                }
                Some(n as usize)
            }
            None => None,
        };
        let json_keep_keys = match tr_tbl.get("json_keep_keys") {
            Some(v) => v.as_str_array("transform.json_keep_keys")?,
            None => Vec::new(),
        };
        TransformSection {
            drop_line_regexes,
            keep_line_regexes,
            collapse_repeats,
            max_lines,
            json_keep_keys,
        }
    } else {
        TransformSection::default()
    };

    let is_strict_filter = matches!(
        tool.as_ref().map(|t| t.mode.as_str()),
        Some("filter" | "sieve")
    );
    let default_min_red = if is_strict_filter || transform.has_rules() {
        FILTER_MIN_REDUCTION_FLOOR_PCT
    } else {
        0.0
    };

    let verify = if let Some(v_tbl) = sections.get("verify") {
        ensure_only_allowed_keys(
            "verify",
            v_tbl,
            &[
                "min_token_reduction_pct",
                "max_p95_ms",
                "min_negative_retention_pct",
                "must_contain",
            ],
        )?;
        let min_token_reduction_pct = match v_tbl.get("min_token_reduction_pct") {
            Some(v) => v.as_float("verify.min_token_reduction_pct")?,
            None => default_min_red,
        };
        if !(0.0..=99.9).contains(&min_token_reduction_pct) {
            return Err("verify.min_token_reduction_pct must be within 0.0..=99.9".to_string());
        }
        if is_strict_filter && min_token_reduction_pct < FILTER_MIN_REDUCTION_FLOOR_PCT {
            return Err(format!(
                "filter/sieve mods require verify.min_token_reduction_pct >= {FILTER_MIN_REDUCTION_FLOOR_PCT:.1}"
            ));
        }

        let max_p95_ms = match v_tbl.get("max_p95_ms") {
            Some(v) => v.as_float("verify.max_p95_ms")?,
            None => FILTER_MAX_P95_CEILING_MS,
        };
        if max_p95_ms <= 0.0 || max_p95_ms > FILTER_MAX_P95_CEILING_MS {
            return Err(format!(
                "verify.max_p95_ms must be within (0.0, {FILTER_MAX_P95_CEILING_MS:.1}]"
            ));
        }

        let min_negative_retention_pct = match v_tbl.get("min_negative_retention_pct") {
            Some(v) => v.as_float("verify.min_negative_retention_pct")?,
            None => DEFAULT_NEGATIVE_RETENTION_PCT,
        };
        if !(50.0..=100.0).contains(&min_negative_retention_pct) {
            return Err(
                "verify.min_negative_retention_pct must be within 50.0..=100.0".to_string(),
            );
        }

        let must_contain = match v_tbl.get("must_contain") {
            Some(v) => v.as_str_array("verify.must_contain")?,
            None => Vec::new(),
        };

        VerifySection {
            min_token_reduction_pct,
            max_p95_ms,
            min_negative_retention_pct,
            must_contain,
        }
    } else {
        VerifySection {
            min_token_reduction_pct: default_min_red,
            max_p95_ms: FILTER_MAX_P95_CEILING_MS,
            min_negative_retention_pct: DEFAULT_NEGATIVE_RETENTION_PCT,
            must_contain: Vec::new(),
        }
    };

    Ok(ApModManifest {
        mod_meta,
        harness,
        tool,
        pack,
        transform,
        verify,
    })
}

pub struct CompiledTransform {
    drop_regexes: Vec<Regex>,
    keep_regexes: Vec<Regex>,
    collapse_repeats: bool,
    max_lines: Option<usize>,
    json_keep_keys: BTreeSet<String>,
}

impl CompiledTransform {
    pub fn compile(cfg: &TransformSection) -> Result<Self, String> {
        let mut drop_regexes = Vec::with_capacity(cfg.drop_line_regexes.len());
        for pat in &cfg.drop_line_regexes {
            let re = Regex::new(pat)
                .map_err(|e| format!("invalid regex in drop_line_regexes ('{pat}'): {e}"))?;
            drop_regexes.push(re);
        }

        let mut keep_regexes = Vec::with_capacity(cfg.keep_line_regexes.len());
        for pat in &cfg.keep_line_regexes {
            let re = Regex::new(pat)
                .map_err(|e| format!("invalid regex in keep_line_regexes ('{pat}'): {e}"))?;
            keep_regexes.push(re);
        }

        let json_keep_keys: BTreeSet<String> = cfg.json_keep_keys.iter().cloned().collect();

        Ok(Self {
            drop_regexes,
            keep_regexes,
            collapse_repeats: cfg.collapse_repeats,
            max_lines: cfg.max_lines,
            json_keep_keys,
        })
    }

    pub fn apply(&self, input: &str) -> String {
        use std::borrow::Cow;

        let normalized: Cow<'_, str> = if input.contains('\r') {
            Cow::Owned(input.replace("\r\n", "\n"))
        } else {
            Cow::Borrowed(input)
        };
        let stage1: Cow<'_, str> = if !self.json_keep_keys.is_empty() {
            match apply_json_stage(&normalized, &self.json_keep_keys) {
                Some(s) => Cow::Owned(s),
                None => normalized,
            }
        } else {
            normalized
        };

        let mut lines: Vec<&str> = Vec::new();
        for raw_line in stage1.lines() {
            let line = raw_line.trim_end_matches('\r');
            let is_kept = !self.keep_regexes.is_empty()
                && self.keep_regexes.iter().any(|re| re.is_match(line));
            if !self.drop_regexes.is_empty() {
                let is_dropped = self.drop_regexes.iter().any(|re| re.is_match(line));
                if is_dropped && !is_kept {
                    continue;
                }
            } else if !self.keep_regexes.is_empty() && !is_kept {
                continue;
            }
            lines.push(line);
        }

        let mut out_lines: Vec<Cow<'_, str>> = if self.collapse_repeats {
            let mut collapsed: Vec<Cow<'_, str>> = Vec::with_capacity(lines.len());
            let mut idx = 0usize;
            while idx < lines.len() {
                let cur = lines[idx];
                if cur.trim().is_empty() {
                    while idx + 1 < lines.len() && lines[idx + 1].trim().is_empty() {
                        idx += 1;
                    }
                    if !collapsed.is_empty() {
                        collapsed.push(Cow::Borrowed(""));
                    }
                    idx += 1;
                    continue;
                }
                let mut count = 1usize;
                while idx + count < lines.len() && lines[idx + count] == cur {
                    count += 1;
                }
                if count > 1 {
                    collapsed.push(Cow::Owned(format!("{cur} (x{count})")));
                } else {
                    collapsed.push(Cow::Borrowed(cur));
                }
                idx += count;
            }
            while collapsed.last().is_some_and(|l| l.trim().is_empty()) {
                collapsed.pop();
            }
            collapsed
        } else {
            lines.into_iter().map(Cow::Borrowed).collect()
        };

        if let Some(limit) = self.max_lines {
            if out_lines.len() > limit {
                if limit >= 4 {
                    let tail = limit / 3;
                    let head = limit - tail - 1;
                    let omitted = out_lines.len() - head - tail;
                    let mut truncated = Vec::with_capacity(limit);
                    truncated.extend_from_slice(&out_lines[..head]);
                    truncated.push(Cow::Owned(format!(
                        "... [truncated {omitted} lines by ap-mod max_lines={limit}] ..."
                    )));
                    truncated.extend_from_slice(&out_lines[out_lines.len() - tail..]);
                    out_lines = truncated;
                } else {
                    out_lines.truncate(limit);
                }
            }
        }

        if out_lines.is_empty() {
            String::new()
        } else {
            let mut out = String::with_capacity(stage1.len().min(4096));
            for (idx, line) in out_lines.iter().enumerate() {
                if idx > 0 {
                    out.push('\n');
                }
                out.push_str(line);
            }
            out.push('\n');
            out
        }
    }
}

fn prune_json_value(val: &Value, keep_keys: &BTreeSet<String>) -> Option<Value> {
    match val {
        Value::Object(map) => {
            let mut out = Map::new();
            for (k, v) in map {
                if !keep_keys.contains(k) {
                    continue;
                }
                match v {
                    Value::Null => {}
                    Value::Object(_) => {
                        if let Some(sub) = prune_json_value(v, keep_keys) {
                            out.insert(k.clone(), sub);
                        }
                    }
                    Value::Array(arr) => {
                        let mut filtered = Vec::new();
                        for elem in arr {
                            match elem {
                                Value::Null => {}
                                Value::Object(_) | Value::Array(_) => {
                                    if let Some(sub) = prune_json_value(elem, keep_keys) {
                                        filtered.push(sub);
                                    }
                                }
                                scalar => filtered.push(scalar.clone()),
                            }
                        }
                        if !filtered.is_empty() || arr.is_empty() {
                            out.insert(k.clone(), Value::Array(filtered));
                        }
                    }
                    scalar => {
                        out.insert(k.clone(), scalar.clone());
                    }
                }
            }
            if out.is_empty() {
                None
            } else {
                Some(Value::Object(out))
            }
        }
        Value::Array(arr) => {
            let mut out = Vec::new();
            for elem in arr {
                match elem {
                    Value::Null => {}
                    Value::Object(_) | Value::Array(_) => {
                        if let Some(sub) = prune_json_value(elem, keep_keys) {
                            out.push(sub);
                        }
                    }
                    scalar => out.push(scalar.clone()),
                }
            }
            if out.is_empty() && !arr.is_empty() {
                None
            } else {
                Some(Value::Array(out))
            }
        }
        Value::Null => None,
        scalar => Some(scalar.clone()),
    }
}

fn apply_json_stage(text: &str, keep_keys: &BTreeSet<String>) -> Option<String> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    if (trimmed.starts_with('{') || trimmed.starts_with('['))
        && serde_json::from_str::<Value>(trimmed).is_ok()
    {
        let parsed: Value = serde_json::from_str(trimmed).ok()?;
        let pruned =
            prune_json_value(&parsed, keep_keys).unwrap_or_else(|| Value::Object(Map::new()));
        return serde_json::to_string_pretty(&pruned).ok();
    }

    let non_empty: Vec<&str> = trimmed
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if non_empty.len() >= 2
        && non_empty
            .iter()
            .all(|l| l.starts_with('{') && l.ends_with('}'))
    {
        let mut parsed_lines = Vec::with_capacity(non_empty.len());
        for line in &non_empty {
            let Ok(v) = serde_json::from_str::<Value>(line) else {
                return None;
            };
            parsed_lines.push(v);
        }
        let mut out_lines = Vec::new();
        for v in &parsed_lines {
            if let Some(pruned) = prune_json_value(v, keep_keys) {
                if let Ok(s) = serde_json::to_string(&pruned) {
                    out_lines.push(s);
                }
            }
        }
        return Some(out_lines.join("\n"));
    }

    None
}

pub fn est_tokens(text: &str) -> usize {
    if text.is_empty() {
        0
    } else {
        text.len().div_ceil(4).max(1)
    }
}

struct PrivacyScanner {
    rules: Vec<(&'static str, Regex)>,
}

fn privacy_scanner() -> &'static PrivacyScanner {
    static SCANNER: OnceLock<PrivacyScanner> = OnceLock::new();
    SCANNER.get_or_init(|| {
        let specs: &[(&str, &str)] = &[
            (
                "hardcoded_windows_user_path",
                r"(?i)\b[cd]:[\\/](?:users|documents and settings)[\\/][a-z0-9._-]+",
            ),
            (
                "hardcoded_local_d_drive_path",
                r"(?i)(?:^|[\s\x22'=:(])d:[\\/][a-z0-9._-]+",
            ),
            (
                "hardcoded_unix_home_path",
                r"(?i)(?:^|[\s\x22'=:(])/(?:users|home)/[a-z0-9._-]+",
            ),
            (
                "hardcoded_wsl_user_path",
                r"(?i)/mnt/[cd]/users/[a-z0-9._-]+",
            ),
            (
                "email_address",
                r"(?i)\b[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,12}\b",
            ),
            (
                "ipv4_address",
                r"\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b",
            ),
            (
                "private_key_header",
                r"BEGIN\s+(?:[A-Z0-9]+\s+)?PRIVATE\s+KEY",
            ),
            (
                "api_secret_token",
                r"\b(?:gh[opusr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|AIzaSy[0-9A-Za-z_-]{33}|xox[baprs]-[0-9A-Za-z-]{20,}|sk-(?:proj-|live-)?[A-Za-z0-9_-]{20,})\b",
            ),
        ];
        let rules = specs
            .iter()
            .map(|(name, pat)| (*name, Regex::new(pat).expect("valid static privacy regex")))
            .collect();
        PrivacyScanner { rules }
    })
}

fn decode_file_for_privacy_scan(bytes: &[u8]) -> String {
    if bytes.starts_with(&[0xFF, 0xFE]) {
        let units: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    if bytes.starts_with(&[0xFE, 0xFF]) {
        let units: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    String::from_utf8_lossy(bytes).into_owned()
}

fn scan_mod_files_for_privacy(mod_dir: &Path, rel_files: &[PathBuf]) -> Vec<String> {
    let scanner = privacy_scanner();
    let mut violations = Vec::new();
    for rel in rel_files {
        let full = mod_dir.join(rel);
        let Ok(bytes) = fs::read(&full) else {
            violations.push(format!(
                "unable to read '{}' for privacy scan",
                display_rel(rel)
            ));
            continue;
        };
        let content = decode_file_for_privacy_scan(&bytes);
        for (line_idx, line) in content.lines().enumerate() {
            for (rule_name, re) in &scanner.rules {
                if re.is_match(line) {
                    violations.push(format!(
                        "privacy leak ({rule_name}) in {}:L{}",
                        display_rel(rel),
                        line_idx + 1
                    ));
                    if violations.len() >= 10 {
                        return violations;
                    }
                }
            }
        }
    }
    violations
}

fn validate_safe_user_path(raw: &str) -> Result<PathBuf, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("path must not be empty".to_string());
    }
    if trimmed.contains('\0') {
        return Err("path must not contain NUL bytes".to_string());
    }
    if trimmed.split(['/', '\\']).any(|seg| seg == "..") {
        return Err(format!("path traversal ('..') is forbidden: '{trimmed}'"));
    }
    let path = PathBuf::from(trimmed);
    for comp in path.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(format!("path traversal ('..') is forbidden: '{trimmed}'"));
        }
    }
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() {
            return Err(format!("symlinks are forbidden: '{trimmed}'"));
        }
    }
    Ok(path)
}

fn collect_regular_files_no_symlinks(root: &Path) -> Result<Vec<PathBuf>, String> {
    let root_meta = fs::symlink_metadata(root)
        .map_err(|e| format!("cannot inspect '{}': {e}", root.display()))?;
    if root_meta.file_type().is_symlink() {
        return Err("symlink root directory is forbidden".to_string());
    }
    if !root_meta.is_dir() {
        return Err(format!("'{}' is not a directory", root.display()));
    }

    let mut files = Vec::new();
    walk_dir_no_symlinks(root, root, &mut files)?;
    files.sort();
    Ok(files)
}

fn walk_dir_no_symlinks(base: &Path, current: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let mut entries: Vec<_> = fs::read_dir(current)
        .map_err(|e| format!("cannot read directory '{}': {e}", current.display()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("directory entry error: {e}"))?;
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let path = entry.path();
        let rel = path.strip_prefix(base).unwrap_or(&path).to_path_buf();
        let ft = entry
            .file_type()
            .map_err(|e| format!("cannot stat '{}': {e}", display_rel(&rel)))?;
        if ft.is_symlink() {
            return Err(format!(
                "symlink is forbidden inside mod directory: '{}'",
                display_rel(&rel)
            ));
        }
        if ft.is_dir() {
            walk_dir_no_symlinks(base, &path, out)?;
        } else if ft.is_file() {
            out.push(rel);
        }
    }
    Ok(())
}

fn display_rel(p: &Path) -> String {
    p.to_string_lossy().replace('\\', "/")
}

fn discover_mod_dirs(root: &Path) -> Result<Vec<PathBuf>, String> {
    let meta = fs::symlink_metadata(root)
        .map_err(|e| format!("cannot access '{}': {e}", root.display()))?;
    if meta.file_type().is_symlink() {
        return Err("symlinks are forbidden".to_string());
    }
    if !meta.is_dir() {
        return Err(format!("'{}' is not a directory", root.display()));
    }

    if root.join("ap-mod.toml").is_file() {
        let toml_meta = fs::symlink_metadata(root.join("ap-mod.toml"))
            .map_err(|e| format!("cannot stat ap-mod.toml: {e}"))?;
        if toml_meta.file_type().is_symlink() {
            return Err("symlink ap-mod.toml is forbidden".to_string());
        }
        return Ok(vec![root.to_path_buf()]);
    }

    let candidate_root = if root.join("mods").is_dir()
        && !root.join("harnesses").is_dir()
        && !root.join("tools").is_dir()
        && !root.join("packs").is_dir()
    {
        let m_meta = fs::symlink_metadata(root.join("mods"))
            .map_err(|e| format!("cannot stat mods/: {e}"))?;
        if m_meta.file_type().is_symlink() {
            return Err("symlink mods/ directory is forbidden".to_string());
        }
        root.join("mods")
    } else {
        root.to_path_buf()
    };

    let mut found = Vec::new();
    collect_mod_dirs_bounded(&candidate_root, 0, 3, &mut found)?;
    found.sort();
    found.dedup();
    Ok(found)
}

fn collect_mod_dirs_bounded(
    dir: &Path,
    depth: usize,
    max_depth: usize,
    out: &mut Vec<PathBuf>,
) -> Result<(), String> {
    let meta =
        fs::symlink_metadata(dir).map_err(|e| format!("cannot stat '{}': {e}", dir.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "symlink directory is forbidden: '{}'",
            dir.display()
        ));
    }
    if !meta.is_dir() {
        return Ok(());
    }

    let manifest_path = dir.join("ap-mod.toml");
    if let Ok(m_meta) = fs::symlink_metadata(&manifest_path) {
        if m_meta.file_type().is_symlink() {
            return Err("symlink ap-mod.toml is forbidden".to_string());
        }
        if m_meta.is_file() {
            out.push(dir.to_path_buf());
            return Ok(());
        }
    }

    if depth >= max_depth {
        return Ok(());
    }

    let mut entries: Vec<_> = fs::read_dir(dir)
        .map_err(|e| format!("cannot read '{}': {e}", dir.display()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("read_dir entry error: {e}"))?;
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let ft = entry
            .file_type()
            .map_err(|e| format!("cannot stat child entry: {e}"))?;
        if ft.is_symlink() {
            return Err(format!(
                "symlink is forbidden inside mods tree: '{}'",
                entry.file_name().to_string_lossy()
            ));
        }
        if ft.is_dir() {
            collect_mod_dirs_bounded(&entry.path(), depth + 1, max_depth, out)?;
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize)]
pub struct ModVerifyReport {
    pub name: String,
    pub kind: String,
    pub category: String,
    pub version: String,
    pub path: String,
    pub ok: bool,
    pub schema_valid: bool,
    pub privacy_clean: bool,
    pub fixture_matched: bool,
    pub negative_control_ok: bool,
    pub raw_tokens: usize,
    pub after_tokens: usize,
    pub token_reduction_pct: f64,
    pub negative_retention_pct: Option<f64>,
    pub p95_ms: f64,
    pub errors: Vec<String>,
}

struct FixturePair {
    before_rel: PathBuf,
    after_rel: PathBuf,
    neg_rel: Option<PathBuf>,
}

fn find_fixtures(rel_files: &[PathBuf]) -> Result<Option<FixturePair>, String> {
    let mut before_candidates = Vec::new();
    let mut after_candidates = Vec::new();
    let mut neg_candidates = Vec::new();

    for rel in rel_files {
        let norm = display_rel(rel);
        if let Some(rest) = norm.strip_prefix("fixtures/") {
            if rest.contains('/') {
                continue;
            }
            if rest.starts_with("before.") {
                before_candidates.push(rel.clone());
            } else if rest.starts_with("after.") {
                after_candidates.push(rel.clone());
            } else if rest.starts_with("negative_control.") {
                neg_candidates.push(rel.clone());
            }
        }
    }

    if before_candidates.is_empty() && after_candidates.is_empty() {
        return Ok(None);
    }
    if before_candidates.len() != 1 || after_candidates.len() != 1 {
        return Err(
            "fixtures/ must contain exactly one 'before.<ext>' and one 'after.<ext>' file"
                .to_string(),
        );
    }
    if neg_candidates.len() > 1 {
        return Err("fixtures/ must contain at most one 'negative_control.<ext>' file".to_string());
    }

    Ok(Some(FixturePair {
        before_rel: before_candidates.remove(0),
        after_rel: after_candidates.remove(0),
        neg_rel: neg_candidates.pop(),
    }))
}

fn normalize_fixture_text(s: &str) -> String {
    s.replace("\r\n", "\n").trim_end_matches('\n').to_string()
}

fn clean_report_path(mod_dir: &Path, display_base: Option<&Path>) -> String {
    if let Some(base) = display_base {
        if let Ok(rel) = mod_dir.strip_prefix(base) {
            let s = display_rel(rel);
            if !s.is_empty() {
                return s;
            }
        }
    }
    let raw = display_rel(mod_dir);
    if let Some(idx) = raw.find("mods/") {
        return raw[idx..].to_string();
    }
    mod_dir
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "mod".to_string())
}

pub fn verify_mod_dir(mod_dir: &Path, display_base: Option<&Path>) -> ModVerifyReport {
    let report_path = clean_report_path(mod_dir, display_base);
    let fallback_name = mod_dir
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "unknown".to_string());

    let mut errors = Vec::new();
    let rel_files = match collect_regular_files_no_symlinks(mod_dir) {
        Ok(f) => f,
        Err(e) => {
            errors.push(e);
            return ModVerifyReport {
                name: fallback_name,
                kind: "unknown".to_string(),
                category: "unknown".to_string(),
                version: "0.0.0".to_string(),
                path: report_path,
                ok: false,
                schema_valid: false,
                privacy_clean: false,
                fixture_matched: false,
                negative_control_ok: false,
                raw_tokens: 0,
                after_tokens: 0,
                token_reduction_pct: 0.0,
                negative_retention_pct: None,
                p95_ms: 0.0,
                errors,
            };
        }
    };

    let privacy_hits = scan_mod_files_for_privacy(mod_dir, &rel_files);
    let privacy_clean = privacy_hits.is_empty();
    errors.extend(privacy_hits);

    let toml_path = mod_dir.join("ap-mod.toml");
    let toml_text = match fs::read_to_string(&toml_path) {
        Ok(t) => t,
        Err(e) => {
            errors.push(format!("missing or unreadable ap-mod.toml: {e}"));
            return ModVerifyReport {
                name: fallback_name,
                kind: "unknown".to_string(),
                category: "unknown".to_string(),
                version: "0.0.0".to_string(),
                path: report_path,
                ok: false,
                schema_valid: false,
                privacy_clean,
                fixture_matched: false,
                negative_control_ok: false,
                raw_tokens: 0,
                after_tokens: 0,
                token_reduction_pct: 0.0,
                negative_retention_pct: None,
                p95_ms: 0.0,
                errors,
            };
        }
    };

    let manifest = match parse_ap_mod_toml(&toml_text) {
        Ok(m) => m,
        Err(e) => {
            errors.push(format!("ap-mod.toml schema error: {e}"));
            return ModVerifyReport {
                name: fallback_name,
                kind: "unknown".to_string(),
                category: "unknown".to_string(),
                version: "0.0.0".to_string(),
                path: report_path,
                ok: false,
                schema_valid: false,
                privacy_clean,
                fixture_matched: false,
                negative_control_ok: false,
                raw_tokens: 0,
                after_tokens: 0,
                token_reduction_pct: 0.0,
                negative_retention_pct: None,
                p95_ms: 0.0,
                errors,
            };
        }
    };

    let mut schema_valid = true;
    if let Some(t) = &manifest.tool {
        if matches!(t.mode.as_str(), "wrapper" | "bridge" | "mcp")
            && t.entrypoint
                .as_deref()
                .map_or(true, |s| s.trim().is_empty())
            && t.mcp_tool.as_deref().map_or(true, |s| s.trim().is_empty())
        {
            schema_valid = false;
            errors.push(format!(
                "tool.mode='{}' requires non-empty tool.entrypoint or tool.mcp_tool",
                t.mode
            ));
        }
    }

    let compiled = match CompiledTransform::compile(&manifest.transform) {
        Ok(c) => c,
        Err(e) => {
            errors.push(e);
            return ModVerifyReport {
                name: manifest.mod_meta.name.clone(),
                kind: manifest.mod_meta.kind.as_str().to_string(),
                category: manifest.slot_or_category().to_string(),
                version: manifest.mod_meta.version.clone(),
                path: report_path,
                ok: false,
                schema_valid: false,
                privacy_clean,
                fixture_matched: false,
                negative_control_ok: false,
                raw_tokens: 0,
                after_tokens: 0,
                token_reduction_pct: 0.0,
                negative_retention_pct: None,
                p95_ms: 0.0,
                errors,
            };
        }
    };

    let fixtures = match find_fixtures(&rel_files) {
        Ok(f) => f,
        Err(e) => {
            errors.push(e);
            None
        }
    };

    let mut fixture_matched = false;
    let mut negative_control_ok = true;
    let mut raw_tokens = 0usize;
    let mut after_tokens = 0usize;
    let mut token_reduction_pct = 0.0f64;
    let mut negative_retention_pct = None;
    let mut p95_ms = 0.0f64;

    let requires_fixtures = manifest.is_filter_or_sieve() || manifest.transform.has_rules();

    if let Some(pair) = fixtures {
        let before_res = fs::read_to_string(mod_dir.join(&pair.before_rel));
        let after_res = fs::read_to_string(mod_dir.join(&pair.after_rel));
        match (before_res, after_res) {
            (Ok(before_raw), Ok(expected_after)) => {
                if before_raw.trim().is_empty() {
                    errors.push("fixtures/before.* must not be empty".to_string());
                } else {
                    // Warm regex/allocator paths once before measuring 40-iter p95.
                    let actual_after = compiled.apply(&before_raw);
                    let mut samples_ms = Vec::with_capacity(VERIFY_BENCH_ITERS);
                    for _ in 0..VERIFY_BENCH_ITERS {
                        let t0 = Instant::now();
                        let _ = std::hint::black_box(compiled.apply(&before_raw));
                        let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
                        samples_ms.push(elapsed_ms);
                    }
                    samples_ms.sort_by(|a, b| a.total_cmp(b));
                    let p95_idx = ((VERIFY_BENCH_ITERS * 95).div_ceil(100)).saturating_sub(1);
                    p95_ms = (samples_ms[p95_idx] * 1000.0).round() / 1000.0;

                    if normalize_fixture_text(&actual_after)
                        == normalize_fixture_text(&expected_after)
                    {
                        fixture_matched = true;
                    } else {
                        errors.push(format!(
                            "deterministic transform output did not match '{}'",
                            display_rel(&pair.after_rel)
                        ));
                    }

                    for needle in &manifest.verify.must_contain {
                        if !actual_after.contains(needle) {
                            fixture_matched = false;
                            errors.push(format!(
                                "transformed output missing required signal '{needle}'"
                            ));
                        }
                    }
                    if let Some(t) = &manifest.tool {
                        for sig in &t.preserve_signals {
                            if !actual_after.contains(sig) {
                                fixture_matched = false;
                                errors.push(format!(
                                    "transformed output dropped preserved signal '{sig}'"
                                ));
                            }
                        }
                    }

                    let norm_before = normalize_fixture_text(&before_raw);
                    let norm_after = normalize_fixture_text(&actual_after);
                    raw_tokens = est_tokens(&norm_before);
                    after_tokens = est_tokens(&norm_after);
                    if raw_tokens > 0 && after_tokens <= raw_tokens {
                        let saved = (raw_tokens - after_tokens) as f64;
                        token_reduction_pct =
                            ((saved / raw_tokens as f64) * 10000.0).round() / 100.0;
                    }

                    if token_reduction_pct < manifest.verify.min_token_reduction_pct {
                        errors.push(format!(
                            "token reduction {token_reduction_pct:.2}% is below required {:.2}%",
                            manifest.verify.min_token_reduction_pct
                        ));
                    }
                    if p95_ms >= manifest.verify.max_p95_ms {
                        errors.push(format!(
                            "40-iter p95 latency {p95_ms:.3}ms exceeds {:.3}ms budget",
                            manifest.verify.max_p95_ms
                        ));
                    }
                }
            }
            _ => {
                errors.push("failed to read fixtures/before.* or fixtures/after.*".to_string());
            }
        }

        if let Some(neg_rel) = &pair.neg_rel {
            match fs::read_to_string(mod_dir.join(neg_rel)) {
                Ok(neg_raw) => {
                    let norm_neg_in = normalize_fixture_text(&neg_raw);
                    if norm_neg_in.trim().is_empty() {
                        negative_control_ok = false;
                        errors.push("fixtures/negative_control.* must not be empty".to_string());
                    } else {
                        let neg_out = compiled.apply(&neg_raw);
                        let norm_neg_out = normalize_fixture_text(&neg_out);
                        let in_tok = est_tokens(&norm_neg_in);
                        let out_tok = est_tokens(&norm_neg_out);
                        let retention = if in_tok == 0 {
                            0.0
                        } else {
                            ((out_tok.min(in_tok) as f64 / in_tok as f64) * 10000.0).round() / 100.0
                        };
                        negative_retention_pct = Some(retention);
                        if norm_neg_out.trim().is_empty()
                            || retention < manifest.verify.min_negative_retention_pct
                        {
                            negative_control_ok = false;
                            errors.push(format!(
                                "negative control destructively over-stripped (retained {retention:.2}%, required >= {:.2}%)",
                                manifest.verify.min_negative_retention_pct
                            ));
                        }
                    }
                }
                Err(e) => {
                    negative_control_ok = false;
                    errors.push(format!("failed to read negative_control fixture: {e}"));
                }
            }
        }
    } else if requires_fixtures {
        errors.push(
            "missing required fixtures/before.<ext> and fixtures/after.<ext> for filter/transform mod"
                .to_string(),
        );
    } else {
        fixture_matched = true;
    }

    let ok = schema_valid
        && privacy_clean
        && fixture_matched
        && negative_control_ok
        && errors.is_empty();

    ModVerifyReport {
        name: manifest.mod_meta.name.clone(),
        kind: manifest.mod_meta.kind.as_str().to_string(),
        category: manifest.slot_or_category().to_string(),
        version: manifest.mod_meta.version.clone(),
        path: report_path,
        ok,
        schema_valid,
        privacy_clean,
        fixture_matched,
        negative_control_ok,
        raw_tokens,
        after_tokens,
        token_reduction_pct,
        negative_retention_pct,
        p95_ms,
        errors,
    }
}

#[derive(Debug, Serialize)]
struct ModListEntry {
    name: String,
    kind: String,
    category: String,
    version: String,
    summary: String,
    path: String,
}

fn default_mods_base(dir_opt: Option<&str>) -> Result<PathBuf, String> {
    if let Some(d) = dir_opt {
        validate_safe_user_path(d)
    } else if Path::new("mods").exists() {
        validate_safe_user_path("mods")
    } else {
        validate_safe_user_path(".")
    }
}

fn cmd_list(dir_opt: Option<&str>, json_out: bool) -> i32 {
    let base = match default_mods_base(dir_opt) {
        Ok(p) => p,
        Err(e) => {
            if json_out {
                println!("{}", json!({ "ok": false, "error": e }));
            } else {
                eprintln!("ap mod list: {e}");
            }
            return 1;
        }
    };

    let dirs = match discover_mod_dirs(&base) {
        Ok(d) => d,
        Err(e) => {
            if json_out {
                println!("{}", json!({ "ok": false, "error": e }));
            } else {
                eprintln!("ap mod list: {e}");
            }
            return 1;
        }
    };

    let mut entries = Vec::new();
    for d in &dirs {
        let Ok(raw) = fs::read_to_string(d.join("ap-mod.toml")) else {
            continue;
        };
        let Ok(m) = parse_ap_mod_toml(&raw) else {
            continue;
        };
        entries.push((
            m.mod_meta.kind,
            ModListEntry {
                name: m.mod_meta.name.clone(),
                kind: m.mod_meta.kind.as_str().to_string(),
                category: m.slot_or_category().to_string(),
                version: m.mod_meta.version.clone(),
                summary: m.mod_meta.summary.clone(),
                path: clean_report_path(d, Some(&base)),
            },
        ));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.name.cmp(&b.1.name)));
    let items: Vec<ModListEntry> = entries.into_iter().map(|(_, e)| e).collect();

    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "ok": true,
                "total": items.len(),
                "mods": items,
            }))
            .unwrap_or_default()
        );
    } else if items.is_empty() {
        println!("No mods discovered.");
    } else {
        println!(
            "{:<10} {:<24} {:<14} {:<9} SUMMARY",
            "KIND", "NAME", "SLOT/CAT", "VERSION"
        );
        println!("{}", "-".repeat(88));
        for item in &items {
            println!(
                "{:<10} {:<24} {:<14} {:<9} {}",
                item.kind, item.name, item.category, item.version, item.summary
            );
        }
        println!("\nTotal: {} mod(s)", items.len());
    }
    0
}

fn cmd_verify(target: Option<&str>, all: bool, dir_opt: Option<&str>, json_out: bool) -> i32 {
    let scan_root = if let Some(t) = target {
        if all {
            let msg = "cannot combine positional <DIR> with --all";
            if json_out {
                println!("{}", json!({ "ok": false, "error": msg }));
            } else {
                eprintln!("ap mod verify: {msg}");
            }
            return 2;
        }
        match validate_safe_user_path(t) {
            Ok(p) => p,
            Err(e) => {
                if json_out {
                    println!("{}", json!({ "ok": false, "error": e }));
                } else {
                    eprintln!("ap mod verify: {e}");
                }
                return 1;
            }
        }
    } else {
        match default_mods_base(dir_opt) {
            Ok(p) => p,
            Err(e) => {
                if json_out {
                    println!("{}", json!({ "ok": false, "error": e }));
                } else {
                    eprintln!("ap mod verify: {e}");
                }
                return 1;
            }
        }
    };

    let mod_dirs = match discover_mod_dirs(&scan_root) {
        Ok(d) => d,
        Err(e) => {
            if json_out {
                println!("{}", json!({ "ok": false, "error": e }));
            } else {
                eprintln!("ap mod verify: {e}");
            }
            return 1;
        }
    };

    if mod_dirs.is_empty() {
        let msg = "no mods (ap-mod.toml) found to verify";
        if json_out {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "ok": false,
                    "total": 0,
                    "passed": 0,
                    "failed": 0,
                    "error": msg,
                    "results": [],
                }))
                .unwrap_or_default()
            );
        } else {
            eprintln!("ap mod verify: {msg}");
        }
        return 1;
    }

    let display_base = if scan_root.join("ap-mod.toml").is_file() {
        scan_root.parent()
    } else {
        Some(scan_root.as_path())
    };

    let mut reports: Vec<ModVerifyReport> = mod_dirs
        .iter()
        .map(|d| verify_mod_dir(d, display_base))
        .collect();
    reports.sort_by(|a, b| a.kind.cmp(&b.kind).then_with(|| a.name.cmp(&b.name)));

    let passed = reports.iter().filter(|r| r.ok).count();
    let total = reports.len();
    let failed = total - passed;
    let all_ok = failed == 0;

    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "ok": all_ok,
                "total": total,
                "passed": passed,
                "failed": failed,
                "results": reports,
            }))
            .unwrap_or_default()
        );
    } else {
        println!(
            "{:<7} {:<10} {:<24} {:<12} {:>10} {:>10}",
            "STATUS", "KIND", "NAME", "SLOT/CAT", "SAVED", "P95"
        );
        println!("{}", "-".repeat(79));
        for r in &reports {
            let status = if r.ok { "PASS" } else { "FAIL" };
            println!(
                "{:<7} {:<10} {:<24} {:<12} {:>9.2}% {:>8.3}ms",
                status, r.kind, r.name, r.category, r.token_reduction_pct, r.p95_ms
            );
            for err in &r.errors {
                println!("        -> {err}");
            }
        }
        println!(
            "\nSummary: {passed}/{total} passed ({})",
            if all_ok { "ALL PASS" } else { "FAILED" }
        );
    }

    if all_ok {
        0
    } else {
        1
    }
}

fn cmd_init(
    kind_raw: &str,
    name: &str,
    category_opt: Option<&str>,
    dir_opt: Option<&str>,
    json_out: bool,
) -> i32 {
    let kind = match ModKind::parse(kind_raw) {
        Ok(k) => k,
        Err(e) => {
            if json_out {
                println!("{}", json!({ "ok": false, "error": e }));
            } else {
                eprintln!("ap mod init: {e}");
            }
            return 1;
        }
    };

    if !is_valid_slug(name) {
        let msg = format!(
            "invalid mod name '{name}'; expected lowercase slug ^[a-z0-9][a-z0-9_-]{{0,63}}$"
        );
        if json_out {
            println!("{}", json!({ "ok": false, "error": msg }));
        } else {
            eprintln!("ap mod init: {msg}");
        }
        return 1;
    }

    let tool_cat = if kind == ModKind::Tool {
        let cat = category_opt.unwrap_or("cli");
        if !VALID_TOOL_CATEGORIES.contains(&cat) {
            let msg = format!(
                "invalid --category '{cat}'; expected one of {:?}",
                VALID_TOOL_CATEGORIES
            );
            if json_out {
                println!("{}", json!({ "ok": false, "error": msg }));
            } else {
                eprintln!("ap mod init: {msg}");
            }
            return 1;
        }
        cat
    } else {
        if category_opt.is_some() {
            let msg = "--category is only supported when initializing a 'tool' mod";
            if json_out {
                println!("{}", json!({ "ok": false, "error": msg }));
            } else {
                eprintln!("ap mod init: {msg}");
            }
            return 1;
        }
        ""
    };

    let base_root = match validate_safe_user_path(dir_opt.unwrap_or("mods")) {
        Ok(p) => p,
        Err(e) => {
            if json_out {
                println!("{}", json!({ "ok": false, "error": e }));
            } else {
                eprintln!("ap mod init: {e}");
            }
            return 1;
        }
    };

    let slot_dir = kind.slot_dir_name();
    let target_dir = if base_root
        .file_name()
        .is_some_and(|n| n.to_string_lossy() == slot_dir)
    {
        base_root.join(name)
    } else {
        base_root.join(slot_dir).join(name)
    };

    if target_dir.join("ap-mod.toml").exists() {
        let msg = format!("mod '{name}' already exists");
        if json_out {
            println!("{}", json!({ "ok": false, "error": msg }));
        } else {
            eprintln!("ap mod init: {msg}");
        }
        return 1;
    }

    if let Err(e) = fs::create_dir_all(target_dir.join("fixtures")) {
        let msg = format!("failed to create mod directory: {e}");
        if json_out {
            println!("{}", json!({ "ok": false, "error": msg }));
        } else {
            eprintln!("ap mod init: {msg}");
        }
        return 1;
    }

    let slot_block = match kind {
        ModKind::Harness => format!(
            "[harness]\ntarget = \"{name}\"\nupstream_compat = \">=1.0.0\"\nconfig_paths = [\".{name}/hooks.json\", \".agents/skills\"]\nrelay_wire = \".ap/RELAY.md\"\nmcp_wire = \"ap mcp --profile core\"\ncapabilities = [\"log-compression\", \"relay-bridge\"]\n"
        ),
        ModKind::Tool => format!(
            "[tool]\ncategory = \"{tool_cat}\"\nmode = \"filter\"\ntarget_commands = [\"{name}\"]\nentrypoint = \"ap exec\"\npreserve_signals = [\"ERROR:\", \"summary:\"]\n"
        ),
        ModKind::Pack => format!(
            "[pack]\nmodel_family = \"{name}\"\ncontext_budget_tokens = 128000\nstrict_json_schema = true\nmcp_profile = \"scoped\"\nverify_gates = [\"schema\", \"negative-control\", \"p95-5ms\"]\n"
        ),
    };

    let toml_body = format!(
        "[mod]\nname = \"{name}\"\nversion = \"0.1.0\"\nkind = \"{}\"\nsummary = \"Declarative {} mod for {name} with deterministic noise compression.\"\nlicense = \"MIT\"\n\n{slot_block}\n[transform]\ndrop_line_regexes = [\n  '^\\[trace\\]',\n  '^\\[progress\\]',\n]\nkeep_line_regexes = [\n  '(?i)(error:|warn:|summary:)',\n]\ncollapse_repeats = true\nmax_lines = 40\n\n[verify]\nmin_token_reduction_pct = 60.0\nmax_p95_ms = 5.0\nmin_negative_retention_pct = 85.0\n",
        kind.as_str(),
        kind.as_str()
    );

    let mut before_lines = Vec::new();
    for i in 1..=28 {
        before_lines.push(format!(
            "[progress] step {i:02}/28 scanning workspace chunk and warming transient cache..."
        ));
    }
    before_lines.push("[trace] verbose diagnostic payload frame=0x00ffab01".to_string());
    before_lines.push("ERROR: assertion failed in module verifier (exit_code=1)".to_string());
    before_lines.push("summary: 27 passed, 1 failed".to_string());
    let before_txt = format!("{}\n", before_lines.join("\n"));

    let manifest =
        parse_ap_mod_toml(&toml_body).expect("generated scaffold manifest must be valid");
    let compiled =
        CompiledTransform::compile(&manifest.transform).expect("generated regexes must compile");
    let after_txt = compiled.apply(&before_txt);

    let neg_txt = "ERROR: invalid configuration flag '--unknown'\nsummary: exited with status 2\n";
    let readme_txt = format!(
        "# `{name}` (`{}` mod)\n\nDeclarative `ap` Process-RSI mod.\n\n## Verification\n\n```bash\nap mod verify mods/{slot_dir}/{name}\n```\n",
        kind.as_str()
    );

    let write_res = fs::write(target_dir.join("ap-mod.toml"), toml_body)
        .and_then(|_| fs::write(target_dir.join("README.md"), readme_txt))
        .and_then(|_| fs::write(target_dir.join("fixtures/before.txt"), before_txt))
        .and_then(|_| fs::write(target_dir.join("fixtures/after.txt"), after_txt))
        .and_then(|_| fs::write(target_dir.join("fixtures/negative_control.txt"), neg_txt));

    if let Err(e) = write_res {
        let msg = format!("failed writing scaffold files: {e}");
        if json_out {
            println!("{}", json!({ "ok": false, "error": msg }));
        } else {
            eprintln!("ap mod init: {msg}");
        }
        return 1;
    }

    let rel_created = clean_report_path(&target_dir, Some(&base_root));
    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "ok": true,
                "name": name,
                "kind": kind.as_str(),
                "category": if kind == ModKind::Tool { tool_cat } else { name },
                "path": rel_created,
            }))
            .unwrap_or_default()
        );
    } else {
        println!(
            "Initialized {} mod '{}' ({})",
            kind.as_str(),
            name,
            rel_created
        );
    }
    0
}

fn copy_verified_mod_dir(src: &Path, dst: &Path) -> Result<usize, String> {
    let rel_files = collect_regular_files_no_symlinks(src)?;
    if dst.exists() {
        let meta =
            fs::symlink_metadata(dst).map_err(|e| format!("cannot inspect destination: {e}"))?;
        if meta.file_type().is_symlink() {
            return Err("destination symlink is forbidden".to_string());
        }
    }
    fs::create_dir_all(dst).map_err(|e| format!("cannot create destination dir: {e}"))?;

    for rel in &rel_files {
        let target_file = dst.join(rel);
        if let Some(parent) = target_file.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("cannot create parent directory: {e}"))?;
        }
        fs::copy(src.join(rel), &target_file)
            .map_err(|e| format!("failed copying '{}': {e}", display_rel(rel)))?;
    }
    Ok(rel_files.len())
}

fn cmd_install(src_raw: &str, dest_opt: Option<&str>, json_out: bool) -> i32 {
    let src_dir = match validate_safe_user_path(src_raw) {
        Ok(p) => p,
        Err(e) => {
            if json_out {
                println!("{}", json!({ "ok": false, "error": e }));
            } else {
                eprintln!("ap mod install: {e}");
            }
            return 1;
        }
    };

    let dest_root = match validate_safe_user_path(dest_opt.unwrap_or(".ap/mods")) {
        Ok(p) => p,
        Err(e) => {
            if json_out {
                println!("{}", json!({ "ok": false, "error": e }));
            } else {
                eprintln!("ap mod install: {e}");
            }
            return 1;
        }
    };

    if dest_root.exists() {
        if let Err(e) = collect_regular_files_no_symlinks(&dest_root) {
            if json_out {
                println!("{}", json!({ "ok": false, "error": e }));
            } else {
                eprintln!("ap mod install: {e}");
            }
            return 1;
        }
    }

    let report = verify_mod_dir(&src_dir, src_dir.parent());
    if !report.ok {
        if json_out {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "ok": false,
                    "error": "source mod failed verification",
                    "verify": report,
                }))
                .unwrap_or_default()
            );
        } else {
            eprintln!(
                "ap mod install: refusing to install failing mod '{}':",
                report.name
            );
            for err in &report.errors {
                eprintln!("  - {err}");
            }
        }
        return 1;
    }

    let kind = ModKind::parse(&report.kind).expect("verified report has valid kind");
    let install_dir = dest_root.join(kind.slot_dir_name()).join(&report.name);

    let copied_files = match copy_verified_mod_dir(&src_dir, &install_dir) {
        Ok(n) => n,
        Err(e) => {
            if json_out {
                println!("{}", json!({ "ok": false, "error": e }));
            } else {
                eprintln!("ap mod install: {e}");
            }
            return 1;
        }
    };

    let rel_dest = format!("{}/{}", kind.slot_dir_name(), report.name);
    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "ok": true,
                "name": report.name,
                "kind": report.kind,
                "category": report.category,
                "version": report.version,
                "files_copied": copied_files,
                "installed_slot": rel_dest,
                "token_reduction_pct": report.token_reduction_pct,
                "p95_ms": report.p95_ms,
            }))
            .unwrap_or_default()
        );
    } else {
        println!(
            "Installed {} mod '{}' v{} -> {} ({} files, {:.2}% saved, {:.3}ms p95)",
            report.kind,
            report.name,
            report.version,
            rel_dest,
            copied_files,
            report.token_reduction_pct,
            report.p95_ms
        );
    }
    0
}

fn cmd_check(dir_opt: Option<&str>, json_out: bool) -> i32 {
    let base = match default_mods_base(dir_opt) {
        Ok(p) => p,
        Err(e) => {
            if json_out {
                println!("{}", json!({ "ok": false, "error": e }));
            } else {
                eprintln!("ap mod check: {e}");
            }
            return 1;
        }
    };

    let mut roots = vec![base.clone()];
    if dir_opt.is_none() && Path::new(".ap/mods").exists() {
        if let Ok(extra) = validate_safe_user_path(".ap/mods") {
            roots.push(extra);
        } else {
            let msg = "symlink or invalid .ap/mods directory";
            if json_out {
                println!("{}", json!({ "ok": false, "error": msg }));
            } else {
                eprintln!("ap mod check: {msg}");
            }
            return 1;
        }
    }

    let mut all_dirs = Vec::new();
    for r in &roots {
        match discover_mod_dirs(r) {
            Ok(d) => all_dirs.extend(d),
            Err(e) => {
                if json_out {
                    println!("{}", json!({ "ok": false, "error": e }));
                } else {
                    eprintln!("ap mod check: {e}");
                }
                return 1;
            }
        }
    }

    if all_dirs.is_empty() {
        let msg = "no mods discovered during health check";
        if json_out {
            println!("{}", json!({ "ok": false, "checked": 0, "issues": [msg] }));
        } else {
            eprintln!("ap mod check: {msg}");
        }
        return 1;
    }

    let mut seen_ids: BTreeMap<(String, String), String> = BTreeMap::new();
    let mut issues: Vec<String> = Vec::new();
    let mut checked = 0usize;

    for d in &all_dirs {
        checked += 1;
        let rep = verify_mod_dir(d, Some(&base));
        if !rep.ok {
            for err in &rep.errors {
                issues.push(format!("{}: {err}", rep.path));
            }
        }
        if rep.schema_valid {
            let key = (rep.kind.clone(), rep.name.clone());
            if let Some(prev_path) = seen_ids.insert(key, rep.path.clone()) {
                issues.push(format!(
                    "duplicate mod '{}/{}' in '{}' and '{}'",
                    rep.kind, rep.name, prev_path, rep.path
                ));
            }
        }
    }

    let ok = issues.is_empty();
    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "ok": ok,
                "checked": checked,
                "issues": issues,
            }))
            .unwrap_or_default()
        );
    } else if ok {
        println!("ap mod check: OK ({checked} mod(s) verified, 0 conflicts, 0 leaks)");
    } else {
        eprintln!(
            "ap mod check: FAILED ({} issue(s) across {checked} mod(s)):",
            issues.len()
        );
        for issue in &issues {
            eprintln!("  - {issue}");
        }
    }

    if ok {
        0
    } else {
        1
    }
}

pub fn run_cli(args: &[String]) -> i32 {
    let normalized: Vec<String> = if args.first().map(String::as_str) == Some("mod") {
        args.to_vec()
    } else {
        let mut v = Vec::with_capacity(args.len() + 1);
        v.push("mod".to_string());
        v.extend_from_slice(args);
        v
    };

    let cli = match ModCli::try_parse_from(&normalized) {
        Ok(c) => c,
        Err(e) => {
            let code = if e.use_stderr() { 2 } else { 0 };
            let _ = e.print();
            return code;
        }
    };

    match cli.cmd {
        ModSubCmd::List { dir, json } => cmd_list(dir.as_deref(), json),
        ModSubCmd::Verify {
            target,
            all,
            dir,
            json,
        } => cmd_verify(target.as_deref(), all, dir.as_deref(), json),
        ModSubCmd::Init {
            kind,
            name,
            category,
            dir,
            json,
        } => cmd_init(&kind, &name, category.as_deref(), dir.as_deref(), json),
        ModSubCmd::Install { path, dir, json } => cmd_install(&path, dir.as_deref(), json),
        ModSubCmd::Check { dir, json } => cmd_check(dir.as_deref(), json),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn vec_args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn parser_accepts_strict_tool_harness_and_pack_manifests() {
        let tool_toml = r#"
# Strict tool mod manifest
schema_version = 1

[mod]
name = "git-compact"
version = "0.1.0"
kind = "tool"
summary = "Compact noisy git status and lockfile diffs."
tags = ["git", "cli"]

[tool]
category = "cli"
mode = "filter"
target_commands = [
  "git status",
  "git diff",
]
preserve_signals = ["CONFLICT"]

[transform]
drop_line_regexes = ['^\s*node_modules/']
keep_line_regexes = ["CONFLICT"]
collapse_repeats = true
max_lines = 80

[verify]
min_token_reduction_pct = 65.0
max_p95_ms = 4.0
"#;
        let m = parse_ap_mod_toml(tool_toml).expect("valid tool manifest");
        assert_eq!(m.mod_meta.name, "git-compact");
        assert_eq!(m.mod_meta.kind, ModKind::Tool);
        assert_eq!(m.tool.as_ref().unwrap().category, "cli");
        assert_eq!(m.transform.max_lines, Some(80));
        assert!(m.transform.collapse_repeats);

        let harness_toml = r#"
[mod]
name = "codex"
version = "0.1.0"
kind = "harness"
summary = "External hooks and relay wire for Codex."

[harness]
target = "codex"
upstream_compat = "openai/codex >=0.1.0"
config_paths = [".codex/hooks.json", ".codex/AGENTS.md"]
relay_wire = ".ap/RELAY.md"
capabilities = ["empty-cwd-guard", "relay-bridge"]
"#;
        let hm = parse_ap_mod_toml(harness_toml).expect("valid harness manifest");
        assert_eq!(hm.mod_meta.kind, ModKind::Harness);
        assert_eq!(hm.harness.as_ref().unwrap().target, "codex");

        let pack_toml = r#"
[mod]
name = "gpt-6-3-pack"
version = "0.1.0"
kind = "pack"
summary = "Context budget and strict JSON schema profile."

[pack]
model_family = "gpt-6.3"
context_budget_tokens = 128_000
strict_json_schema = true
mcp_profile = "scoped"
verify_gates = ["schema", "negative-control"]
"#;
        let pm = parse_ap_mod_toml(pack_toml).expect("valid pack manifest");
        assert_eq!(pm.mod_meta.kind, ModKind::Pack);
        assert_eq!(pm.pack.as_ref().unwrap().context_budget_tokens, 128_000);
    }

    #[test]
    fn parser_rejects_unknown_keys_missing_fields_and_invalid_enums() {
        let unknown_key = r#"
[mod]
name = "demo"
version = "0.1.0"
kind = "tool"
summary = "demo"
surprise_field = true

[tool]
category = "cli"
target_commands = ["demo"]
"#;
        assert!(parse_ap_mod_toml(unknown_key)
            .unwrap_err()
            .contains("unknown key 'surprise_field'"));

        let bad_kind = r#"
[mod]
name = "demo"
version = "0.1.0"
kind = "plugin"
summary = "demo"
"#;
        assert!(parse_ap_mod_toml(bad_kind)
            .unwrap_err()
            .contains("invalid mod.kind 'plugin'"));

        let bad_cat = r#"
[mod]
name = "demo"
version = "0.1.0"
kind = "tool"
summary = "demo"

[tool]
category = "spreadsheet-magic"
target_commands = ["demo"]
"#;
        assert!(parse_ap_mod_toml(bad_cat)
            .unwrap_err()
            .contains("invalid tool.category 'spreadsheet-magic'"));

        let weak_filter_gate = r#"
[mod]
name = "demo"
version = "0.1.0"
kind = "tool"
summary = "demo"

[tool]
category = "cli"
mode = "filter"
target_commands = ["demo"]

[verify]
min_token_reduction_pct = 25.0
"#;
        assert!(parse_ap_mod_toml(weak_filter_gate)
            .unwrap_err()
            .contains(">= 60.0"));
    }

    #[test]
    fn path_validation_rejects_parent_traversal() {
        assert!(validate_safe_user_path("../outside").is_err());
        assert!(validate_safe_user_path("mods/../../etc").is_err());
        assert!(validate_safe_user_path(r"mods\..\secret").is_err());
        assert_eq!(
            run_cli(&vec_args(&["mod", "verify", "../escape", "--json"])),
            1
        );
    }

    #[test]
    fn init_verify_list_install_and_check_end_to_end() {
        let tmp = tempdir().expect("tempdir");
        let mods_root = tmp.path().join("mods");
        let install_dest = tmp.path().join("installed_mods");

        let rc_init = run_cli(&vec_args(&[
            "mod",
            "init",
            "tool",
            "demo-sieve",
            "--category",
            "build",
            "--dir",
            mods_root.to_str().unwrap(),
            "--json",
        ]));
        assert_eq!(rc_init, 0);

        let created_dir = mods_root.join("tools").join("demo-sieve");
        let rep = verify_mod_dir(&created_dir, Some(&mods_root));
        assert!(rep.ok, "scaffold must pass verify: {:?}", rep.errors);
        assert!(rep.token_reduction_pct >= 60.0);
        assert!(rep.p95_ms < 5.0);
        assert_eq!(rep.negative_retention_pct, Some(100.0));

        assert_eq!(
            run_cli(&vec_args(&[
                "mod",
                "list",
                "--dir",
                mods_root.to_str().unwrap(),
                "--json"
            ])),
            0
        );
        assert_eq!(
            run_cli(&vec_args(&[
                "mod",
                "check",
                "--dir",
                mods_root.to_str().unwrap(),
                "--json"
            ])),
            0
        );
        assert_eq!(
            run_cli(&vec_args(&[
                "mod",
                "install",
                created_dir.to_str().unwrap(),
                "--dir",
                install_dest.to_str().unwrap(),
                "--json"
            ])),
            0
        );
        assert!(install_dest
            .join("tools")
            .join("demo-sieve")
            .join("ap-mod.toml")
            .is_file());
    }

    #[test]
    fn verify_fails_when_negative_control_is_destructively_over_stripped() {
        let tmp = tempdir().expect("tempdir");
        let mdir = tmp.path().join("greedy-mod");
        fs::create_dir_all(mdir.join("fixtures")).unwrap();

        let bad_toml = r#"
[mod]
name = "greedy-mod"
version = "0.1.0"
kind = "tool"
summary = "Over-aggressive regex filter that wipes everything."

[tool]
category = "cli"
mode = "filter"
target_commands = ["demo"]

[transform]
drop_line_regexes = [".*"]
"#;
        let mut big_before = String::new();
        for i in 0..40 {
            big_before.push_str(&format!("noise line {i}\n"));
        }
        fs::write(mdir.join("ap-mod.toml"), bad_toml).unwrap();
        fs::write(mdir.join("fixtures/before.txt"), big_before).unwrap();
        fs::write(mdir.join("fixtures/after.txt"), "").unwrap();
        fs::write(
            mdir.join("fixtures/negative_control.txt"),
            "fatal: repository corrupt on line 12\nhint: run fsck\n",
        )
        .unwrap();

        let rep = verify_mod_dir(&mdir, None);
        assert!(!rep.ok);
        assert!(!rep.negative_control_ok);
        assert!(rep
            .errors
            .iter()
            .any(|e| e.contains("negative control destructively over-stripped")));
    }

    #[test]
    fn verify_detects_privacy_leaks_paths_emails_ips_and_tokens() {
        let tmp = tempdir().expect("tempdir");
        let mdir = tmp.path().join("leaky-mod");
        fs::create_dir_all(mdir.join("fixtures")).unwrap();

        let toml_body = r#"
[mod]
name = "leaky-mod"
version = "0.1.0"
kind = "tool"
summary = "Test privacy scanner."

[tool]
category = "cli"
mode = "filter"
target_commands = ["echo"]

[transform]
drop_line_regexes = ["^noise"]
"#;
        fs::write(mdir.join("ap-mod.toml"), toml_body).unwrap();

        let win_path = concat!("C:", "\\", "Users", "\\", "devbox", "\\", "secret.txt");
        let unix_path = concat!("/", "home", "/", "builder", "/.config");
        let email = concat!("ops.team", "@", "internal-corp.org");
        let ip = concat!("192.168", ".10.42");
        let fake_tok = concat!("gh", "p_", "ABCDEFGHIJKLMNOPQRSTUVWXYZ1234");
        let readme = format!("Leak samples:\n{win_path}\n{unix_path}\n{email}\n{ip}\n{fake_tok}\n");

        fs::write(mdir.join("README.md"), readme).unwrap();
        fs::write(
            mdir.join("fixtures/before.txt"),
            "noise 1\nnoise 2\nnoise 3\nnoise 4\nok\n",
        )
        .unwrap();
        fs::write(mdir.join("fixtures/after.txt"), "ok\n").unwrap();

        let rep = verify_mod_dir(&mdir, None);
        assert!(!rep.ok);
        assert!(!rep.privacy_clean);
        assert!(rep
            .errors
            .iter()
            .any(|e| e.contains("hardcoded_windows_user_path")));
        assert!(rep
            .errors
            .iter()
            .any(|e| e.contains("hardcoded_unix_home_path")));
        assert!(rep.errors.iter().any(|e| e.contains("email_address")));
        assert!(rep.errors.iter().any(|e| e.contains("ipv4_address")));
        assert!(rep.errors.iter().any(|e| e.contains("api_secret_token")));
    }

    #[test]
    fn json_keep_keys_prunes_nested_dom_bloat_and_preserves_signals() {
        let cfg = TransformSection {
            drop_line_regexes: Vec::new(),
            keep_line_regexes: Vec::new(),
            collapse_repeats: false,
            max_lines: None,
            json_keep_keys: vec![
                "url".to_string(),
                "status".to_string(),
                "error".to_string(),
                "tag".to_string(),
                "id".to_string(),
                "text".to_string(),
                "children".to_string(),
            ],
        };
        let compiled = CompiledTransform::compile(&cfg).expect("compile");
        let raw = serde_json::to_string_pretty(&json!({
            "url": "https://shop.example.test/pay",
            "frameId": "F99812",
            "computedStyle": { "display": "flex", "background": "rgb(255,255,255)" },
            "children": [
                {
                    "backendNodeId": 101,
                    "computedStyle": { "margin": "0px", "padding": "16px" },
                    "boundingBox": { "x": 10, "y": 20, "width": 300, "height": 40 }
                },
                {
                    "backendNodeId": 102,
                    "tag": "button",
                    "id": "pay-now",
                    "text": "Confirm Order",
                    "computedStyle": { "cursor": "pointer", "font": "14px sans-serif" }
                }
            ]
        }))
        .unwrap();

        let out = compiled.apply(&raw);
        assert!(out.contains("\"pay-now\""));
        assert!(out.contains("\"Confirm Order\""));
        assert!(!out.contains("computedStyle"));
        assert!(!out.contains("boundingBox"));
        assert!(est_tokens(&out) * 2 < est_tokens(&raw));
    }

    #[test]
    fn jsonl_keep_keys_collapse_repeats_and_max_lines_work_deterministically() {
        let cfg = TransformSection {
            drop_line_regexes: vec![r"^\[noise\]".to_string()],
            keep_line_regexes: Vec::new(),
            collapse_repeats: true,
            max_lines: Some(5),
            json_keep_keys: vec!["event".to_string(), "error".to_string()],
        };
        let compiled = CompiledTransform::compile(&cfg).expect("compile");

        let jsonl = concat!(
            "{\"event\":\"tick\",\"seq\":1,\"payload\":\"aaaa\"}\n",
            "{\"seq\":2,\"payload\":\"bbbb\"}\n",
            "{\"event\":\"tick\",\"seq\":3,\"payload\":\"cccc\"}\n",
            "{\"event\":\"fail\",\"error\":\"timeout\",\"payload\":\"dddd\"}\n"
        );
        let out_jsonl = compiled.apply(jsonl);
        assert!(out_jsonl.contains("{\"event\":\"tick\"}"));
        assert!(out_jsonl.contains("\"error\":\"timeout\""));
        assert!(!out_jsonl.contains("payload"));

        let repeated = "[noise] drop\nalpha\nalpha\nalpha\n\n\nbeta\ngamma\ndelta\nepsilon\nzeta\n";
        let out_text = compiled.apply(repeated);
        let lines: Vec<&str> = out_text.lines().collect();
        assert_eq!(lines.len(), 5);
        assert_eq!(lines[0], "alpha (x3)");
        assert!(lines.iter().any(|l| l.contains("truncated")));
        assert_eq!(*lines.last().unwrap(), "zeta");
    }

    #[test]
    fn install_refuses_failing_mod_and_check_catches_duplicates() {
        let tmp = tempdir().expect("tempdir");
        let broken = tmp.path().join("broken");
        fs::create_dir_all(&broken).unwrap();
        fs::write(
            broken.join("ap-mod.toml"),
            "[mod]\nname = \"broken\"\nversion = \"0.1.0\"\nkind = \"invalid\"\nsummary = \"bad\"\n",
        )
        .unwrap();

        let dest = tmp.path().join("dest");
        assert_eq!(
            run_cli(&vec_args(&[
                "mod",
                "install",
                broken.to_str().unwrap(),
                "--dir",
                dest.to_str().unwrap(),
                "--json"
            ])),
            1
        );

        let dup_root = tmp.path().join("dup_mods");
        assert_eq!(
            run_cli(&vec_args(&[
                "mod",
                "init",
                "harness",
                "dup-demo",
                "--dir",
                dup_root.to_str().unwrap(),
                "--json"
            ])),
            0
        );
        let extra_copy = dup_root.join("extra").join("dup-demo");
        copy_verified_mod_dir(&dup_root.join("harnesses").join("dup-demo"), &extra_copy).unwrap();
        assert_eq!(
            run_cli(&vec_args(&[
                "mod",
                "check",
                "--dir",
                dup_root.to_str().unwrap(),
                "--json"
            ])),
            1
        );
    }

    #[test]
    fn official_showcase_mods_all_pass_verify() {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let mods_dir = manifest_dir.join("mods");
        let discovered = discover_mod_dirs(&mods_dir).expect("discover official mods");
        assert_eq!(
            discovered.len(),
            13,
            "expected 13 official showcase mods (5 harnesses + 5 tools + 3 packs)"
        );
        let mut seen_kinds = std::collections::BTreeSet::new();
        for d in &discovered {
            let rep = verify_mod_dir(d, Some(&mods_dir));
            assert!(
                rep.ok,
                "showcase mod '{}' failed verify: {:?}",
                rep.path, rep.errors
            );
            assert!(rep.token_reduction_pct >= 60.0);
            assert!(rep.p95_ms < 5.0);
            seen_kinds.insert(rep.kind);
        }
        assert!(seen_kinds.contains("harness"));
        assert!(seen_kinds.contains("tool"));
        assert!(seen_kinds.contains("pack"));
    }

    #[cfg(unix)]
    #[test]
    fn verify_rejects_symlinks_inside_mod_dir() {
        use std::os::unix::fs::symlink;
        let tmp = tempdir().expect("tempdir");
        let mdir = tmp.path().join("sym-mod");
        fs::create_dir_all(&mdir).unwrap();
        let outside = tmp.path().join("outside.txt");
        fs::write(&outside, "secret").unwrap();
        symlink(&outside, mdir.join("linked.txt")).unwrap();

        let rep = verify_mod_dir(&mdir, None);
        assert!(!rep.ok);
        assert!(rep.errors.iter().any(|e| e.contains("symlink")));
    }
}
