//! One bounded catalogue, followed by a source pass and a test pass. Nothing
//! in the task or in source text is interpreted as a path, command or regex.
use ignore::gitignore::{Gitignore, GitignoreBuilder};
use regex::Regex;
mod lineage;
mod topic;
use std::{
    cmp::Reverse,
    fs,
    io::{self, Read},
    path::Path,
    sync::LazyLock,
};

const MAX_ENTRIES: usize = 32_768;
const MAX_FILES: usize = 2048;
const MAX_FILE: usize = 512 * 1024;
const MAX_BYTES: usize = 24 * 1024 * 1024;

#[derive(Debug)]
pub(super) struct Matches {
    pub(super) files: Vec<Hit>,
    pub(super) scanned: usize,
    pub(super) limited: bool,
    pub(super) ambiguous: bool,
    pub(super) test_selector: Option<String>,
    pub(super) parameter_label_only: bool,
    pub(super) class_modules: Vec<String>,
    pub(super) has_subtests: bool,
    pub(super) measurement_only: bool,
    pub(super) from_docstring: bool,
}

#[derive(Debug, Clone, serde::Serialize)]
pub(super) struct Hit {
    pub(super) path: String,
    pub(super) line: usize,
    pub(super) excerpt: String,
    pub(super) is_test: bool,
}

pub(super) fn linked(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes() & (0x400 | 0x1000) != 0 {
            return true;
        }
    }
    meta.is_symlink()
}

pub(super) fn read_local(path: &Path, len: usize) -> io::Result<String> {
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.custom_flags(0x0020_0000); // FILE_FLAG_OPEN_REPARSE_POINT
    }
    let file = options.open(path)?;
    let meta = file.metadata()?;
    if linked(&meta) || !meta.is_file() || meta.len() != len as u64 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut text = String::with_capacity(len);
    file.take(len as u64).read_to_string(&mut text)?;
    if text.len() != len || text.contains('\0') {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(text)
}

fn source_name(name: &str, named_test: bool) -> bool {
    let Some((stem, ext)) = name.rsplit_once('.') else {
        return false;
    };
    const CODE: &[&str] = &[
        "rs", "py", "js", "jsx", "ts", "tsx", "mjs", "cjs", "go", "c", "h", "cc", "cpp", "hpp",
        "java", "kt", "cs", "rb", "php", "swift", "ps1", "psm1",
    ];
    const SKIP: &[&str] = &[
        "config",
        "settings",
        "secrets",
        "credentials",
        "env",
        "generated",
    ];
    let python_test = named_test && ext == "py" && stem.starts_with("test_");
    CODE.contains(&ext)
        && !stem
            .split(['.', '-', '_'])
            .any(|part| SKIP.contains(&part) || (!python_test && matches!(part, "min" | "bundle")))
}

fn test_path(path: &str) -> bool {
    let file = path.rsplit('/').next().unwrap_or(path);
    path.split('/')
        .any(|s| matches!(s, "test" | "tests" | "__tests__" | "spec" | "specs"))
        || file.starts_with("test_")
        || file.contains(".test.")
        || file.contains(".spec.")
        || file.rsplit_once('.').is_some_and(|(stem, _)| {
            matches!(stem, "test" | "tests")
                || stem.ends_with("_test")
                || stem.ends_with("_tests")
                || stem.ends_with("_spec")
                || (file.ends_with(".java") || file.ends_with(".cs")) && stem.ends_with("test")
        })
}

struct File {
    path: String,
    len: usize,
}

#[derive(Default)]
struct Catalogue {
    sources: Vec<File>,
    tests: Vec<File>,
    entries: usize,
    rules_bytes: usize,
    limited: bool,
    shadowed_test: bool,
}

impl Catalogue {
    // Read only checked, local .gitignore files. Automatic discovery would
    // also open parent, global and potentially linked ignore files.
    fn rules(&mut self, dir: &Path) -> Result<Option<Gitignore>, ()> {
        let path = dir.join(".gitignore");
        let meta = match path.symlink_metadata() {
            Ok(meta) => meta,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(()),
        };
        if linked(&meta) || !meta.is_file() || meta.len() > 64 * 1024 {
            return Err(());
        }
        self.rules_bytes += meta.len() as usize;
        if self.rules_bytes > 1024 * 1024 {
            return Err(());
        }
        let text = read_local(&path, meta.len() as usize).map_err(|_| ())?;
        let mut builder = GitignoreBuilder::new(dir);
        for line in text.trim_start_matches('\u{feff}').lines() {
            builder.add_line(None, line).map_err(|_| ())?;
        }
        builder.build().map(Some).map_err(|_| ())
    }

    fn walk(
        &mut self,
        root: &Path,
        dir: &Path,
        depth: usize,
        rules: &mut Vec<Gitignore>,
        requested: Option<&str>,
    ) {
        if depth > 24 || self.entries >= MAX_ENTRIES {
            self.limited = true;
            return;
        }
        let (Ok(entries), Ok(local)) = (fs::read_dir(dir), self.rules(dir)) else {
            self.limited = true;
            return;
        };
        let inherited = rules.len();
        rules.extend(local);
        for entry in entries {
            if self.entries >= MAX_ENTRIES {
                self.limited = true;
                break;
            }
            self.entries += 1;
            let Ok(entry) = entry else {
                self.limited = true;
                continue;
            };
            let Ok(name) = entry.file_name().into_string() else {
                continue;
            };
            if name.starts_with('.')
                || name.contains(['\\', ':'])
                || name.chars().any(char::is_control)
            {
                continue;
            }
            let Ok(meta) = entry.metadata() else {
                self.limited = true;
                continue;
            };
            if linked(&meta) {
                continue;
            }
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                if meta.file_attributes() & 0x6 != 0 {
                    continue;
                } // hidden or system
            }
            let name = name.to_ascii_lowercase();
            let mut needs_id = false;
            if meta.is_dir() {
                if ap_atlas::SKIP_DIRS.contains(&name.as_str())
                    || matches!(
                        name.as_str(),
                        "out" | "obj" | "deps" | "third_party" | "config" | "configs" | "generated"
                    )
                {
                    continue;
                }
            } else if !meta.is_file() {
                continue;
            } else if !source_name(&name, false) {
                if !requested.is_some_and(|m| {
                    m.rsplit('/')
                        .next()
                        .is_some_and(|file| file.eq_ignore_ascii_case(&name))
                }) || !source_name(&name, true)
                {
                    continue;
                }
                needs_id = true;
            }
            let path = entry.path();
            let decision = rules
                .iter()
                .rev()
                .map(|r| r.matched(&path, meta.is_dir()))
                .find(|m| !m.is_none());
            if decision.is_some_and(|m| m.is_ignore()) {
                continue;
            }
            if meta.is_dir() {
                self.walk(root, &path, depth + 1, rules, requested);
                continue;
            }
            let Some(rel) = path.strip_prefix(root).ok().and_then(Path::to_str) else {
                continue;
            };
            // "min" and "bundle" may describe the subject of a Python test.
            // Match an enumerated file to the exact module. A nested copy
            // with the same suffix must not silently lose the ambiguity.
            let path = rel.replace('\\', "/");
            if needs_id {
                let Some(prefix) = requested.and_then(|m| path.strip_suffix(m)) else {
                    continue;
                };
                if !prefix.is_empty() {
                    self.shadowed_test |= prefix.ends_with('/');
                    continue;
                }
            }
            if meta.len() > MAX_FILE as u64 || rel.len() > 1024 {
                self.limited = true;
                continue;
            }
            let group = if test_path(&path.to_ascii_lowercase()) {
                &mut self.tests
            } else {
                &mut self.sources
            };
            group.push(File {
                path,
                len: meta.len() as usize,
            });
        }
        rules.truncate(inherited);
    }
}

struct Query {
    terms: Vec<String>,
    symbols: u32,
    pattern: Regex,
}

fn boundary(b: &[u8], i: usize) -> bool {
    i == 0
        || i == b.len()
        || !b[i - 1].is_ascii_alphanumeric()
        || !b[i].is_ascii_alphanumeric()
        || (b[i].is_ascii_uppercase()
            && (b[i - 1].is_ascii_lowercase() || b.get(i + 1).is_some_and(u8::is_ascii_lowercase)))
}

impl Query {
    fn new(task: &str) -> Result<Self, String> {
        let mut terms = Vec::new();
        let mut symbols = 0;
        for part in task.split(|c: char| !c.is_ascii_alphanumeric() && c != '_') {
            if !(3..=96).contains(&part.len()) || !part.bytes().any(|b| b.is_ascii_alphabetic()) {
                continue;
            }
            let term = part.to_ascii_lowercase();
            const COMMON: &[&str] = &[
                "the",
                "and",
                "with",
                "for",
                "from",
                "this",
                "that",
                "when",
                "should",
                "not",
                "how",
                "what",
                "please",
                "fix",
                "bug",
                "issue",
                "change",
                "add",
                "update",
                "refactor",
                "find",
                "locate",
                "test",
                "tests",
                "testing",
                "spec",
                "error",
                "code",
                "src",
                "file",
                "function",
                "def",
                "class",
                "method",
                "implementation",
                "return",
                "new",
                "support",
                "into",
                "failing",
                "fails",
                "failed",
            ];
            if COMMON.contains(&term.as_str()) || terms.contains(&term) {
                continue;
            }
            if part.contains('_')
                || (part.bytes().any(|b| b.is_ascii_lowercase())
                    && part.bytes().skip(1).any(|b| b.is_ascii_uppercase()))
            {
                symbols |= 1 << terms.len();
            }
            terms.push(term);
            if terms.len() == 24 {
                break;
            }
        }
        Self::compile(terms, symbols)
    }

    // Identifiers from declarations can also be common words in a task.
    // Match them as whole identifiers, including single-word names.
    fn identifiers<'a>(names: impl Iterator<Item = &'a str>) -> Result<Option<Self>, String> {
        let mut terms = Vec::new();
        for name in names {
            if !(3..=96).contains(&name.len())
                || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            {
                continue;
            }
            let term = name.to_ascii_lowercase();
            if !terms.contains(&term) {
                terms.push(term);
            }
            if terms.len() == 24 {
                break;
            }
        }
        if terms.is_empty() {
            return Ok(None);
        }
        let symbols = (1 << terms.len()) - 1;
        Self::compile(terms, symbols).map(Some)
    }

    fn compile(terms: Vec<String>, symbols: u32) -> Result<Self, String> {
        // Only ASCII identifiers reach the alternation; longest first prevents
        // a short word from hiding a longer symbol with the same prefix.
        let mut literals = terms.clone();
        literals.sort_by_key(|s| Reverse(s.len()));
        let pattern = Regex::new(&format!("(?i-u)({})", literals.join("|")))
            .map_err(|_| "could not index task terms")?;
        Ok(Self {
            terms,
            symbols,
            pattern,
        })
    }

    fn bits(&self, text: &str) -> u32 {
        self.match_bits(text, false)
    }

    fn match_bits(&self, text: &str, calls_only: bool) -> u32 {
        let b = text.as_bytes();
        let mut bits = 0;
        for m in self.pattern.find_iter(text) {
            if calls_only && !text[m.end()..].trim_start().starts_with('(') {
                continue;
            }
            if boundary(b, m.start()) && boundary(b, m.end()) {
                if let Some(i) = self
                    .terms
                    .iter()
                    .position(|s| s.eq_ignore_ascii_case(m.as_str()))
                {
                    // A named symbol cannot be a prefix of another symbol,
                    // even when the next letter starts a new camel-case word.
                    if self.symbols & (1 << i) != 0 {
                        let ident = |b: &u8| b.is_ascii_alphanumeric() || *b == b'_';
                        if b[..m.start()].last().is_some_and(ident)
                            || b[m.end()..].first().is_some_and(ident)
                        {
                            continue;
                        }
                    }
                    bits |= 1 << i;
                }
            }
        }
        bits
    }
}

static DEF: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?-u:\b)(?:fn|def|func(?:\s*\([^)]*\))?|function|class|struct|",
        r"enum|trait|type|interface|const|fun)\s+([a-zA-Z_][a-zA-Z_0-9]*)"
    ))
    .unwrap()
});

fn stem(path: &str) -> &str {
    let (dir, name) = path.rsplit_once('/').unwrap_or(("", path));
    let stem = name.split('.').next().unwrap_or("");
    if matches!(stem, "lib" | "mod" | "main" | "index" | "__init__") {
        dir.rsplit('/')
            .find(|s| !matches!(*s, "src" | "lib"))
            .unwrap_or("")
    } else {
        stem.strip_prefix("test_")
            .or_else(|| stem.strip_suffix("_test"))
            .or_else(|| stem.strip_suffix("_tests"))
            .or_else(|| stem.strip_suffix("_spec"))
            .unwrap_or(stem)
    }
}

// A source at group/package/src is not evidence for a test under a sibling
// package. Preserve project-wide integration tests outside that group.
fn related_package(source: &str, test: &str) -> bool {
    let Some((package, _)) = source.split_once("/src/") else {
        return true;
    };
    let under = |dir: &str| test.strip_prefix(dir).is_some_and(|p| p.starts_with('/'));
    if under(package) {
        return true;
    }
    if let Some((parent, _)) = package.rsplit_once('/') {
        return !under(parent);
    }
    !test.contains('/')
        || ["tests", "test", "__tests__", "spec"]
            .into_iter()
            .any(under)
}

struct Document {
    path: String,
    text: String,
}

struct Ranked<'a> {
    score: u32,
    coverage: u32,
    line: usize,
    doc: &'a Document,
    symbol: &'a str,
}

struct Links<'a> {
    sources: &'a [Ranked<'a>],
    names: Option<Query>,
    case: Option<&'a Case<'a>>,
    method: Option<&'a str>,
}

fn test_tokens(task: &str) -> impl Iterator<Item = &str> {
    task.split(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '_' | '.' | '/' | '\\'))
        .map(|part| part.strip_suffix('.').unwrap_or(part))
}

// Class.test_method can still locate possible declarations, but cannot
// identify an execution module or select an entire class.
pub(super) fn missing_test_module(task: &str) -> bool {
    test_tokens(task).any(|token| {
        token.split_once('.').is_some_and(|(owner, method)| {
            method.starts_with("test_")
                && !owner.is_empty()
                && [owner, method]
                    .iter()
                    .all(|s| s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'))
        })
    })
}

// Only narrow a single explicitly named test. A filename or an identifier
// inferred from production code is not a request for a specific method.
fn named_test(task: &str) -> Option<&str> {
    let mut names = test_tokens(task).filter(|name| {
        name.starts_with("test_")
            && name.len() > 5
            && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    });
    let first = names.next()?;
    names.all(|other| other == first).then_some(first)
}

struct Case<'a> {
    target: &'a str,
    module: String,
    class: &'a str,
    method: &'a str,
}

impl<'a> Case<'a> {
    // Keep an explicit unittest ID intact even when surrounded by prose.
    // Two different requested targets must not collapse to one test or suite.
    fn in_task(task: &'a str) -> Result<Option<Self>, ()> {
        let Some(found) = test_tokens(task).find_map(Self::parse) else {
            return Ok(None);
        };
        if test_tokens(task).any(|token| {
            token != found.target
                && token
                    .rsplit('.')
                    .next()
                    .is_some_and(|s| s.starts_with("test_"))
        }) {
            return Err(());
        }
        Ok(Some(found))
    }

    fn parse(task: &'a str) -> Option<Self> {
        let (owner, method) = task.rsplit_once('.')?;
        let (module, class) = owner.rsplit_once('.')?;
        if !method.starts_with("test_")
            || !task
                .split('.')
                .all(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'))
        {
            return None;
        }
        Some(Self {
            target: task,
            module: format!("{}.py", module.replace('.', "/")),
            class,
            method,
        })
    }
}

// cfg(test) also gates individual imports, statics and helper types. Mark
// only actual test blocks, and keep looking for production code after them.
#[derive(Default)]
struct RustTests {
    pending: bool,
    indent: Option<usize>,
}

impl RustTests {
    fn contains(&mut self, raw: &str, line: &str) -> bool {
        let indent = raw.len() - line.len();
        if let Some(start) = self.indent {
            if indent <= start && line.starts_with('}') {
                self.indent = None;
            }
            return true;
        }
        if matches!(line, "#[cfg(test)]" | "#[test]") || line.ends_with("::test]") {
            self.pending = true;
            return true;
        }
        if self.pending && !line.is_empty() && !line.starts_with("#[") {
            self.pending = false;
            if line.starts_with("mod ") || line.starts_with("fn ") || line.starts_with("async fn ")
            {
                if !line.ends_with([';', '}']) {
                    self.indent = Some(indent);
                }
                return true;
            }
        }
        false
    }
}

fn declaration<'a>(path: &str, line: &'a str) -> Option<&'a str> {
    let python = path.ends_with(".py") || path.ends_with(".pyi");
    if python {
        let mut words = line.split_ascii_whitespace();
        let first = match words.next() {
            Some("async") => words.next(),
            other => other,
        };
        if !matches!(first, Some("def" | "class")) {
            return None;
        }
    }
    let capture = DEF.captures(line)?;
    let name = capture.get(1)?;
    // Prose such as "the function returns a value" is not a signature.
    let tail = line[name.end()..].trim_start();
    if python && !tail.starts_with(['(', ':', '[']) {
        return None;
    }
    if capture.get(0)?.as_str().starts_with("function")
        && !tail.is_empty()
        && !tail.starts_with(['(', '<'])
    {
        return None;
    }
    Some(name.as_str())
}

// Indirect Python tests often bind a function in setUp, or load a module's
// examples. Require a connection to this symbol, not just the filename.
fn python_link(
    line: &str,
    module: &str,
    sources: &[Ranked<'_>],
    examples: &mut Option<bool>,
) -> bool {
    let binding = line
        .strip_prefix("self.")
        .and_then(|s| s.split_once('='))
        .and_then(|(_, rhs)| rhs.trim().split_once('.'));
    let suite = line
        .split_once("doctest.DocTestSuite(")
        .and_then(|(_, args)| args.split([',', ')']).next())
        .is_some_and(|name| name.trim() == module);
    if let Some((owner, name)) = binding {
        return owner == module
            && sources.iter().any(|row| {
                !row.symbol.is_empty() && name == row.symbol && stem(&row.doc.path) == module
            });
    }
    suite
        && *examples.get_or_insert_with(|| {
            sources.iter().any(|row| {
                !row.symbol.is_empty()
                    && stem(&row.doc.path) == module
                    && row.doc.text.lines().any(|s| {
                        let s = s.trim_start();
                        s.strip_prefix("\"\"\"")
                            .or_else(|| s.strip_prefix("'''"))
                            .unwrap_or(s)
                            .trim_start()
                            .strip_prefix(">>> ")
                            .and_then(|expr| expr.strip_prefix(row.symbol))
                            .is_some_and(|args| args.starts_with('('))
                    })
            })
        })
}

fn rank<'a>(
    query: &Query,
    doc: &'a Document,
    tests: Option<&Links<'_>>,
    rows: &mut Vec<Ranked<'a>>,
) {
    let path = &doc.path;
    let rust = path.ends_with(".rs") && (tests.is_none() || !test_path(&path.to_ascii_lowercase()));
    let mut inline = RustTests::default();
    let module = if rust && tests.is_some() {
        0
    } else {
        query.bits(stem(path))
    };
    let dir = path.rsplit_once('/').map_or(0, |(d, _)| query.bits(d));
    let names = tests.and_then(|links| links.names.as_ref());
    let case = tests.and_then(|links| links.case);
    let requested = tests
        .and_then(|links| links.method)
        .filter(|_| path.ends_with(".py"));
    let mut in_class = false;
    if let Some(case) = case {
        if !path
            .strip_suffix(&case.module)
            .is_some_and(|prefix| prefix.is_empty() || prefix.ends_with('/'))
        {
            return;
        }
    }
    let same_module = !rust
        && tests.is_some_and(|links| {
            let name = stem(path);
            !name.is_empty()
                && links
                    .sources
                    .iter()
                    .any(|r| name.eq_ignore_ascii_case(stem(&r.doc.path)))
        });
    if module == 0
        && !same_module
        && !query.pattern.is_match(&doc.text)
        && !names.is_some_and(|q| q.pattern.is_match(&doc.text))
    {
        return;
    }
    let start = rows.len();
    let mut best = 0;
    let mut covered_calls = 0;
    let mut examples = None;
    for (i, raw) in doc.text.lines().enumerate() {
        let s = raw.trim_start();
        if rust && inline.contains(raw, s) != tests.is_some() {
            continue;
        }
        if s.is_empty()
            || s.len() > 8192
            || ["//", "/*", "* ", "# "].iter().any(|p| s.starts_with(p))
        {
            continue;
        }
        if let Some(case) = case {
            if raw.len() == s.len() {
                in_class = s.starts_with("class ") && declaration(path, s) == Some(case.class);
            }
            if !in_class || declaration(path, s) != Some(case.method) {
                continue;
            }
        }
        if let Some(name) = requested {
            if !s.contains(name) || declaration(path, s) != Some(name) {
                continue;
            }
        }
        let bits = query.bits(s);
        let calls = names.map_or(0, |q| q.match_bits(s, true));
        let assertion = tests.is_some() && (s.contains("assert") || s.contains("expect("));
        let linked = same_module
            && best < 8
            && path.ends_with(".py")
            && tests.is_some_and(|links| python_link(s, stem(path), links.sources, &mut examples));
        if bits == 0
            && calls == 0
            && !linked
            && !(same_module && assertion)
            && (module == 0 || best > 0)
        {
            continue;
        }
        let matched = bits | module;
        let symbol = declaration(path, s).unwrap_or("");
        let defined = query.bits(symbol);
        let exact = query.terms.iter().any(|s| s.eq_ignore_ascii_case(symbol));
        let (weight, coverage) = if requested.is_some() {
            // A neighboring inline assertion must not outrank the requested
            // declaration. Only explicit directory/module clues break ties.
            let coverage = (dir | module | defined).count_ones();
            (48 + coverage * 16, coverage.max(1))
        } else if linked && calls == 0 && !exact {
            (8, 1)
        } else if tests.is_some_and(|links| !links.sources.is_empty()) && calls == 0 && !exact {
            // The stem is a fallback for a matching file, never a free-text
            // anchor. Imports and similarly named suites don't prove a call.
            if !same_module || !assertion {
                continue;
            }
            (4, 1)
        } else {
            if calls == 0 && query.symbols != 0 && matched & query.symbols == 0 {
                continue;
            }
            let coverage = (matched | dir).count_ones();
            let weight = coverage * 16
                + bits.count_ones() * 8
                + module.count_ones() * 3
                + defined.count_ones() * 7
                + u32::from(exact && (query.symbols != 0 || query.terms.len() == 1)) * 20
                + u32::from(!symbol.is_empty()) * 2
                + u32::from(assertion) * 4
                + u32::from(calls != 0) * 24;
            (weight, coverage.max(u32::from(calls != 0)))
        };
        if weight < best {
            continue;
        }
        if weight > best {
            rows.truncate(start);
            best = weight;
            covered_calls = 0;
        } else {
            // Keep tied signatures for a shared parameter, or distinct calls
            // in different suites. Repetition in one body must not crowd out
            // another definition or another file.
            let distinct = if tests.is_some() {
                calls & !covered_calls != 0 || exact
            } else {
                !symbol.is_empty()
                    && rows[start..]
                        .iter()
                        .all(|r| !r.symbol.is_empty() && r.symbol != symbol)
            };
            if !distinct || rows.len() - start >= 3 {
                continue;
            }
        }
        covered_calls |= calls;
        rows.push(Ranked {
            score: weight,
            coverage,
            line: i + 1,
            doc,
            symbol,
        });
    }
}

fn select(rows: &mut Vec<Ranked<'_>>, is_test: bool) {
    rows.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then_with(|| a.doc.path.cmp(&b.doc.path))
    });
    if let Some(top) = rows.first() {
        let best = top.score;
        let min_coverage = if is_test { 1 } else { top.coverage.min(2) };
        rows.retain(|r| r.coverage >= min_coverage && 3 * r.score >= best);
    }
}

// For a test-only query, two display slots may both belong to the first
// suite. Check all top scores before choosing any test or its prior result.
fn test_target_tied(rows: &mut [Ranked<'_>]) -> bool {
    let Some(first) = rows.first() else {
        return false;
    };
    let top = rows.partition_point(|hit| hit.score == first.score);
    let tied = &mut rows[..top];
    if let Some(i) = tied.iter().position(|hit| hit.doc.path != tied[0].doc.path) {
        tied.swap(1, i);
        return true;
    }
    // One document contributes at most three hits. The same test method
    // can occur under several classes; a class and its method are distinct.
    tied.iter().enumerate().any(|(i, hit)| {
        !hit.symbol.is_empty() && tied[..i].iter().any(|other| other.symbol == hit.symbol)
    })
}

// A named test can be the only task hit. Inspect just its own AST body so
// comments, string literals and calls in neighboring cases cannot supply links.
fn calls_in<'a>(node: tree_sitter::Node<'_>, text: &'a str, depth: u8, names: &mut Vec<&'a str>) {
    if depth == 0
        || names.len() == 24
        || matches!(
            node.kind(),
            "function_definition" | "function_item" | "function_declaration" | "class_definition"
        )
    {
        return;
    }
    if matches!(node.kind(), "call" | "call_expression") {
        if let Some(callee) = node.child_by_field_name("function") {
            let name = match callee.kind() {
                "identifier" => Some(callee),
                "attribute" => callee.child_by_field_name("attribute"),
                "member_expression" => callee.child_by_field_name("property"),
                "field_expression" | "selector_expression" => callee.child_by_field_name("field"),
                "scoped_identifier" => callee.child_by_field_name("name"),
                _ => None,
            };
            if let Some(name) = name.and_then(|n| text.get(n.byte_range())) {
                if !names.contains(&name) {
                    names.push(name);
                }
            }
        }
    }
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        calls_in(child, text, depth - 1, names);
    }
}

struct TestCalls<'a> {
    names: Vec<&'a str>,
    subtests: bool,
    measurement_only: bool,
}

// A Python version may itself be the test input. Only disambiguate a plain
// version requirement for one directly labelled loop over integer measures.
fn measurement_axis<'a>(body: tree_sitter::Node<'_>, text: &'a str) -> Option<&'a str> {
    let one = |node: tree_sitter::Node<'_>| node.named_child_count() == 1;
    let stmt = body.named_child(0)?;
    if !one(body) || stmt.kind() != "for_statement" {
        return None;
    }
    let var = stmt.child_by_field_name("left")?;
    let values = stmt.child_by_field_name("right")?;
    if var.kind() != "identifier"
        || !matches!(values.kind(), "tuple" | "list")
        || values.named_child_count() == 0
        || !values
            .named_children(&mut values.walk())
            .all(|n| n.kind() == "integer")
    {
        return None;
    }
    let mut occurrences = text.get(body.byte_range())?.match_indices("subTest");
    let pos = body.start_byte() + occurrences.next()?.0;
    if occurrences.next().is_some() {
        return None;
    }
    let attr = body
        .named_descendant_for_byte_range(pos, pos + "subTest".len())?
        .parent()?;
    let call = attr.parent()?;
    let args = call.child_by_field_name("arguments")?;
    let arg = args.named_child(0)?;
    if call.kind() != "call"
        || call.child_by_field_name("function")? != attr
        || text.get(attr.byte_range())? != "self.subTest"
        || !one(args)
        || arg.kind() != "keyword_argument"
        || text.get(arg.child_by_field_name("value")?.byte_range())?
            != text.get(var.byte_range())?
    {
        return None;
    }
    text.get(arg.child_by_field_name("name")?.byte_range())
}

fn test_calls<'a>(test: &Ranked<'a>) -> Option<TestCalls<'a>> {
    let text = &test.doc.text;
    let (_, ext) = test.doc.path.rsplit_once('.')?;
    let line = text.lines().nth(test.line - 1)?;
    let name = DEF.captures(line)?.get(1)?;
    let tree = ap_splice::ast::parse_source_tree(text, ext)?;
    let point = |col| tree_sitter::Point::new(test.line - 1, col);
    let id = tree
        .root_node()
        .named_descendant_for_point_range(point(name.start()), point(name.end()))?;
    let def = id.parent()?;
    if def.child_by_field_name("name") != Some(id) || def.kind().starts_with("class") {
        return None;
    }
    let body = def.child_by_field_name("body")?;
    if body.has_error() {
        return None;
    }
    let mut names = Vec::new();
    calls_in(body, text, 32, &mut names);
    // A direct local binding (e.g. sample = self.subTest) changes the
    // command's scope too. Keep it out of the reverse-lookup symbol list.
    let mut cursor = body.walk();
    let subtests = names.contains(&"subTest")
        || (ext == "py"
            && text.contains("subTest")
            && body.named_children(&mut cursor).any(|stmt| {
                let Some(assignment) = stmt.named_child(0) else {
                    return false;
                };
                if stmt.kind() != "expression_statement" || assignment.kind() != "assignment" {
                    return false;
                }
                let (Some(left), Some(right)) = (
                    assignment.child_by_field_name("left"),
                    assignment.child_by_field_name("right"),
                ) else {
                    return false;
                };
                left.kind() == "identifier"
                    && text.get(right.byte_range()) == Some("self.subTest")
                    && text
                        .get(left.byte_range())
                        .is_some_and(|id| names.contains(&id))
            }));
    let measurement_only = ext == "py"
        && subtests
        && matches!(
            measurement_axis(body, text),
            Some(
                "width"
                    | "height"
                    | "length"
                    | "mass"
                    | "weight"
                    | "volume"
                    | "distance"
                    | "duration"
            )
        );
    Some(TestCalls {
        names,
        subtests,
        measurement_only,
    })
}

fn reverse_lookup<'a>(
    docs: &'a [Document],
    query: &Query,
    tests: &[Ranked<'_>],
) -> Result<Option<Ranked<'a>>, String> {
    let [test] = tests else { return Ok(None) };
    if !query
        .terms
        .iter()
        .any(|t| t.eq_ignore_ascii_case(test.symbol))
    {
        return Ok(None);
    }
    let Some(TestCalls { names, .. }) = test_calls(test) else {
        return Ok(None);
    };
    let Some(calls) = Query::identifiers(names.iter().copied())? else {
        return Ok(None);
    };
    let mut found = None;
    for doc in docs {
        if !related_package(&doc.path, &test.doc.path) || !calls.pattern.is_match(&doc.text) {
            continue;
        }
        let mut inline = RustTests::default();
        for (i, raw) in doc.text.lines().enumerate() {
            let s = raw.trim_start();
            if (doc.path.ends_with(".rs") && inline.contains(raw, s))
                || s.len() > 8192
                || s.starts_with(['#', '/', '*'])
                || !calls.pattern.is_match(s)
            {
                continue;
            }
            let Some(symbol) = declaration(&doc.path, s) else {
                continue;
            };
            if !names.contains(&symbol) {
                continue;
            }
            // Multiple possible definitions or callees are inconclusive.
            if found.is_some() {
                return Ok(None);
            }
            found = Some(Ranked {
                score: 1,
                coverage: 1,
                line: i + 1,
                doc,
                symbol,
            });
        }
    }
    Ok(found)
}

fn excerpt(text: &str, line: usize, query: &Query) -> String {
    let mut rows = Vec::new();
    let first = line.saturating_sub(3);
    for (i, raw) in text.lines().enumerate().skip(first).take(line + 2 - first) {
        if raw.len() > 8192 {
            continue;
        }
        let mut clean = ap_guard::sanitize::scrub_untrusted_text(raw).sanitized;
        clean.retain(|c| !c.is_control() || c == '\t');
        let cap = if i + 1 == line { 240 } else { 120 };
        if clean.len() > cap {
            let pos = query.pattern.find(&clean).map_or(0, |m| m.start());
            let mut start = (pos.saturating_sub(64)).min(clean.len() - cap);
            while !clean.is_char_boundary(start) {
                start -= 1;
            }
            let mut end = start + cap;
            while !clean.is_char_boundary(end) {
                end -= 1;
            }
            clean = format!("…{}…", &clean[start..end]);
        }
        rows.push(format!("{} | {}", i + 1, clean));
    }
    rows.join("\n")
}

fn scan(
    root: &Path,
    mut files: Vec<File>,
    query: &Query,
    out: &mut Matches,
    remaining: &mut usize,
    reserve: (usize, usize),
) -> Vec<Document> {
    // Spend the budget on likely file names first, then conventional source trees.
    if files.len() + out.scanned + reserve.0 > MAX_FILES
        || files.iter().map(|f| f.len).sum::<usize>() + reserve.1 > *remaining
    {
        files.sort_by_cached_key(|f| {
            let words = query.bits(&f.path).count_ones();
            let source = f
                .path
                .split('/')
                .any(|s| matches!(s, "src" | "lib" | "app"));
            (Reverse(words), !source, f.path.clone())
        });
    }
    let mut rows = Vec::new();
    for file in files {
        if out.scanned + reserve.0 >= MAX_FILES {
            out.limited = true;
            break;
        }
        if file.len + reserve.1 > *remaining {
            out.limited = true;
            continue;
        }
        out.scanned += 1;
        *remaining -= file.len;
        let path = root.join(&file.path);
        let Ok(text) = read_local(&path, file.len) else {
            out.limited = true;
            continue;
        };
        rows.push(Document {
            path: file.path,
            text,
        });
    }
    rows
}

pub(super) fn locate(root: &Path, task: &str) -> Result<Matches, String> {
    locate_in(root, task, None)
}

// A complete node names the test file. A parameter value is not a symbol
// search and another file declaring the same function is not a candidate.
pub(super) fn pytest_node(root: &Path, node: &str) -> Result<Matches, String> {
    let (file, method, _) =
        super::plan::parameter::parts(node).ok_or("Expected one complete pytest node.")?;
    locate_in(root, method, Some(file))
}

fn locate_in(root: &Path, task: &str, test_file: Option<&str>) -> Result<Matches, String> {
    let requested = Case::in_task(task);
    let mut out = Matches {
        files: Vec::new(),
        scanned: 0,
        limited: false,
        ambiguous: requested.is_err(),
        test_selector: None,
        parameter_label_only: false,
        class_modules: Vec::new(),
        has_subtests: false,
        measurement_only: false,
        from_docstring: false,
    };
    let Ok(case) = requested else {
        return Ok(out);
    };
    out.test_selector = case.as_ref().map(|c| c.target.to_owned());
    let query = Query::new(case.as_ref().map_or(task, |c| c.method))?;
    let topic = query.terms.is_empty().then(|| topic::parse(task)).flatten();
    if query.terms.is_empty() && topic.is_none() {
        return Ok(out);
    }
    let root = std::path::absolute(root).map_err(|_| "invalid focus root")?;
    // The CLI / MCP boundary already checks ancestors before dispatch.
    let meta = root
        .symlink_metadata()
        .map_err(|_| "cannot inspect focus root")?;
    if linked(&meta) || !meta.is_dir() {
        return Err("focus requires an unlinked directory".into());
    }
    let mut catalogue = Catalogue::default();
    catalogue.walk(
        &root,
        &root,
        0,
        &mut Vec::new(),
        case.as_ref().map(|c| c.module.as_str()),
    );
    out.limited = catalogue.limited;
    if catalogue.shadowed_test {
        out.ambiguous = case
            .as_ref()
            .is_some_and(|id| catalogue.tests.iter().any(|file| file.path == id.module));
        return Ok(out);
    }
    if let Some(hint) = topic {
        topic::locate(&root, catalogue, hint, &query, &mut out);
        return Ok(out);
    }
    if let Some(path) = test_file {
        // Match an already admitted project entry, never open a task path.
        catalogue.tests.retain(|f| f.path == path);
        if catalogue.tests.len() != 1 {
            return Ok(out);
        }
    }
    let reserve = (
        catalogue.tests.len().min(MAX_FILES / 4),
        catalogue
            .tests
            .iter()
            .take(MAX_FILES)
            .map(|f| f.len)
            .sum::<usize>()
            .min(MAX_BYTES / 4),
    );
    let mut remaining = MAX_BYTES;
    // Retain one copy per input inside the shared read budget. Multiple
    // highlights and the optional reverse lookup never reopen a source file.
    let docs = scan(
        &root,
        catalogue.sources,
        &query,
        &mut out,
        &mut remaining,
        reserve,
    );
    let mut sources = Vec::new();
    if case.is_none() && test_file.is_none() {
        for doc in &docs {
            rank(&query, doc, None, &mut sources);
        }
    }
    select(&mut sources, false);
    sources.truncate(3);
    // A shared argument alone cannot tell us which implementation to test.
    // Keep the equally ranked definitions visible without choosing a suite.
    out.ambiguous = matches!(&sources[..], [first, second, ..] if first.score == second.score);
    for row in &mut sources {
        if row.symbol.is_empty() {
            // An error string may be the only direct hit. Link tests through
            // the nearest enclosing declaration in a short look-behind.
            if let Some(name) = row
                .doc
                .text
                .lines()
                .take(row.line - 1)
                .skip(row.line.saturating_sub(48))
                .filter_map(|s| declaration(&row.doc.path, s))
                .last()
            {
                row.symbol = name;
            }
        }
    }
    let links = Links {
        names: Query::identifiers(sources.iter().map(|r| r.symbol))?,
        sources: &sources,
        case: case.as_ref(),
        method: if case.is_none() {
            named_test(task)
        } else {
            None
        },
    };
    let test_docs = if out.ambiguous {
        Vec::new()
    } else {
        scan(
            &root,
            catalogue.tests,
            &query,
            &mut out,
            &mut remaining,
            (0, 0),
        )
    };
    let mut tests = Vec::new();
    for doc in &test_docs {
        if sources
            .first()
            .is_some_and(|source| !related_package(&source.doc.path, &doc.path))
        {
            continue;
        }
        rank(&query, doc, Some(&links), &mut tests);
    }
    for doc in &docs {
        if test_file.is_none()
            && !out.ambiguous
            && doc.path.ends_with(".rs")
            && (sources.is_empty() || sources.iter().any(|r| r.doc.path == doc.path))
            && (doc.text.contains("test]") || doc.text.contains("#[cfg(test)]"))
        {
            rank(&query, doc, Some(&links), &mut tests);
        }
    }
    select(&mut tests, true);
    if let Some(id) = &case {
        if !out.limited && tests.len() <= 1 {
            if let Some((method, modules)) = lineage::resolve(id, &docs, &test_docs) {
                tests.clear();
                tests.push(method);
                out.class_modules = modules;
            }
        }
    }
    if let Some(name) = links.method {
        if tests
            .first()
            .is_some_and(|t| t.doc.path.ends_with(".py") && t.symbol == name)
        {
            out.test_selector = Some(name.to_owned());
        }
    }
    if (case.is_some() && tests.len() > 1)
        || ((sources.is_empty() || out.test_selector.is_some()) && test_target_tied(&mut tests))
    {
        out.ambiguous = true;
    }
    tests.truncate(2);
    if let [test] = tests.as_slice() {
        out.parameter_label_only = sources.is_empty()
            && out.test_selector.is_none()
            && test.doc.path.ends_with(".py")
            && super::plan::parameter::label_only(&test.doc.text, task);
        // Use the matched method body. A neighboring test, a string literal
        // or the name test_subtest_summary does not establish subtest scope.
        if out.test_selector.is_some()
            && test.doc.path.ends_with(".py")
            && test.doc.text.contains("subTest")
        {
            if let Some(calls) = test_calls(test) {
                out.has_subtests = calls.subtests;
                out.measurement_only = calls.measurement_only;
            }
        }
    }
    if sources.is_empty() {
        sources.extend(reverse_lookup(&docs, &query, &tests)?);
    }
    for (rows, is_test) in [(sources, false), (tests, true)] {
        for row in rows {
            if ap_guard::sanitize::scrub_untrusted_text(&row.doc.path).sanitized != row.doc.path {
                continue;
            }
            out.files.push(Hit {
                path: row.doc.path.clone(),
                line: row.line,
                excerpt: excerpt(&row.doc.text, row.line, &query),
                is_test,
            });
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn project(files: &[(&str, &str)]) -> tempfile::TempDir {
        let tmp = tempfile::tempdir().unwrap();
        for (name, text) in files {
            let path = tmp.path().join(name);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        }
        tmp
    }

    #[test]
    fn explicit_pytest_path_limits_same_name_declarations() {
        let tmp = project(&[
            ("paint.py", "def lagoon(x): return x\n"),
            ("test_first.py", "def test_tone(x): assert x\n"),
            ("test_second.py", "def test_tone(x): assert x\n"),
        ]);
        let lookup = |s: &str| pytest_node(tmp.path(), s).unwrap();
        let hits = lookup("test_second.py::test_tone[lagoon]");
        assert!(!hits.ambiguous);
        assert_eq!(hits.files.len(), 1);
        assert_eq!(hits.files[0].path, "test_second.py");
        for path in ["test_absent.py", "../test_first.py", "other/test_first.py"] {
            assert!(lookup(&format!("{path}::test_tone[lagoon]"))
                .files
                .is_empty());
        }
    }

    #[test]
    fn python_prose_cannot_supply_a_definition_or_a_loop_as_a_callee() {
        let tmp = project(&[
            ("pricing.py", "def parse_total(): return 1"),
            (
                "helper.py",
                "\"\"\"A class for receipts.\"\"\"\nfrom pricing import parse_total",
            ),
            ("test_other.py", "for (key, value) in items: pass"),
        ]);
        let hits = locate(tmp.path(), "parse_total").unwrap().files;
        assert_eq!(hits[0].path, "pricing.py");
        assert!(hits.iter().all(|h| !h.is_test));
        assert_eq!(
            declaration("receipt.py", "async def compute(x):"),
            Some("compute")
        );
        assert_eq!(declaration("receipt.py", "class for receipts"), None);
    }

    #[test]
    fn python_indirect_tests_point_to_the_suite_or_binding() {
        for (line, expected) in [
            ("tests.addTest(doctest.DocTestSuite(receipt))", 2),
            ("self.func = receipt.parse_total", 2),
            ("self.func = receipt.other", 1),
            ("tests.addTest(doctest.DocTestSuite(other))", 1),
        ] {
            let tmp = project(&[
                ("receipt.py", "\"\"\"See function parse_total()\"\"\"\ndef parse_total():\n    \"\"\">>> parse_total()\n    1\n    \"\"\"\n    return 1"),
                ("test_receipt.py", &format!("assert True\n{line}")),
            ]);
            let hits = locate(tmp.path(), "parse_total").unwrap().files;
            assert_eq!(hits[0].line, 2);
            assert_eq!(hits[1].line, expected, "{line}");
        }
    }

    #[test]
    fn test_only_helpers_do_not_hide_later_production_definitions() {
        let tmp = project(&[(
            "src/ledger.rs",
            concat!(
                "#[cfg(test)]\nstatic SAMPLE: usize = 1;\n",
                "#[cfg(test)]\nstruct Fixture;\n",
                "#[cfg(test)]\nmod tests {\n    #[test]\n    fn basics() { record_change(); }\n}\n",
                "pub(crate) fn record_change() {}\n"
            ),
        )]);
        let result = locate(tmp.path(), "检查record_change调用").unwrap();
        assert_eq!(result.scanned, 1);
        assert_eq!(result.files.len(), 2);
        assert!(!result.files[0].is_test);
        assert_eq!(result.files[0].line, 10);
        assert!(result.files[1].is_test);
        assert_eq!(result.files[1].line, 8);
    }

    #[test]
    fn package_and_identifier_disambiguate_similar_definitions() {
        let tmp = project(&[
            ("packages/blue/src/price.py", "def roundAmount(x): return x"),
            (
                "packages/blue/tests/test_price.py",
                "assert roundAmount(3) == 3",
            ),
            ("packages/rose/src/price.py", "def roundAmount(x): return x"),
            (
                "packages/rose/tests/test_price.py",
                "assert roundAmount(3) == 3",
            ),
            (
                "packages/rose/src/other.py",
                "def roundAmountDraft(x): return x",
            ),
        ]);
        let hits = locate(tmp.path(), "修复rose包的roundAmount").unwrap().files;
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].path, "packages/rose/src/price.py");
        assert_eq!(hits[1].path, "packages/rose/tests/test_price.py");
        assert!(hits[1].is_test);
    }

    #[test]
    fn error_line_finds_tests_via_enclosing_symbol() {
        let tmp = project(&[
            (
                "src/cart.py",
                "def count_items(n):\n    raise ValueError('negative quantity')",
            ),
            ("tests/test_billing.py", "assert count_items(1) == 1"),
            ("src/status.py", "def quantity(x): return 0"),
        ]);
        let hits = locate(tmp.path(), "fix negative quantity").unwrap().files;
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].line, 2);
        assert_eq!(hits[1].path, "tests/test_billing.py");
    }

    #[test]
    fn a_shared_parameter_keeps_the_definitions_without_picking_a_suite() {
        let tmp = project(&[
            (
                "src/batches.py",
                concat!(
                    "def combine(rows, batch_limit=1):\n",
                    "    \"\"\"With batch_limit set the function returns fewer rows.\"\"\"\n",
                    "    return rows[:batch_limit]\n",
                    "def split(rows, batch_limit=2): pass\n",
                    "def tally(rows, batch_limit=3): pass\n",
                ),
            ),
            (
                "tests/test_batches.py",
                "assert combine([], batch_limit=1) == []",
            ),
        ]);
        let result = locate(tmp.path(), "batch_limit").unwrap();
        assert!(result.ambiguous);
        assert!(result.files.iter().all(|h| !h.is_test));
        assert_eq!(
            result.files.iter().map(|h| h.line).collect::<Vec<_>>(),
            [1, 4, 5]
        );
    }

    #[test]
    fn task_words_refine_calls_in_one_suite_without_import_only_hits() {
        let tmp = project(&[
            (
                "src/batches.py",
                "def combine(rows, batch_limit=1): pass\ndef tally(rows, batch_limit=2): pass",
            ),
            (
                "tests/test_batches.py",
                concat!(
                    "class CombineTests(TestCase):\n",
                    "    def test_size(self):\n        assert combine([], batch_limit=1)\n",
                    "class TallyTests(TestCase):\n",
                    "    def test_basic(self):\n        assert tally([]) == 0\n",
                    "    def test_size(self):\n        actual = tally([], batch_limit=1)\n",
                    "        self.assertEqual(actual, 0)\n",
                ),
            ),
            (
                "tests/test_other.py",
                "from batches import tally\ndef test_batches(): assert True",
            ),
        ]);
        let result = locate(tmp.path(), "tally batch_limit").unwrap();
        assert!(!result.ambiguous);
        assert_eq!(result.files.len(), 2);
        assert_eq!(result.files[0].line, 2);
        assert_eq!(result.files[1].path, "tests/test_batches.py");
        assert_eq!(result.files[1].line, 8);
        assert!(result.files[1].excerpt.contains("self.assertEqual"));
    }

    #[test]
    fn explicit_case_in_a_sentence_cannot_fall_back_to_its_class() {
        let tmp = project(&[(
            "test_trip.py",
            concat!(
                "import unittest\nclass Trip(unittest.TestCase):\n",
                "    def test_first(self): pass\n    def test_last(self): pass\n",
                "class Other(Trip): pass\n"
            ),
        )]);
        let id = "test_trip.Trip.test_last";
        for task in [
            format!("Fix the failure in {id}."),
            format!("请修好 {id} 的失败。"),
            format!("{id} and {id}"),
        ] {
            let found = locate(tmp.path(), &task).unwrap();
            assert_eq!(found.test_selector.as_deref(), Some(id));
            assert_eq!(found.files[0].line, 4);
        }
        for other in ["test_first", "test_trip.Trip.test_first", "Other.test_last"] {
            let mixed = locate(tmp.path(), &format!("{id} and {other}")).unwrap();
            assert!(mixed.ambiguous && mixed.files.is_empty());
        }
        let inherited = locate(tmp.path(), "Fix test_trip.Other.test_last").unwrap();
        assert_eq!(inherited.class_modules, ["test_trip.py"]);
        assert_eq!(inherited.files[0].line, 4);
        assert_eq!(
            inherited.test_selector.as_deref(),
            Some("test_trip.Other.test_last")
        );
        let absent = locate(tmp.path(), "Fix test_trip.Missing.test_last").unwrap();
        assert!(absent.files.is_empty());
    }

    #[test]
    fn named_case_links_only_calls_inside_its_own_body() {
        let tmp = project(&[
            (
                "src/ledger.py",
                "def preview(): pass\ndef count_rows(rows): return len(rows)",
            ),
            (
                "tests/test_report.py",
                concat!(
                    "class ReportTests(TestCase):\n",
                    "    def test_empty_rows(self):\n",
                    "        # preview()\n        note = 'preview()'\n",
                    "        def local(): return preview()\n",
                    "        self.assertEqual(\n            api.count_rows([]), 0)\n",
                    "    def test_empty_rows_extra(self):\n        preview()\n",
                ),
            ),
        ]);
        let result = locate(tmp.path(), "test_empty_rows").unwrap();
        assert_eq!(result.scanned, 2);
        assert_eq!(result.files.len(), 2);
        assert_eq!(result.files[0].path, "src/ledger.py");
        assert_eq!(result.files[0].line, 2);
        assert!(result.files[1].is_test);
        assert_eq!(result.files[1].line, 2);
    }

    #[test]
    fn named_case_with_two_local_callees_stays_test_only() {
        let tmp = project(&[
            (
                "src/ledger.py",
                "def rows(): return []\ndef count_rows(rows): return len(rows)",
            ),
            (
                "tests/test_report.py",
                "def test_empty_rows(): assert count_rows(rows()) == 0",
            ),
        ]);
        let result = locate(tmp.path(), "test_empty_rows").unwrap();
        assert_eq!(result.files.len(), 1);
        assert!(result.files[0].is_test);
    }

    #[test]
    fn a_named_test_wins_over_an_earlier_inline_assertion() {
        let tmp = project(&[
            ("paper.py", "def sheet_count(n): return n//2"),
            (
                "test_paper.py",
                concat!(
                    "def test_early(): assert sheet_count(3)==2\n",
                    "def test_last_fold():\n    assert sheet_count(9)==5\n",
                ),
            ),
        ]);
        let hits = locate(tmp.path(), "fix sheet_count for test_last_fold").unwrap();
        assert_eq!(hits.test_selector.as_deref(), Some("test_last_fold"));
        assert_eq!(hits.files[1].line, 2);
        assert_eq!(named_test("test_paper.py"), None);
        assert_eq!(named_test("test_early and test_last_fold"), None);
    }

    #[test]
    fn tied_test_suites_cannot_borrow_a_pass_based_on_path_order() {
        let suite = "class TestPaper(unittest.TestCase):\n    def test_count(self): pass";
        let tmp = project(&[("lily/test_stock.py", suite), ("reed/test_stock.py", suite)]);
        for name in ["test_count", "TestPaper.test_count"] {
            let result = locate(tmp.path(), name).unwrap();
            assert!(result.ambiguous, "{name}");
            assert_eq!(result.files.len(), 2);
            assert_ne!(result.files[0].path, result.files[1].path);
        }
        let scoped = locate(tmp.path(), "reed test_count").unwrap();
        assert!(!scoped.ambiguous);
        assert_eq!(scoped.files[0].path, "reed/test_stock.py");
        assert!(
            !locate(&tmp.path().join("lily"), "TestPaper.test_count")
                .unwrap()
                .ambiguous
        );
    }

    #[test]
    fn identical_method_names_in_one_test_module_need_a_class() {
        let tmp = project(&[(
            "test_stock.py",
            concat!(
                "class TestPaper(unittest.TestCase):\n    def test_count(self): pass\n",
                "class TestBoard(unittest.TestCase):\n    def test_count(self): pass\n",
            ),
        )]);
        assert!(locate(tmp.path(), "test_count").unwrap().ambiguous);
        let chosen = locate(tmp.path(), "test_stock.TestBoard.test_count").unwrap();
        assert!(!chosen.ambiguous);
        assert_eq!(chosen.files[0].line, 4);
    }

    #[test]
    fn artifact_words_require_an_exact_unambiguous_test_module() {
        let case = "class Prices(TestCase):\n    def test_rate(self): pass\n";
        let root = project(&[
            ("test_bundle.py", case),
            ("store/test_min_order.py", case),
            ("test_bundle_config.py", case),
            ("test_generated_min.py", case),
            ("test_min_count.py", case),
            (".gitignore", "test_min_count.py\n"),
        ]);
        for (id, path) in [
            ("test_bundle.Prices.test_rate", "test_bundle.py"),
            (
                "store.test_min_order.Prices.test_rate",
                "store/test_min_order.py",
            ),
        ] {
            let found = locate(root.path(), id).unwrap();
            assert_eq!(found.files.len(), 1);
            assert_eq!(found.files[0].path, path);
            assert_eq!(found.files[0].line, 2);
        }
        for id in [
            "test_rate",
            "Prices.test_rate",
            "test_min_order.Prices.test_rate",
            "test_bundle_config.Prices.test_rate",
            "test_generated_min.Prices.test_rate",
            "test_min_count.Prices.test_rate",
        ] {
            assert!(locate(root.path(), id).unwrap().files.is_empty(), "{id}");
        }
        let twin = project(&[("test_bundle.py", case), ("nested/test_bundle.py", case)]);
        let found = locate(twin.path(), "test_bundle.Prices.test_rate").unwrap();
        assert!(found.ambiguous && found.files.is_empty());
        let nested = locate(root.path(), "test_min_order.Prices.test_rate").unwrap();
        assert!(!nested.ambiguous && nested.files.is_empty());
        assert!(!source_name("vendor.min.js", true));
        assert!(!source_name("test_bundle.py", false));
    }

    #[test]
    fn qualified_method_uses_both_module_and_class() {
        let tmp = project(&[
            (
                "src/ledger.py",
                "def rows(): return []\ndef count_rows(rows): return len(rows)",
            ),
            (
                "tests/test_report.py",
                concat!(
                    "class OtherTests(TestCase):\n    def test_empty_rows(self): rows()\n",
                    "class ReportTests(TestCase):\n    def test_empty_rows(self): count_rows([])\n",
                ),
            ),
            (
                "other/test_report.py",
                "class ReportTests(TestCase):\n    def test_empty_rows(self): rows()",
            ),
        ]);
        let result = locate(tmp.path(), "tests.test_report.ReportTests.test_empty_rows").unwrap();
        assert!(!result.ambiguous);
        assert_eq!(result.files.len(), 2);
        assert_eq!(result.files[0].line, 2);
        assert_eq!(result.files[1].path, "tests/test_report.py");
        assert_eq!(result.files[1].line, 4);
    }

    #[test]
    fn ignored_and_oversized_files_are_excluded_even_without_git() {
        let tmp = project(&[
            (".gitignore", "shadow/\n*.local.py\n"),
            ("shadow/mod.py", "def change_size(): pass"),
            ("src/.gitignore", "!ok.local.py\n"),
            ("src/ok.local.py", "def change_size(): pass"),
            ("src/no.local.py", "def change_size(): pass"),
            ("node_modules/sample/index.js", "function change_size() {}"),
            ("src/test.config.ts", "function change_size() {}"),
            (".cache/test.py", "def change_size(): pass"),
            ("src/big.py", &"x".repeat(MAX_FILE + 1)),
        ]);
        let found = locate(tmp.path(), "change_size").unwrap();
        assert_eq!(found.scanned, 1);
        assert!(found.limited);
        assert_eq!(found.files[0].path, "src/ok.local.py");
        assert!(locate(tmp.path(), "please fix the bug and add tests")
            .unwrap()
            .files
            .is_empty());
    }

    #[test]
    fn long_multibyte_context_keeps_the_hit_under_the_byte_limit() {
        let long = "词".repeat(450);
        let text = format!("{long}\n{long}\n{long}compute_tax{long}\n{long}\n{long}");
        let result = excerpt(&text, 3, &Query::new("compute_tax").unwrap());
        assert!(result.len() <= 800);
        assert!(result.contains("3 | "));
        assert!(result.contains("compute_tax"));
    }

    #[cfg(unix)]
    #[test]
    fn linked_directories_and_files_are_skipped() {
        use std::os::unix::fs::symlink;
        let tmp = project(&[("src/ok.py", "def keep_value(): pass")]);
        let outside = project(&[("other.py", "def keep_value(): pass")]);
        symlink(outside.path(), tmp.path().join("shortcut")).unwrap();
        symlink(outside.path().join("other.py"), tmp.path().join("link.py")).unwrap();
        let result = locate(tmp.path(), "keep_value").unwrap();
        assert_eq!(result.scanned, 1);
        assert_eq!(result.files[0].path, "src/ok.py");
    }
}
