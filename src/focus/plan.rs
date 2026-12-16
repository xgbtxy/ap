//! Read-only test suggestions. Never evaluate project scripts or probe PATH.
use super::locate::{linked, read_local};
use std::{fs, path::Path};
use tree_sitter::Node;

mod mixin;
pub(super) mod parameter;

#[derive(Debug, Clone, serde::Serialize)]
pub(super) struct Plan {
    pub(super) cwd: String,
    pub(super) argv: Vec<String>,
    pub(super) basis: String,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Language {
    Python,
    Node,
    Rust,
}

fn language(file: &str) -> Option<Language> {
    match file.rsplit_once('.')?.1 {
        "py" => Some(Language::Python),
        "js" | "cjs" | "mjs" | "ts" | "tsx" | "jsx" => Some(Language::Node),
        "rs" => Some(Language::Rust),
        _ => None,
    }
}

// argv keeps spaces literal. Runners still interpret patterns, options and response files.
fn literal_path(file: &str) -> bool {
    file.len() <= 1024
        && file.split('/').all(|s| {
            !s.is_empty()
                && !s.starts_with(['.', '-', ' '])
                && !s.ends_with(['.', ' '])
                && s.chars().all(|c| c.is_alphanumeric() || " _-.".contains(c))
                && !matches!(s, "node_modules" | "target" | "__pycache__" | "venv")
        })
}

fn local(path: &Path) -> Option<fs::Metadata> {
    let meta = path.symlink_metadata().ok()?;
    (!linked(&meta)).then_some(meta)
}

fn regular(root: &Path, file: &str) -> bool {
    let mut path = root.to_owned();
    let (dir, name) = split(file);
    if !dir.is_empty() {
        for component in dir.split('/') {
            path.push(component);
            if !local(&path).is_some_and(|m| m.is_dir()) {
                return false;
            }
        }
    }
    local(&path.join(name)).is_some_and(|m| m.is_file())
}

fn split(file: &str) -> (&str, &str) {
    file.rsplit_once('/').unwrap_or(("", file))
}

// Check every component before inspecting any sibling manifest. Without a manifest,
// pair conventional source and test directories under the same parent. Walk out
// of a Python package only through a contiguous chain of local __init__.py files.
fn package<'a>(root: &Path, file: &'a str, lang: Language) -> Option<&'a str> {
    if !literal_path(file) || !regular(root, file) {
        return None;
    }
    let markers: &[&str] = match lang {
        Language::Python => &[
            "pyproject.toml",
            "pytest.ini",
            "setup.cfg",
            "setup.py",
            "requirements.txt",
        ],
        Language::Node => &["package.json"],
        Language::Rust => &["Cargo.toml"],
    };
    let mut dir = split(file).0;
    let mut fallback = dir;
    loop {
        let current = root.join(dir);
        if markers
            .iter()
            .any(|m| local(&current.join(m)).is_some_and(|md| md.is_file()))
            || (lang == Language::Python
                && local(&current.join(".venv")).is_some_and(|md| md.is_dir()))
        {
            return Some(dir);
        }
        if dir.is_empty() {
            return (lang != Language::Rust).then_some(fallback);
        }
        let (parent, name) = split(dir);
        if matches!(name, "src" | "test" | "tests" | "__tests__")
            || (lang == Language::Python
                && dir == fallback
                && local(&current.join("__init__.py")).is_some_and(|m| m.is_file()))
        {
            fallback = parent;
        }
        dir = parent;
    }
}

fn source(path: &Path) -> Option<String> {
    let meta = local(path)?;
    let max_bytes = if path.extension().is_some_and(|ext| ext == "py") {
        512 * 1024
    } else {
        128 * 1024
    };
    if !meta.is_file() || meta.len() > max_bytes {
        return None;
    }
    let mut text = read_local(path, meta.len() as usize).ok()?;
    if text.starts_with('\u{feff}') {
        text.remove(0);
    }
    Some(text)
}

enum PythonTests<'a> {
    Unittest(Option<&'a str>),
    Pytest,
    PytestFunction,
}

fn definition(node: Node<'_>) -> Node<'_> {
    node.child_by_field_name("definition").unwrap_or(node)
}

fn py_name<'a>(node: Node<'_>, text: &'a str) -> Option<&'a str> {
    text.get(node.child_by_field_name("name")?.byte_range())
}

fn has_test_method(class: Node<'_>, text: &str, requested: Option<(&str, usize)>) -> bool {
    let Some(body) = class.child_by_field_name("body") else {
        return false;
    };
    let mut cursor = body.walk();
    let mut found = false;
    for item in body.named_children(&mut cursor).map(definition) {
        if item.kind() != "function_definition" {
            continue;
        }
        let Some(name) = py_name(item, text).filter(|name| name.starts_with("test")) else {
            continue;
        };
        let Some((wanted, line)) = requested else {
            return true;
        };
        if name == wanted {
            if found || item.start_position().row + 1 != line {
                return false;
            }
            found = true;
        }
    }
    found
}

#[cfg(test)]
fn python_tests(text: &str, line: usize) -> Option<PythonTests<'_>> {
    let tree = ap_splice::ast::parse_source_tree(text, "py")?;
    python_tests_at(tree.root_node(), text, line, None)
}

// Bind the base class to an actual module-level import. Text in docstrings,
// helper functions and unrelated classes must not select a unittest target.
fn python_tests_at<'a>(
    root: Node<'_>,
    text: &'a str,
    line: usize,
    method: Option<&str>,
) -> Option<PythonTests<'a>> {
    if root.has_error() {
        return None;
    }
    let mut qualified = false;
    let mut direct = false;
    let mut unittest = false;
    let mut pytest = false;
    let mut target = None;
    let mut matched_mixin: Option<mixin::Target<'_>> = None;
    let mut local_cases = std::collections::HashSet::new();
    let mut cursor = root.walk();
    for item in root.named_children(&mut cursor) {
        let node = definition(item);
        let matched = item.start_position().row < line && line <= item.end_position().row + 1;
        if matched_mixin
            .as_ref()
            .is_some_and(|m| m.observes_rebinding(node, text))
        {
            return None;
        }
        match node.kind() {
            "import_statement" | "import_from_statement" => {
                let module = node
                    .child_by_field_name("module_name")
                    .and_then(|n| text.get(n.byte_range()));
                let mut names = node.walk();
                for name in node.children_by_field_name("name", &mut names) {
                    match (module, text.get(name.byte_range())?) {
                        (None, "unittest") => qualified = true,
                        (Some("unittest"), "TestCase") => direct = true,
                        _ => {}
                    }
                }
            }
            "function_definition" => {
                let name = py_name(node, text)?;
                local_cases.remove(name);
                if !name.starts_with("test_") {
                    continue;
                }
                // unittest discovery would silently omit this function in mixed suites.
                if matched {
                    if let Some(wanted) = method {
                        let mut children = root.walk();
                        let duplicate = root
                            .named_children(&mut children)
                            .map(definition)
                            .filter(|&n| {
                                matches!(n.kind(), "function_definition" | "class_definition")
                                    && py_name(n, text) == Some(name)
                            })
                            .nth(1)
                            .is_some();
                        return (name == wanted
                            && node.start_position().row + 1 == line
                            && !duplicate)
                            .then_some(PythonTests::PytestFunction);
                    }
                    return Some(PythonTests::Pytest);
                }
                pytest = true;
            }
            "class_definition" => {
                let name = py_name(node, text)?;
                let mut imported = false;
                let mut inherits_match = false;
                let mut unresolved = false;
                if let Some(bases) = node.child_by_field_name("superclasses") {
                    let mut cursor = bases.walk();
                    for base in bases.named_children(&mut cursor) {
                        let base = text.get(base.byte_range())?;
                        match base {
                            "unittest.TestCase" if qualified => imported = true,
                            "TestCase" if direct => imported = true,
                            "unittest.TestCase" | "TestCase" => unresolved = true,
                            _ if local_cases.contains(base) => imported = true,
                            _ => {
                                inherits_match |=
                                    matched_mixin.as_ref().is_some_and(|m| m.knows(base))
                            }
                        }
                    }
                }
                // A local base need not contain tests of its own. A later
                // subclass can combine it with one or more plain mixins.
                if imported {
                    local_cases.insert(name);
                } else {
                    local_cases.remove(name);
                }
                // A mixin may supply tests to multiple concrete TestCases.
                // Discover them all without collecting the bare mixin as pytest does.
                if inherits_match && !unresolved {
                    matched_mixin.as_mut()?.extend(item, text, imported)?;
                }
                if !has_test_method(node, text, method.map(|m| (m, line))) {
                    continue;
                }
                if imported {
                    unittest = true;
                    if matched {
                        target = Some(name);
                    }
                } else if !unresolved {
                    if matched {
                        matched_mixin = Some(mixin::Target::new(node, text)?);
                    }
                    pytest |= name.starts_with("Test");
                }
            }
            _ => {}
        }
    }
    if let Some(mixin) = matched_mixin {
        return mixin.suite();
    }
    if let Some(name) = target {
        // A later definition of the same name hides the earlier test from unittest.
        let mut cursor = root.walk();
        if root
            .named_children(&mut cursor)
            .map(definition)
            .filter(|&item| {
                matches!(item.kind(), "class_definition" | "function_definition")
                    && py_name(item, text) == Some(name)
            })
            .nth(1)
            .is_some()
        {
            return None;
        }
    }
    if unittest {
        Some(PythonTests::Unittest(target))
    } else {
        pytest.then_some(PythonTests::Pytest)
    }
}

// Standard library modules often append doctests to the incoming suite.
// Do not treat an arbitrary replacement collection as evidence about a class.
fn appends_to_suite(node: Node<'_>, text: &str) -> Option<()> {
    let params = node.child_by_field_name("parameters")?;
    let suite = params.named_child(1)?;
    if params.named_child_count() != 3 || suite.kind() != "identifier" {
        return None;
    }
    let name = &text[suite.byte_range()];
    let body = node.child_by_field_name("body")?;
    let mut cursor = body.walk();
    let mut statements = body
        .named_children(&mut cursor)
        .filter(|s| s.kind() != "comment")
        .peekable();
    while let Some(stmt) = statements.next() {
        match stmt.kind() {
            "return_statement" if statements.peek().is_none() => {
                return (text.get(stmt.named_child(0)?.byte_range()) == Some(name)).then_some(());
            }
            "class_definition" if py_name(stmt, text)? != name => continue,
            "expression_statement" => {
                let expr = stmt.named_child(0)?;
                if expr.kind() == "string" {
                    continue;
                }
                let method = expr.child_by_field_name("function")?;
                if expr.kind() != "call"
                    || method.kind() != "attribute"
                    || text.get(method.child_by_field_name("object")?.byte_range())? != name
                    || !matches!(
                        text.get(method.child_by_field_name("attribute")?.byte_range())?,
                        "addTest" | "addTests"
                    )
                {
                    return None;
                }
            }
            _ => return None,
        }
    }
    None
}

fn preserves_discovery(root: Node<'_>, text: &str) -> bool {
    if !text.contains("load_tests") {
        return true;
    }
    let mut cursor = root.walk();
    let mut children = root.named_children(&mut cursor);
    children.all(|item| {
        let node = definition(item);
        match node.kind() {
            "comment" => true,
            "function_definition" if py_name(node, text) == Some("load_tests") => {
                node == item && appends_to_suite(node, text).is_some()
            }
            "function_definition" | "class_definition" => py_name(node, text) != Some("load_tests"),
            _ => !text[node.byte_range()].contains("load_tests"),
        }
    })
}

fn module_name(cwd: &Path, dir: &str, stem: &str) -> Option<String> {
    let mut parent = cwd.to_owned();
    let mut module = String::new();
    for part in dir.split('/').filter(|p| !p.is_empty()) {
        parent.push(part);
        if !part.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
            || !part.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            || !local(&parent.join("__init__.py")).is_some_and(|m| m.is_file())
        {
            return None;
        }
        module.push_str(part);
        module.push('.');
    }
    module.push_str(stem);
    Some(module)
}

fn python_runtime(cwd: &Path) -> (&'static str, &'static str) {
    if regular(cwd, ".venv/Scripts/python.exe") {
        (".venv/Scripts/python.exe", "verify local .venv")
    } else {
        ("python", "verify Python on PATH")
    }
}

// Only the explicit execution class belongs in argv. Using the module
// containing the method body would silently run a different TestCase.
pub(super) fn inherited(root: &Path, modules: &[String], selector: &str) -> Option<Plan> {
    let entry = modules.first()?;
    // Python imports can see local files omitted by the source index. Check
    // only names at the proposed working directory, without opening them.
    for name in ["unittest.py", "unittest", "unittest.pyc", "unittest.pyd"] {
        match std::fs::symlink_metadata(root.join(name)) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            _ => return None,
        }
    }
    if !modules
        .iter()
        .all(|path| package(root, path, Language::Python) == Some(""))
    {
        return None;
    }
    let (owner, _) = selector.rsplit_once('.')?;
    let (module, _) = owner.rsplit_once('.')?;
    let (dir, file) = split(entry);
    let stem = file.strip_suffix(".py")?;
    if !(stem == "test" || stem.starts_with("test_") || stem.ends_with("_test"))
        || module_name(root, dir, stem)? != module
    {
        return None;
    }
    let (python, runtime) = python_runtime(root);
    Some(Plan {
        cwd: ".".into(),
        argv: vec![
            python.into(),
            "-m".into(),
            "unittest".into(),
            selector.into(),
        ],
        basis: format!("requested subclass and resolved test method, {runtime}"),
    })
}

fn python(
    cwd: &Path,
    file: &str,
    stem: &str,
    text: &str,
    nested_match: bool,
    line: usize,
    qualified: Option<&str>,
) -> Option<(Vec<String>, String)> {
    let (python, runtime) = python_runtime(cwd);
    let (dir, name) = split(file);
    let method = qualified.and_then(|id| id.rsplit('.').next());
    let tree = ap_splice::ast::parse_source_tree(text, "py")?;
    if let Some(node) = qualified.filter(|id| id.contains("::")) {
        parameter::confirm(tree.root_node(), text, file, line, node)?;
        return Some((
            vec![python.into(), "-m".into(), "pytest".into(), node.into()],
            format!("explicit pytest parameter ID, verify collection, {runtime}"),
        ));
    }
    let suite = python_tests_at(tree.root_node(), text, line, method)?;
    let (args, basis) = if let PythonTests::Unittest(class) = suite {
        // Discovery can also select a nested copy, and silently skips non-module names.
        if nested_match
            || !stem.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
            || !stem.chars().all(|c| c == '_' || c.is_alphanumeric())
        {
            return None;
        }
        if let Some((class, module)) = class.zip(module_name(cwd, dir, stem)) {
            let mut target = format!("{module}.{class}");
            let mut kind = "class";
            if let Some(id) = qualified {
                target.push('.');
                target.push_str(method?);
                // Only narrow an explicit importable ID. A similarly named
                // test in another package must not replace the requested one.
                if id.contains('.') && id != target {
                    return None;
                }
                kind = "method";
            }
            return Some((
                vec![python.into(), "-m".into(), "unittest".into(), target],
                format!("matching TestCase {kind}, {runtime}"),
            ));
        }
        // A module can replace the discovery suite, even if every collected
        // test passed. Addressing a class directly bypasses that hook.
        if qualified.is_some() || !preserves_discovery(tree.root_node(), text) {
            return None;
        }
        let start = if dir.is_empty() { "." } else { dir };
        (
            vec![
                python, "-m", "unittest", "discover", "-s", start, "-p", name,
            ],
            "TestCase methods",
        )
    } else if matches!(suite, PythonTests::PytestFunction) && method == qualified {
        return Some((
            vec![
                python.into(),
                "-m".into(),
                "pytest".into(),
                format!("{file}::{}", method?),
            ],
            format!("matching pytest function, verify pytest, {runtime}"),
        ));
    } else if qualified.is_some() {
        // Do not silently broaden an explicit method to the whole file.
        return None;
    } else {
        (
            vec![python, "-m", "pytest", file],
            "pytest-style tests, verify pytest",
        )
    };
    Some((
        args.into_iter().map(String::from).collect(),
        format!("{basis}, {runtime}"),
    ))
}

// Limit evidence to actual top-level ESM imports and CommonJS bindings.
fn node_test(text: &str) -> bool {
    if !text.contains("node:test") {
        return false;
    }
    let mut parser = tree_sitter::Parser::new();
    if parser
        .set_language(&tree_sitter_javascript::LANGUAGE.into())
        .is_err()
    {
        return false;
    }
    let Some(tree) = parser.parse(text, None) else {
        return false;
    };
    let root = tree.root_node();
    let mut cursor = root.walk();
    for stmt in root.named_children(&mut cursor) {
        let specifier = match stmt.kind() {
            "import_statement" => stmt.child_by_field_name("source"),
            "lexical_declaration" | "variable_declaration" => stmt
                .named_child(0)
                .and_then(|binding| binding.child_by_field_name("value"))
                .and_then(|call| {
                    let callee = call.child_by_field_name("function")?;
                    if text.get(callee.byte_range())? != "require" {
                        return None;
                    }
                    call.child_by_field_name("arguments")?.named_child(0)
                }),
            _ => None,
        };
        if matches!(
            specifier.and_then(|s| text.get(s.byte_range())),
            Some("'node:test'" | "\"node:test\"")
        ) {
            return true;
        }
    }
    false
}

fn suggest(
    root: &Path,
    package: &str,
    path: &str,
    lang: Language,
    files: &[&str],
    line: usize,
    qualified: Option<&str>,
) -> Option<Plan> {
    let cwd = root.join(package);
    let file = path.strip_prefix(package)?.trim_start_matches('/');
    let (dir, name) = split(file);
    let (stem, extension) = name.rsplit_once('.')?;
    let (argv, basis) = match lang {
        Language::Python
            if stem == "test" || stem.starts_with("test_") || stem.ends_with("_test") =>
        {
            let prefix = path.strip_suffix(name)?;
            let nested_match = files.iter().any(|&other| {
                other != path
                    && other.starts_with(prefix)
                    && split(other).1.eq_ignore_ascii_case(name)
            });
            python(
                &cwd,
                file,
                stem,
                &source(&cwd.join(file))?,
                nested_match,
                line,
                qualified,
            )?
        }
        Language::Node
            if matches!(extension, "js" | "cjs" | "mjs")
                && (stem.ends_with(".test")
                    || stem.ends_with(".spec")
                    || stem == "test"
                    || dir
                        .split('/')
                        .any(|d| matches!(d, "test" | "tests" | "__tests__"))) =>
        {
            if !node_test(&source(&cwd.join(file))?) {
                return None;
            }
            (
                vec!["node".into(), "--test".into(), file.into()],
                "node:test import, verify Node on PATH".into(),
            )
        }
        Language::Rust if dir == "tests" && !stem.contains(['.', ' ']) => {
            let manifest = source(&cwd.join("Cargo.toml"))?
                .parse::<toml::Table>()
                .ok()?;
            let pkg = manifest.get("package")?.as_table()?;
            if pkg.get("autotests").and_then(toml::Value::as_bool) == Some(false)
                || manifest.contains_key("test")
                || manifest
                    .get("workspace")
                    .and_then(|t| t.get("default-members"))
                    .is_some()
                || !source(&cwd.join(file))?
                    .lines()
                    .any(|s| s.trim_start().starts_with("#[test]"))
            {
                return None;
            }
            (
                vec!["cargo".into(), "test".into(), "--test".into(), stem.into()],
                "Cargo integration test, verify Cargo on PATH".into(),
            )
        }
        _ => return None,
    };
    Some(Plan {
        cwd: if package.is_empty() { "." } else { package }.into(),
        argv,
        basis,
    })
}

#[cfg(test)]
fn plans(root: &Path, files: &[&str]) -> Vec<Plan> {
    plans_with_lines(root, files, &[])
}

#[cfg(test)]
fn plans_with_lines(root: &Path, files: &[&str], lines: &[usize]) -> Vec<Plan> {
    plans_for_task(root, files, lines, None)
}

pub(super) fn plans_for_task(
    root: &Path,
    files: &[&str],
    lines: &[usize],
    qualified: Option<&str>,
) -> Vec<Plan> {
    if !local(root).is_some_and(|m| m.is_dir()) {
        return Vec::new();
    }
    let Some(&anchor) = files.first() else {
        return Vec::new();
    };
    let Some(lang) = language(anchor) else {
        return Vec::new();
    };
    let Some(owner) = package(root, anchor, lang) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut unresolved = Vec::new();
    for (idx, &file) in files.iter().enumerate() {
        if unresolved.contains(&file)
            || language(file) != Some(lang)
            || package(root, file, lang) != Some(owner)
        {
            continue;
        }
        let line = lines.get(idx).copied().unwrap_or_default();
        if let Some(plan) = suggest(root, owner, file, lang, files, line, qualified) {
            if !out.iter().any(|p: &Plan| p.argv == plan.argv) {
                out.push(plan);
                if out.len() == 3 {
                    break;
                }
            }
        } else if lang == Language::Python && line != 0 {
            // Do not substitute a later hit in this module for an unresolved test.
            unresolved.push(file);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put(root: &Path, file: &str, text: &str) {
        let path = root.join(file);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    const UNIT: &str =
        "import unittest\nclass TestSum(unittest.TestCase):\n    def test_sum(self): pass\n";
    const PYTEST: &str = "def test_sum(): assert 1 + 1 == 2\n";

    #[test]
    fn large_python_package_selects_the_enclosing_test_case() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let files = ["numbers/ops.py", "tests/test_ops.py"];
        put(root, "numbers/__init__.py", "");
        put(root, files[0], "");
        put(root, "tests/__init__.py", "");
        let mut text = format!("# {}\n", "x".repeat(132 * 1024));
        text.push_str(concat!(
            "from unittest import TestCase, skip\n",
            "class Other(TestCase):\n",
            "    def test_other(self): pass\n",
            "class Rounding(TestCase):\n",
            "    @skip('slow')\n",
            "    def test_round(self):\n",
            "        self.assertEqual(round(1.0), 1)\n",
        ));
        put(root, files[1], &text);
        for line in [5, 7, 8] {
            let found = plans_with_lines(root, &files, &[1, line]);
            assert_eq!(found.len(), 1);
            assert_eq!(found[0].cwd, ".");
            assert_eq!(
                found[0].argv,
                ["python", "-m", "unittest", "tests.test_ops.Rounding"]
            );
        }
        assert_eq!(
            plans_with_lines(root, &files, &[1, 2])[0].argv[3],
            "discover"
        );
        text.push_str(&"#".repeat(512 * 1024));
        put(root, files[1], &text);
        assert!(plans_with_lines(root, &files, &[1, 7]).is_empty());
    }

    #[test]
    fn named_unittest_never_runs_sibling_methods_by_default() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let file = "tests/test_fold.py";
        let case = "tests.test_fold.Press.test_cut";
        let text = concat!(
            "import unittest\nclass Press(unittest.TestCase):\n",
            "    def test_aa(self): pass\n",
            "    def test_cut(self): pass\n"
        );
        put(root, file, text);
        let lookup = |id, line| plans_for_task(root, &[file], &[line], Some(id));
        assert!(lookup(case, 4).is_empty());
        put(root, "tests/__init__.py", "");
        assert_eq!(lookup(case, 4)[0].argv, ["python", "-m", "unittest", case]);
        assert!(lookup(case, 3).is_empty());
        assert!(lookup("test_fold.Press.test_cut", 4).is_empty());
        assert!(lookup("tests.test_fold.Board.test_cut", 4).is_empty());
        assert_eq!(
            plans_with_lines(root, &[file], &[4])[0].argv[3],
            "tests.test_fold.Press"
        );
        put(root, file, &format!("{text}    def test_cut(self): pass\n"));
        assert!(lookup(case, 4).is_empty());
        put(root, file, &text.replace("(unittest.TestCase)", ""));
        assert!(lookup(case, 4).is_empty());
    }

    #[test]
    fn explicit_pytest_node_requires_one_module_function_on_the_matched_line() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let file = "tests/test_table.py";
        let node = |line| plans_for_task(root, &[file], &[line], Some("test_cell"));
        put(root, file, "def test_extra(): pass\ndef test_cell(): pass");
        assert!(node(1).is_empty());
        assert_eq!(
            node(2)[0].argv,
            ["python", "-m", "pytest", "tests/test_table.py::test_cell"]
        );
        put(root, file, "def test_cell(): pass\ndef test_cell(): pass");
        assert!(node(2).is_empty());
    }

    #[test]
    fn unittest_target_needs_importable_parents() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let files = ["tests/unit/test_sum.py"];
        put(root, files[0], UNIT);
        put(root, "tests/unit/__init__.py", "");
        assert_eq!(plans_with_lines(root, &files, &[3])[0].argv[3], "discover");
        put(root, "tests/__init__.py", "");
        assert_eq!(
            plans_with_lines(root, &files, &[3])[0].argv[3],
            "tests.unit.test_sum.TestSum"
        );
    }

    #[test]
    fn mixed_suites_do_not_skip_the_matched_test() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let files = ["test_sum.py"];
        put(root, files[0], &format!("{UNIT}{PYTEST}"));
        assert_eq!(plans_with_lines(root, &files, &[4])[0].argv[2], "pytest");
        assert_eq!(
            plans_with_lines(root, &files, &[3])[0].argv[3],
            "test_sum.TestSum"
        );
        put(root, files[0], &format!("{UNIT}{UNIT}"));
        assert!(plans_with_lines(root, &files, &[3]).is_empty());
    }

    #[test]
    fn inherited_unittest_cases_need_a_live_local_base() {
        let base = "import unittest\nclass Common(unittest.TestCase): pass\n";
        let test = "class TestOps(Common, Extra):\n    def test_op(self): pass\n";
        let suite = format!("{base}{test}");
        assert!(matches!(
            python_tests(&suite, 4),
            Some(PythonTests::Unittest(Some("TestOps")))
        ));
        for shadow in ["class Common: pass", "def Common(): pass"] {
            let suite = format!("{base}{shadow}\n{test}");
            assert!(matches!(python_tests(&suite, 5), Some(PythonTests::Pytest)));
        }
    }

    #[test]
    fn unittest_discovers_concrete_cases_using_the_matched_mixin() {
        for (import, base) in [
            ("from unittest import TestCase", "TestCase"),
            ("import unittest", "unittest.TestCase"),
        ] {
            let mixin = format!(
                "{import}\nclass TestOps:\n    def test_op(self): self.assertTrue(self.op())\n"
            );
            let suite = format!(
                "{mixin}class Native(TestOps, {base}): pass\nclass Pure(TestOps, {base}): pass\n"
            );
            assert!(matches!(
                python_tests(&suite, 3),
                Some(PythonTests::Unittest(None))
            ));
            for unrelated in [
                suite.replace("TestOps,", "TestOther,"),
                suite.replace(import, "import helper"),
                format!("{mixin}class Other({base}):\n    def test_other(self): pass"),
            ] {
                assert!(matches!(
                    python_tests(&unrelated, 3),
                    Some(PythonTests::Pytest)
                ));
            }
        }
    }

    #[test]
    fn a_transitive_test_requires_a_real_unshadowed_consumer() {
        let base =
            "import unittest\nclass Extra:\n    __test__ = False\n    def test_cost(self): pass\n";
        let mid = "class Mid(Extra): pass\nclass Top(Mid): pass\n";
        let case = "class Monthly(Top, unittest.TestCase): pass\n";
        let unrelated = "def test_layout(): assert True\n";
        let suite = format!("{base}{mid}{case}{unrelated}");
        assert!(matches!(
            python_tests(&suite, 4),
            Some(PythonTests::Unittest(None))
        ));
        for hidden in [
            suite.replace("class Monthly", "Top = object\nclass Monthly"),
            suite.replace("class Top(Mid): pass", "class Top(Mid): test_cost = None"),
            suite.replace(
                "TestCase): pass",
                "TestCase):\n    def test_cost(self): pass",
            ),
            suite.replace("TestCase): pass", "TestCase): test_cost = None"),
            suite.replace(case, ""),
        ] {
            assert!(python_tests(&hidden, 4).is_none());
        }
    }

    #[test]
    fn custom_collection_cannot_confirm_a_mixin() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let files = ["test_sum.py"];
        let suite = "import unittest\nclass Extra:\n    def test_cost(self): pass\nclass Count(Extra, unittest.TestCase): pass\nclass Other(unittest.TestCase):\n    def test_other(self): pass\ndef load_tests(loader, tests, pattern): return loader.loadTestsFromTestCase(Other)\n";
        put(root, files[0], suite);
        assert!(plans_with_lines(root, &files, &[3]).is_empty());
        assert_eq!(
            plans_with_lines(root, &files, &[6])[0].argv[3],
            "test_sum.Other"
        );
        let (prefix, _) = suite.split_once(" return loader.").unwrap();
        for (body, expected) in [
            (
                "\n    tests.addTests(doctest.DocTestSuite())\n    return tests",
                1,
            ),
            ("\n    tests = only_other()\n    return tests", 0),
            ("\n    tests.clear()\n    return tests", 0),
            ("\n    if skip: return other\n    return tests", 0),
        ] {
            put(root, files[0], &format!("{prefix}{body}\n"));
            assert_eq!(plans_with_lines(root, &files, &[3]).len(), expected);
        }
    }

    #[test]
    fn unittest_needs_real_import_and_method_in_the_same_class() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let files = ["test_sum.py"];
        for text in [
            format!("'''\n{UNIT}'''\n"),
            UNIT.replace("import unittest", "import unittest_helper"),
            UNIT.replace("import unittest", "from unittest import skip"),
            UNIT.replace("unittest.TestCase", "TestCase"),
            UNIT.replace(
                "    def test_sum",
                "    pass\nclass Helper:\n    def test_sum",
            ),
        ] {
            put(root, files[0], &text);
            assert!(plans_with_lines(root, &files, &[3]).is_empty(), "{text}");
        }
    }

    #[test]
    fn nearest_python_package_owns_the_interpreter_and_test() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        put(root, "pyproject.toml", "");
        put(root, "tests/test_sum.py", PYTEST);
        put(root, "apps/甲 组/pyproject.toml", "");
        put(root, "apps/甲 组/.venv/Scripts/python.exe", "");
        put(root, "apps/甲 组/src/sum.py", "");
        put(root, "apps/甲 组/单元 测试/test_sum.py", UNIT);
        put(root, "apps/乙/pyproject.toml", "");
        put(root, "apps/乙/tests/test_sum.py", PYTEST);
        let found = plans(
            root,
            &[
                "apps/甲 组/src/sum.py",
                "tests/test_sum.py",
                "apps/乙/tests/test_sum.py",
                "apps/甲 组/单元 测试/test_sum.py",
            ],
        );
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].cwd, "apps/甲 组");
        assert_eq!(
            found[0].argv,
            [
                ".venv/Scripts/python.exe",
                "-m",
                "unittest",
                "discover",
                "-s",
                "单元 测试",
                "-p",
                "test_sum.py"
            ]
        );
    }

    #[test]
    fn ranked_pytest_paths_stay_literal_and_bounded() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let files = [
            "tests/test_和 数.py",
            "tests/test_y.py",
            "tests/test_y.py",
            "tests/test_z.py",
            "tests/test_a.py",
        ];
        for file in files {
            put(root, file, PYTEST);
        }
        let found = plans(root, &files);
        assert_eq!(found.len(), 3);
        assert_eq!(found[0].cwd, ".");
        assert_eq!(
            found[0].argv,
            ["python", "-m", "pytest", "tests/test_和 数.py"]
        );
        assert!(found[0].basis.contains("PATH"));
        assert_eq!(found[2].argv.last().unwrap(), files[3]);
    }

    #[test]
    fn only_node_builtin_imports_identify_a_runner() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        put(
            root,
            "ui/package.json",
            r#"{"scripts":{"test":"unrelated"}}"#,
        );
        put(root, "ui/src/name.ts", "");
        put(
            root,
            "ui/name.test.js",
            "/*\nimport test from 'node:test';\n*/\ntest('name', () => {});",
        );
        put(
            root,
            "ui/name.test.mjs",
            "import { test } from 'node:test';\ntest('name', () => {});",
        );
        put(
            root,
            "ui/name.spec.cjs",
            "const {test} = require('node:test'); test('name', () => {});",
        );
        let found = plans(
            root,
            &[
                "ui/src/name.ts",
                "ui/name.test.js",
                "ui/name.test.mjs",
                "ui/name.spec.cjs",
            ],
        );
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].cwd, "ui");
        assert_eq!(found[0].argv, ["node", "--test", "name.test.mjs"]);
        assert_eq!(found[1].argv, ["node", "--test", "name.spec.cjs"]);
    }

    #[test]
    fn ambiguous_and_unsafe_inputs_have_no_plan() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        put(root, "tests/test_empty.py", "import unittest\n");
        put(root, "tests/test_other.py", UNIT);
        put(root, "tests/test_[xy].py", PYTEST);
        put(root, "tests/test_bad;name.py", PYTEST);
        put(root, "tests/test_bad name.py", UNIT);
        put(root, "tests/-bad_test.py", PYTEST);
        assert!(plans(
            root,
            &[
                "tests/test_empty.py",
                "tests/test_[xy].py",
                "tests/test_bad;name.py",
                "tests/test_bad name.py",
                "tests/-bad_test.py",
                "tests/../tests/test_other.py",
                "tests//test_other.py",
                "tests\\test_other.py"
            ]
        )
        .is_empty());
        assert!(plans(root, &["missing.py", "tests/test_other.py"]).is_empty());
        assert!(plans(root, &[]).is_empty());
    }

    #[test]
    fn discover_skips_ambiguous_parent_patterns() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let parent = "tests/test_sum.py";
        let child = "tests/unit/test_sum.py";
        put(root, parent, UNIT);
        put(root, child, UNIT);
        let found = plans(root, &[parent, child]);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].argv[5], "tests/unit");
    }

    #[test]
    fn cargo_needs_a_single_inferred_integration_target() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        put(
            root,
            "core/Cargo.toml",
            "[package]\nname='core'\nversion='0.1.0'\n",
        );
        put(root, "core/tests/sum.rs", "#[test]\nfn adds() {}");
        let found = plans(root, &["core/tests/sum.rs"]);
        assert_eq!(found[0].cwd, "core");
        assert_eq!(found[0].argv, ["cargo", "test", "--test", "sum"]);
        put(root, "core/Cargo.toml", "[package]\nautotests=false\n");
        assert!(plans(root, &["core/tests/sum.rs"]).is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn linked_directories_files_and_environments_are_ignored() {
        use std::os::unix::fs::symlink;
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        put(root, "real/test_sum.py", PYTEST);
        put(root, "real/Scripts/python.exe", "");
        put(root, "test_ok.py", PYTEST);
        symlink("real", root.join("tests")).unwrap();
        symlink("real", root.join(".venv")).unwrap();
        symlink("real/test_sum.py", root.join("test_sum.py")).unwrap();
        assert!(plans(root, &["tests/test_sum.py"]).is_empty());
        assert!(plans(root, &["test_sum.py"]).is_empty());
        assert_eq!(plans(root, &["test_ok.py"])[0].argv[0], "python");
    }
}
