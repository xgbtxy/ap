//! Resolve a fully qualified unittest method through simple, local Python
//! inheritance. The line to read may belong to a different class than the
//! one the user asked to run. Never import a project to find out.
use super::{Case, Document, Ranked};
use std::collections::{HashMap, HashSet};
use tree_sitter::Node;

#[derive(Clone, Copy)]
enum Binding<'a> {
    Module(&'a str),
    Imported(&'a str, &'a str),
    Local(&'a str),
    Constant,
}

fn field<'a>(node: Node<'_>, name: &str, source: &'a str) -> Option<&'a str> {
    source.get(node.child_by_field_name(name)?.byte_range())
}

fn simple(name: &str) -> bool {
    name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn import_names<'a>(item: Node<'_>, source: &'a str) -> Option<(&'a str, &'a str)> {
    let (name, original) = if item.kind() == "aliased_import" {
        (field(item, "alias", source)?, field(item, "name", source)?)
    } else {
        let id = source.get(item.byte_range())?;
        (id, id)
    };
    (simple(name) && simple(original)).then_some((name, original))
}

// A sibling's unittest.skip("reason") leaves other method bindings intact.
// Only accept a single plain string. Expressions and stacked decorators may
// execute arbitrary project code while the class body runs.
fn skip_binding<'a>(
    node: Node<'_>,
    source: &'a str,
    bindings: &HashMap<&str, Binding<'_>>,
) -> Option<&'a str> {
    let decorator = node.named_child(0)?;
    if node.named_child_count() != 2 || decorator.kind() != "decorator" {
        return None;
    }
    let call = decorator.named_child(0)?;
    if call.kind() != "call" || decorator.named_child_count() != 1 {
        return None;
    }
    let args = call.child_by_field_name("arguments")?;
    let reason = args.named_child(0)?;
    if args.named_child_count() != 1
        || reason.kind() != "string"
        || !source.get(reason.byte_range())?.starts_with(['\'', '"'])
    {
        return None;
    }
    let callee = call.child_by_field_name("function")?;
    let spelling = source.get(callee.byte_range())?;
    if let Some(module) = spelling.strip_suffix(".skip") {
        matches!(bindings.get(module), Some(Binding::Module("unittest"))).then_some(module)
    } else {
        matches!(
            bindings.get(spelling),
            Some(Binding::Imported("unittest", "skip"))
        )
        .then_some(spelling)
    }
}

// A class or module can specialize a shared test using literal data. Keep
// this to simple integer fields. No annotations, calls, attribute writes or
// chained targets. Exclude test names and TestCase hooks.
fn integer_field<'a>(stmt: Node<'_>, source: &'a str) -> Option<&'a str> {
    let assign = stmt.named_child(0)?;
    if assign.kind() != "assignment"
        || assign.named_child_count() != 2
        || assign.child_by_field_name("left")?.kind() != "identifier"
        || assign.child_by_field_name("right")?.kind() != "integer"
    {
        return None;
    }
    let name = field(assign, "left", source)?;
    let value = field(assign, "right", source)?;
    let uniform = !name.bytes().any(|b| b.is_ascii_uppercase())
        || !name.bytes().any(|b| b.is_ascii_lowercase());
    (simple(name)
        && uniform
        && !name.starts_with('_')
        && !name.starts_with("test")
        && !matches!(name, "run" | "id" | "debug" | "fail")
        && value.parse::<u64>().is_ok())
    .then_some(name)
}

// Every class body in the module runs when it is imported. A sibling
// assigning Parent.test_total would invalidate a method found earlier.
fn methods<'a>(
    node: Node<'_>,
    source: &'a str,
    bindings: &HashMap<&str, Binding<'_>>,
    wanted: &str,
) -> Option<HashMap<&'a str, usize>> {
    if let Some(bases) = node.child_by_field_name("superclasses") {
        let mut cursor = bases.walk();
        for base in bases.named_children(&mut cursor) {
            if !source.get(base.byte_range())?.split('.').all(simple) {
                return None;
            }
        }
    }
    let body = node.child_by_field_name("body")?;
    let mut children = body.walk();
    let mut found = HashMap::new();
    let mut fields = HashSet::new();
    for stmt in body.named_children(&mut children) {
        match stmt.kind() {
            "comment" | "pass_statement" => {}
            "expression_statement" if stmt.named_child(0)?.kind() == "string" => {}
            "expression_statement" => {
                let name = integer_field(stmt, source)?;
                if bindings.contains_key(name) || !fields.insert(name) {
                    return None;
                }
            }
            "function_definition" | "decorated_definition" => {
                let decorated = stmt.kind() == "decorated_definition";
                let stmt = if decorated {
                    let binding = skip_binding(stmt, source, bindings)?;
                    if found.contains_key(binding) {
                        return None;
                    }
                    stmt.child_by_field_name("definition")?
                } else {
                    stmt
                };
                let name = field(stmt, "name", source)?;
                let params = stmt.child_by_field_name("parameters")?;
                if (decorated && name == wanted)
                    || !name.starts_with("test")
                    || stmt.child(0)?.kind() != "def"
                    || stmt.child_by_field_name("return_type").is_some()
                    || params.named_child_count() != 1
                    || params.named_child(0)?.kind() != "identifier"
                    || found.insert(name, stmt.start_position().row + 1).is_some()
                {
                    return None;
                }
            }
            _ => return None,
        }
    }
    Some(found)
}

fn class<'a>(
    doc: &'a Document,
    class_name: &str,
    wanted: &str,
    parent_lookup: bool,
) -> Option<(Binding<'a>, Option<usize>)> {
    let source = &doc.text;
    let tree = ap_splice::ast::parse_source_tree(source, "py")?;
    let root = tree.root_node();
    if root.has_error() {
        return None;
    }
    let mut bindings = HashMap::new();
    let mut link = None;
    let mut cursor = root.walk();
    for node in root.named_children(&mut cursor) {
        let (name, value) = match node.kind() {
            "comment" => continue,
            "expression_statement" if node.named_child(0)?.kind() == "string" => continue,
            "expression_statement" => {
                // Register a module constant like every other binding. It
                // cannot replace an import, act as a base or hide in a relay.
                let name = integer_field(node, source)?;
                if !name.starts_with(|c: char| c.is_ascii_uppercase()) {
                    return None;
                }
                (name, Binding::Constant)
            }
            // Each explicit name binds separately in a class's module.
            // A forwarding module has stricter requirements below.
            "import_statement" | "import_from_statement" => {
                let module = match node.kind() {
                    "import_from_statement" => Some(field(node, "module_name", source)?),
                    _ => None,
                };
                let mut cursor = node.walk();
                let mut names = node.children_by_field_name("name", &mut cursor).peekable();
                names.peek()?; // Wildcard imports provide no explicit names.
                for item in names {
                    let (name, original) = import_names(item, source)?;
                    let binding = match module {
                        Some(from) => Binding::Imported(from, original),
                        None => Binding::Module(original),
                    };
                    if bindings.insert(name, binding).is_some() {
                        return None;
                    }
                }
                continue;
            }
            "class_definition" => {
                let name = field(node, "name", source)?;
                let declarations = methods(node, source, &bindings, wanted)?;
                if name == class_name {
                    let bases = node.child_by_field_name("superclasses")?;
                    if bases.named_child_count() != 1 {
                        return None;
                    }
                    let base = source.get(bases.named_child(0)?.byte_range())?;
                    let parent = if let Some(alias) = base.strip_suffix(".TestCase") {
                        if !matches!(bindings.get(alias), Some(Binding::Module("unittest"))) {
                            return None;
                        }
                        Binding::Imported("unittest", "TestCase")
                    } else {
                        *bindings.get(base)?
                    };
                    link = Some((parent, declarations.get(wanted).copied()));
                }
                (name, Binding::Local(name))
            }
            _ => return None,
        };
        if bindings.insert(name, value).is_some() {
            return None;
        }
    }
    // A named re-export can link a declared subclass to its parent. At
    // the entry point an alias would run the imported class itself.
    if parent_lookup && root.named_child_count() == 1 && bindings.len() == 1 && link.is_none() {
        match bindings.get(class_name).copied()? {
            Binding::Imported(module, original) if module != "unittest" => {
                return Some((Binding::Imported(module, original), None));
            }
            _ => return None,
        }
    }
    link
}

fn module<'a>(index: &HashMap<&str, &'a Document>, path: &str) -> Option<&'a Document> {
    let stem = path.strip_suffix(".py")?;
    if index.contains_key(format!("{stem}/__init__.py").as_str()) {
        return None;
    }
    for (slash, _) in stem.match_indices('/') {
        let parent = &stem[..slash];
        if index.contains_key(format!("{parent}.py").as_str())
            || !index
                .get(format!("{parent}/__init__.py").as_str())?
                .text
                .trim()
                .is_empty()
        {
            return None;
        }
    }
    index.get(path).copied()
}

pub(super) fn resolve<'a>(
    case: &Case<'_>,
    docs: &'a [Document],
    tests: &'a [Document],
) -> Option<(Ranked<'a>, Vec<String>)> {
    let all = || docs.iter().chain(tests).filter(|d| d.path.ends_with(".py"));
    let suffix = format!("/{}", case.module);
    if !case.target.split('.').all(simple)
        || all().take(129).count() > 128
        || all().map(|d| d.text.len()).sum::<usize>() > 1024 * 1024
        || !tests.iter().any(|d| d.path == case.module)
        || all().any(|d| d.path.ends_with(&suffix))
    {
        return None;
    }
    let index: HashMap<_, _> = all().map(|d| (d.path.as_str(), d)).collect();
    if index.contains_key("unittest.py") || index.contains_key("unittest/__init__.py") {
        return None;
    }
    let mut current = module(&index, &case.module)?;
    let mut name = case.class;
    let mut owner = None;
    let mut paths = Vec::new();
    // A cycle, unresolved import or unexpectedly deep chain is inconclusive.
    for _ in 0..6 {
        if ap_guard::sanitize::scrub_untrusted_text(&current.path).sanitized != current.path {
            return None;
        }
        let (binding, line) = class(current, name, case.method, !paths.is_empty())?;
        if paths.last() != Some(&current.path) {
            paths.push(current.path.clone());
        }
        if let Some(line) = line {
            owner.get_or_insert((current, line));
        }
        match binding {
            Binding::Imported("unittest", "TestCase") => {
                // Direct methods use the ordinary planner and its existing rules.
                if paths.len() == 1 && name == case.class {
                    return None;
                }
                let (doc, line) = owner?;
                let symbol =
                    super::declaration(&doc.path, doc.text.lines().nth(line - 1)?.trim_start())?;
                if symbol != case.method {
                    return None;
                }
                return Some((
                    Ranked {
                        score: 1,
                        coverage: 1,
                        line,
                        doc,
                        symbol,
                    },
                    paths,
                ));
            }
            Binding::Local(parent) => name = parent,
            Binding::Imported(from, parent) => {
                let (prefix, from) = if let Some(relative) = from.strip_prefix('.') {
                    let (dir, _) = current.path.rsplit_once('/')?;
                    (format!("{dir}/"), relative)
                } else {
                    (String::new(), from)
                };
                if !from.split('.').all(simple) {
                    return None;
                }
                let path = format!("{prefix}{}.py", from.replace('.', "/"));
                if paths.contains(&path) {
                    return None;
                }
                current = module(&index, &path)?;
                name = parent;
            }
            Binding::Module(_) | Binding::Constant => return None,
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn module_constants_are_bindings_but_never_parent_classes() {
        let entry = |body: &str| Document {
            path: "test_tray.py".into(),
            text: body.into(),
        };
        let body = "\"Tray sizes.\"\nfrom trays import Tray as ROOT\nclass Small(ROOT): pass\n";
        for text in [format!("SIZE = 8\n{body}"), format!("{body}SIZE = 8\n")] {
            assert!(matches!(
                class(&entry(&text), "Small", "test_size", false),
                Some((Binding::Imported("trays", "Tray"), None))
            ));
        }
        for text in [
            format!("ROOT = 8\n{body}"),
            format!("{body}ROOT = 8\n"),
            format!("{body}SIZE = 8\nSIZE = 9\n"),
            format!("{body}SIZE = read()"),
        ] {
            assert!(class(&entry(&text), "Small", "test_size", false).is_none());
        }
        let relay = entry("from trays import Tray\nSIZE = 8\n");
        assert!(class(&relay, "Tray", "test_size", true).is_none());
    }

    #[test]
    fn inherited_tests_allow_only_unambiguous_integer_fields() {
        let entry = |body: &str| Document {
            path: "test_tray.py".into(),
            text: format!("from checks import Base\nclass Small(Base):\n    {body}\n"),
        };
        assert!(matches!(
            class(
                &entry("factor = 3\n    OFFSET = 4"),
                "Small",
                "test_size",
                false
            ),
            Some((Binding::Imported("checks", "Base"), None))
        ));
        for body in [
            "test_size = 3",
            "__unittest_skip__ = 1",
            "run = 1",
            "id = 1",
            "setUp = 1",
            "factor = make()",
            "factor: int = 3",
            "factor = a = 3",
            "Base.test_size = 3",
            "factor = 3\n    factor = 4",
        ] {
            assert!(
                class(&entry(body), "Small", "test_size", false).is_none(),
                "{body}"
            );
        }
    }

    #[test]
    fn integer_fields_must_not_shadow_an_import_used_as_a_decorator() {
        let doc = Document {
            path: "test_tray.py".into(),
            text: "from checks import Base\nfrom unittest import skip as omit\nclass Small(Base):\n    omit = 3\n    @omit('later')\n    def test_other(self): pass\n".into(),
        };
        assert!(class(&doc, "Small", "test_size", false).is_none());
    }

    #[test]
    fn class_modules_can_bind_several_distinct_names() {
        let doc = |imports: &str| Document {
            path: "test_slot.py".into(),
            text: format!("{imports}\nclass Slim(Parent): pass\n"),
        };
        for imports in [
            "from decks import Card as Parent, Label",
            "from decks import (Label, Card as Parent,)",
        ] {
            assert!(matches!(
                class(&doc(imports), "Slim", "test_span", false),
                Some((Binding::Imported("decks", "Card"), None))
            ));
        }
        for bad in [
            "from decks import Card as Parent, Label as Parent",
            "from decks import Card as Parent, Label as Slim",
            "from decks import Card as Parent, Label\nfrom other import Label",
            "from decks import Card as Parent, Label\nfrom other import *",
        ] {
            assert!(class(&doc(bad), "Slim", "test_span", false).is_none());
        }
    }

    #[test]
    fn grouped_module_bindings_resolve_without_permitting_rebinds_or_reexports() {
        let doc = |imports: &str| Document {
            path: "fare.py".into(),
            text: format!(
                "{imports}\nclass Fare(unit.TestCase):\n    def test_count(self): pass\n"
            ),
        };
        for good in [
            "import unittest as unit, math",
            "import math as m, unittest as unit, sys",
        ] {
            assert!(matches!(
                class(&doc(good), "Fare", "test_count", true),
                Some((Binding::Imported("unittest", "TestCase"), Some(3)))
            ));
        }
        for bad in [
            "import unittest as unit, math as unit",
            "import sys as unit\nimport unittest as unit, math",
            "import unittest as unit, os.path",
            "from unittest import TestCase, TestSuite",
        ] {
            assert!(class(&doc(bad), "Fare", "test_count", true).is_none());
        }
        let relay = Document {
            path: "relay.py".into(),
            text: "from fare import Fare as Base, Other".into(),
        };
        assert!(class(&relay, "Base", "test_count", true).is_none());
    }

    #[test]
    fn forwarding_needs_an_explicit_child_and_one_named_parent() {
        let module = |text: &str| Document {
            path: "shelf/stock.py".into(),
            text: text.to_owned(),
        };
        let m = module("from .pine import Board as Item\n");
        assert!(matches!(
            class(&m, "Item", "test_width", true),
            Some((Binding::Imported(".pine", "Board"), None))
        ));
        assert!(class(&m, "Item", "test_width", false).is_none());
        assert!(class(&m, "Board", "test_width", true).is_none());
        for bad in [
            "from .pine import *",
            "from .pine import Item, Board",
            "from .pine import Item\nimport other",
            "from .pine import Item\nItem = None",
            "from unittest import TestCase as Item",
            "if enabled:\n    from .pine import Item",
        ] {
            assert!(class(&module(bad), "Item", "test_width", true).is_none());
        }
    }
}
