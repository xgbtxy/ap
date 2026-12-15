//! Conservative fallback for a Chinese topic without a code identifier.
//! Keep evidence local to one Python docstring and a directly linked test.
use super::{excerpt, scan, Catalogue, Document, Hit, Matches, Query};
use std::path::Path;

pub(super) struct Topic<'a> {
    head: &'a str,
    hints: Vec<&'a str>,
}

pub(super) fn parse(task: &str) -> Option<Topic<'_>> {
    let first = task
        .trim()
        .split([
            '，', '、', '。', '？', '！', '；', '：', ',', '.', '?', '!', ';', ':', '\n',
        ])
        .next()?
        .trim();
    if !first.chars().all(|c| matches!(c, '\u{3400}'..='\u{9fff}')) {
        return None;
    }
    // Use a second, non-overlapping fragment. Do not search a generic
    // follow-up clause such as a request to find the corresponding tests.
    let mut offsets: Vec<_> = first.char_indices().map(|(i, _)| i).collect();
    if !(7..=40).contains(&offsets.len()) {
        return None;
    }
    offsets.push(first.len());
    let head = &first[..offsets[4]];
    let hints: Vec<_> = offsets[4..]
        .windows(4)
        .map(|p| &first[p[0]..p[3]])
        .filter(|s| !head.contains(s))
        .collect();
    (!hints.is_empty()).then_some(Topic { head, hints })
}

// Count whole identifiers only. A test's own name, a comment or a quoted
// example can mention the same spelling without introducing a new binding.
fn identifiers<'a>(
    root: tree_sitter::Node<'a>,
    text: &'a str,
    name: &'a str,
) -> impl Iterator<Item = tree_sitter::Node<'a>> + 'a {
    text.match_indices(name).filter_map(move |(start, _)| {
        let end = start + name.len();
        let id = root.named_descendant_for_byte_range(start, end)?;
        (id.kind() == "identifier" && id.byte_range() == (start..end)).then_some(id)
    })
}

// An import after the explicit binding can silently replace it, even after
// the class is defined. Look for syntax nodes, not multiplication or examples.
fn later_wildcard(root: tree_sitter::Node<'_>, text: &str, end: usize) -> bool {
    if !text[end..].contains('*') {
        return false;
    }
    let mut cursor = root.walk();
    loop {
        let node = cursor.node();
        if node.end_byte() > end {
            if node.kind() == "wildcard_import" {
                return true;
            }
            if cursor.goto_first_child() {
                continue;
            }
        }
        while !cursor.goto_next_sibling() {
            if !cursor.goto_parent() {
                return false;
            }
        }
    }
}

fn definition<'a>(source: &'a str, topic: &Topic<'_>) -> Option<(&'a str, usize)> {
    let tree = ap_splice::ast::parse_source_tree(source, "py")?;
    let root = tree.root_node();
    if root.has_error() {
        return None;
    }
    let mut cursor = root.walk();
    for node in root
        .named_children(&mut cursor)
        .filter(|n| n.kind() == "function_definition")
    {
        let Some(expr) = node
            .child_by_field_name("body")
            .and_then(|b| b.named_child(0))
        else {
            continue;
        };
        if expr.kind() != "expression_statement" {
            continue;
        }
        let Some(literal) = expr.named_child(0).filter(|n| n.kind() == "string") else {
            continue;
        };
        let doc = source.get(literal.byte_range())?;
        if doc.contains(topic.head) && topic.hints.iter().any(|s| doc.contains(s)) {
            let name = source.get(node.child_by_field_name("name")?.byte_range())?;
            if identifiers(root, source, name).nth(1).is_some()
                || later_wildcard(root, source, node.end_byte())
            {
                return None;
            }
            return Some((name, node.start_position().row + 1));
        }
    }
    None
}

fn direct_test(text: &str, module: &str, name: &str) -> Option<usize> {
    let tree = ap_splice::ast::parse_source_tree(text, "py")?;
    let root = tree.root_node();
    if root.has_error() {
        return None;
    }
    let import = format!("from {module} import {name}");
    let mut cursor = root.walk();
    let binding = root.named_children(&mut cursor).find(|n| {
        n.kind() == "import_from_statement" && text.get(n.byte_range()) == Some(import.as_str())
    })?;
    if later_wildcard(root, text, binding.end_byte()) {
        return None;
    }
    // In "from total import total", the first total names a module.
    // Keep every other occurrence so extra bindings or calls still stop us.
    let module_name = binding.child_by_field_name("module_name")?.byte_range();
    let mut positions =
        identifiers(root, text, name).filter(|id| !module_name.contains(&id.start_byte()));
    let import_id = positions.next()?;
    let id = positions.next()?;
    if positions.next().is_some() || import_id.end_byte() != binding.end_byte() {
        return None;
    }
    let mut node = id.parent()?;
    if node.kind() != "call" || node.child_by_field_name("function")? != id {
        return None;
    }
    while node.kind() != "function_definition" {
        if node.kind() == "lambda" {
            return None;
        }
        node = node.parent()?;
    }
    if !node
        .child_by_field_name("body")?
        .byte_range()
        .contains(&id.start_byte())
    {
        return None;
    }
    let parent = node.parent()?;
    if parent != root
        && !(parent.kind() == "block"
            && parent.parent()?.kind() == "class_definition"
            && parent.parent()?.parent()? == root)
    {
        return None;
    }
    let test = text.get(node.child_by_field_name("name")?.byte_range())?;
    test.starts_with("test_")
        .then_some(id.start_position().row + 1)
}

pub(super) fn locate(
    root: &Path,
    files: Catalogue,
    topic: Topic<'_>,
    query: &Query,
    out: &mut Matches,
) {
    // Without a symbol, never scan a large tree or infer uniqueness from a partial scan.
    if out.limited
        || files.sources.len() + files.tests.len() > 128
        || files
            .sources
            .iter()
            .chain(&files.tests)
            .map(|f| f.len)
            .sum::<usize>()
            > 1024 * 1024
    {
        out.limited = true;
        return;
    }
    let mut left = 1024 * 1024;
    let docs = scan(root, files.sources, query, out, &mut left, (0, 0));
    let mut found = docs
        .iter()
        .filter(|d| d.path.ends_with(".py") && d.text.contains(topic.head));
    let Some(doc) = found.next() else { return };
    if out.limited
        || doc.path.contains('/')
        || found.next().is_some()
        || doc.text.matches(topic.head).nth(1).is_some()
    {
        return;
    }
    let Some((name, line)) = definition(&doc.text, &topic) else {
        return;
    };
    let Some(module) = doc.path.strip_suffix(".py").filter(|m| !m.contains('.')) else {
        return;
    };
    let path = format!("test_{module}.py");
    let suites = scan(root, files.tests, query, out, &mut left, (0, 0));
    let Some(suite) = suites.iter().find(|d| d.path == path) else {
        return;
    };
    if out.limited
        || [doc, suite]
            .iter()
            .any(|d| ap_guard::sanitize::scrub_untrusted_text(&d.path).sanitized != d.path)
    {
        return;
    }
    let Some(call) = direct_test(&suite.text, module, name) else {
        return;
    };
    let hit = |d: &Document, line, is_test| Hit {
        path: d.path.clone(),
        line,
        is_test,
        excerpt: excerpt(&d.text, line, query),
    };
    out.files = vec![hit(doc, line, false), hit(suite, call, true)];
    out.from_docstring = true;
}

#[cfg(test)]
mod tests {
    use super::*;
    const TOPIC: &str = "封面折页时不足半张漏算，找出实现和测试";
    const SOURCE: &str =
        "def sheet_count(n):\n    \"\"\"封面折页按不足半张补足\"\"\"\n    return n";
    const TEST: &str = "from paper import sheet_count\ndef test_cover(): assert sheet_count(3)==4";

    #[test]
    fn require_both_parts_in_the_same_docstring() {
        let topic = parse(TOPIC).unwrap();
        assert_eq!(definition(SOURCE, &topic), Some(("sheet_count", 1)));
        assert!(parse("封面折页，找出实现和测试").is_none());
        assert!(definition(&SOURCE.replace("不足半张", "找出实现和测试"), &topic).is_none());
        assert!(definition("def a():\n    '封面折页'\ndef b():\n    '不足半张'", &topic).is_none());
        assert!(definition(&format!("{SOURCE}\ndef sheet_count(n): return 0"), &topic).is_none());
    }

    #[test]
    fn module_spelling_does_not_count_as_a_binding() {
        let same = TEST.replace("from paper", "from sheet_count");
        assert_eq!(direct_test(&same, "sheet_count", "sheet_count"), Some(2));
        for extra in [
            "sheet_count = other",
            "sheet_count(3)",
            "from other import *",
        ] {
            assert_eq!(
                direct_test(&format!("{same}\n{extra}"), "sheet_count", "sheet_count"),
                None
            );
        }
    }

    #[test]
    fn later_wildcard_can_change_the_test_or_the_export() {
        let wild = "from extra import *";
        assert_eq!(
            direct_test(&format!("{wild}\n{TEST}"), "paper", "sheet_count"),
            Some(3)
        );
        assert_eq!(
            direct_test(
                &format!("{TEST}\ntry:\n    {wild}\nexcept ImportError: pass"),
                "paper",
                "sheet_count"
            ),
            None
        );
        assert_eq!(
            direct_test(
                &format!("{TEST}\n# {wild}\ns = '{wild}'\nx = 3 * 2"),
                "paper",
                "sheet_count"
            ),
            Some(2)
        );
        assert!(definition(&format!("{SOURCE}\n{wild}"), &parse(TOPIC).unwrap()).is_none());
    }

    #[test]
    fn imported_names_must_be_called_inside_a_test() {
        assert_eq!(direct_test(TEST, "paper", "sheet_count"), Some(2));
        let named = TEST.replace("test_cover", "test_sheet_count") + "  # sheet_count";
        assert_eq!(direct_test(&named, "paper", "sheet_count"), Some(2));
        for text in [
            TEST.replace("from paper", "from other"),
            TEST.replace("test_cover", "helper"),
            TEST.replace("sheet_count(3)", "'sheet_count(3)'"),
            TEST.replace("def test_cover", "sheet_count = other\ndef test_cover"),
            TEST.replace("def test_cover", "def helper():\n    def test_cover"),
            TEST.replace("sheet_count(3)", "(lambda: sheet_count(3))"),
            TEST.replace("(): assert sheet_count(3)", "(x=sheet_count(3)): assert x"),
        ] {
            assert_eq!(direct_test(&text, "paper", "sheet_count"), None);
        }
    }
}
