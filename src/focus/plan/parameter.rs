//! A parameter request may select less than a function. Never turn it into
//! a lookup for the whole function (including historical pass hints).
use super::{definition, py_name, python_tests_at, PythonTests};
use std::sync::LazyLock;
use tree_sitter::Node;

pub(in crate::focus) enum Request<'a> {
    General,
    Limited,
    Literal(&'a str),
}

pub(in crate::focus) fn request(task: &str) -> Request<'_> {
    static BRACKET: LazyLock<regex::Regex> =
        LazyLock::new(|| regex::Regex::new(r"test_\w+\s*[\[【]").expect("test with parameter"));
    static NODE: LazyLock<regex::Regex> = LazyLock::new(|| {
        // Only forward the exact target typed by the caller. In particular,
        // never interpolate a label from a diagnostic or a previous run.
        regex::Regex::new(
            r"(?ix)\A
            (?:(?:run|test|check|rerun|recheck|reproduce)(?:\s+(?:only|exactly))?\s+
               |fix\s+the\s+failure\s+in\s+|(?:请)?(?:精确|仅|只)?(?:复现|测试|运行|复测|复查)\s*)?
            (?P<node>[\w./-]+\.py::test_[a-z0-9_]+\[[a-z0-9_.+\x20-]+\])
            (?:\s*的失败)?[.。]?\z",
        )
        .expect("literal pytest node")
    });
    static ONE: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(
            r"(?ix)
            \b(?:only|just|one|single)\s+(?:the\s+)?(?:parameter|variant|case|input|id)\b
            |\b(?:parameter|variant|case|input)\s+only\b
            |\b(?:only|just)\s+(?:for|on)\s+\S+
            |\b(?:parameter|variant)\s+[\x22'“‘]
            |(?:仅|只|单独).{0,100}(?:参数|标签|这一项|这项|那一项|这个输入)
            |(?:指定|筛选|限定|选择|复现)参数",
        )
        .expect("parameter selection")
    });
    if BRACKET.is_match(task) {
        return NODE
            .captures(task)
            .and_then(|m| m.name("node"))
            .map_or(Request::Limited, |s| Request::Literal(s.as_str()));
    }
    // A whole-list qualifier belongs to the function. Preserve exclusions
    // elsewhere in the same sentence.
    let without_all = task.replace("所有参数", "").replace("全部参数", "");
    let exclusions = (task.contains("参数")
        && ["排除", "不含", "除去", "不包括"]
            .iter()
            .any(|s| task.contains(s)))
        || (task.to_ascii_lowercase().contains("parameters")
            && task
                .split_ascii_whitespace()
                .any(|w| w.eq_ignore_ascii_case("except") || w.eq_ignore_ascii_case("excluding")));
    if exclusions || ONE.is_match(&without_all) {
        Request::Limited
    } else {
        Request::General
    }
}

// The function proposal has no place for collection options. Preserve the
// location but drop the command before it can acquire a whole-function hint.
// In particular -k can also match parent names, not just parameter labels.
pub(in crate::focus) fn pytest_filter(task: &str) -> bool {
    static FILTER: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(
            r"(?ix)
            \b(?:matching|matches|filter(?:ed|ing)?|keyword|marker|deselect|
                 exclud(?:e|ing)|except|omit|skip)\b
            |\bwhere\s+.+\s+(?:contains?|matches|is)\b
            |\bfor\s+.+\s+only\b
            |\b(?:only|just)\s+.+\s+(?:in|under|from)\b
            |匹配|筛选|过滤|排除|不含|除去|不包括|关键字|关键词|跳过
            |(?:中|里|名称)(?:带|含|包含|名称为|为|符合)
            |第[一二三四五六七八九十0-9]+(?:项|个|条|组)
        ",
        )
        .expect("pytest selection qualifier")
    });
    if FILTER.is_match(task) && !explicit_whole(task) {
        return true;
    }
    let mut words = task
        .split(|c: char| {
            c.is_whitespace()
                || matches!(
                    c,
                    '\x60' | '"' | '\'' | '，' | '。' | '：' | '(' | ')' | '（' | '）'
                )
        })
        .filter(|s| !s.is_empty())
        .peekable();
    let mut previous = "";
    while let Some(word) = words.next() {
        let launcher = word == "-m"
            && words.peek() == Some(&"pytest")
            && matches!(
                previous,
                "python" | "python3" | "py" | "python.exe" | "py.exe"
            );
        if word.starts_with('-') && word.len() > 1 && !launcher {
            return true;
        }
        previous = word;
    }
    false
}

// A separate "no filter" sentence can describe the requested scope. Accept
// it only beside a complete, positive group request. Never erase a filter
// word in place: that can lose exclusions, conditions or a third sentence.
fn explicit_whole(task: &str) -> bool {
    static WHOLE: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(r"(?ix)\A(?:
            (?:please\s+)?(?:run|check|rerun)\s+(?:every\s+(?:parameter|case)|all\s+(?:parameters|(?:parameter\s+)?cases))\s+(?:of|for)\s+[\w./-]+\.py::test_\w+
            |(?:请)?(?:运行|测试|复测)\s*[\w./-]+\.py::test_\w+\s*的(?:全部|所有)(?:参数|用例)
        )\z").expect("explicit pytest group")
    });
    static NONE: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(r"(?i)\A(?:no\s+filter(?:ing)?\s+is\s+(?:needed|required)|(?:无需|不用)(?:筛选|过滤))\z").expect("standalone no-filter statement")
    });
    let task = task.strip_suffix(['.', '。']).unwrap_or(task);
    let Some((a, b)) = task.split_once('。').or_else(|| task.split_once(". ")) else {
        return false;
    };
    let (a, b) = (a.trim(), b.trim());
    (WHOLE.is_match(a) && NONE.is_match(b)) || (NONE.is_match(a) && WHOLE.is_match(b))
}

#[test]
fn no_filter_sentence_must_leave_one_complete_group_request() {
    for task in [
        "No filter is needed. Run every parameter of test_ink.py::test_mix.",
        "复测 test_ink.py::test_mix 的全部参数。无需过滤。",
    ] {
        assert!(!pytest_filter(task));
    }
    for task in [
        "No filter is needed. Run every parameter of test_ink.py::test_mix. Only red.",
        "Run every parameter of test_ink.py::test_mix. No filter is needed for red.",
        "Run every parameter of test_ink.py::test_mix. No filter is needed?",
        "复测 test_ink.py::test_mix 的全部参数。无需过滤。排除红色。",
        "无需筛选。复测 test_ink.py::test_mix 的全部参数 -k blue",
    ] {
        assert!(pytest_filter(task));
    }
}

// Restrict this fast path to one ordinary parameter list with one explicit,
// unique string ID per input. Hooks, computed IDs and duplicate numbering
// cannot be inferred from a label. Never import or collect the project.
fn ids<'a>(decorated: Node<'a>, text: &str) -> Option<Node<'a>> {
    if decorated.kind() != "decorated_definition" || decorated.named_child_count() != 2 {
        return None;
    }
    let call = decorated.named_child(0)?.named_child(0)?;
    if call.kind() != "call"
        || text.get(call.child_by_field_name("function")?.byte_range())?
            != "pytest.mark.parametrize"
    {
        return None;
    }
    let args = call.child_by_field_name("arguments")?;
    let values = args.named_child(1)?;
    let kw = args.named_child(2)?;
    if args.named_child_count() != 3
        || args.named_child(0)?.kind() != "string"
        || !matches!(values.kind(), "list" | "tuple")
        || kw.kind() != "keyword_argument"
        || py_name(kw, text)? != "ids"
    {
        return None;
    }
    let labels = kw.child_by_field_name("value")?;
    if !matches!(labels.kind(), "list" | "tuple")
        || labels.named_child_count() != values.named_child_count()
    {
        return None;
    }
    let mut cursor = values.walk();
    if !values.named_children(&mut cursor).all(|n| {
        matches!(
            n.kind(),
            "integer" | "float" | "string" | "tuple" | "true" | "false" | "none"
        )
    }) {
        return None;
    }
    Some(labels)
}

fn literal_id<'a>(item: Node<'_>, text: &'a str) -> Option<&'a str> {
    let s = text
        .get(item.byte_range())
        .filter(|_| item.kind() == "string")?;
    s.strip_prefix('"')
        .and_then(|x| x.strip_suffix('"'))
        .or_else(|| s.strip_prefix('\'')?.strip_suffix('\''))
}

// A label by itself identifies a search hit, not the scope of a test run.
// Search folds spaces. Permit that only for withholding a file suggestion;
// never use normalized text to choose an input or to match a passing record.
// The best text match can be a later assertion mentioning the same label.
// Check declarations in that one test file, independent of the ranked line.
pub(in crate::focus) fn label_only(text: &str, task: &str) -> bool {
    if !text.contains("pytest.mark.parametrize") {
        return false;
    }
    let Some(tree) = ap_splice::ast::parse_source_tree(text, "py") else {
        return false;
    };
    let root = tree.root_node();
    let mut cursor = root.walk();
    for item in root.named_children(&mut cursor) {
        let Some(labels) = ids(item, text) else {
            continue;
        };
        let mut inner = labels.walk();
        for label in labels.named_children(&mut inner) {
            if literal_id(label, text)
                .is_some_and(|id| id.split_whitespace().eq(task.split_whitespace()))
            {
                return true;
            }
        }
    }
    false
}

#[test]
fn a_search_hit_in_a_label_does_not_specify_an_entire_file() {
    let text = r#"import pytest
@pytest.mark.parametrize('a', [3, 4],
    ids=['light  blue',
         'light blue'])
def test_tint(a):
    assert a, 'light blue'
"#;
    assert!(label_only(text, "light blue"));
    assert!(label_only(text, "light  blue"));
    for task in ["light", "test_tint", "run all light blue"] {
        assert!(!label_only(text, task));
    }
    let unrelated = text.replace(
        "ids=['light  blue',\n         'light blue']",
        "ids=['red', 'green']",
    );
    assert!(!label_only(&unrelated, "light blue"));
}

fn matching_id(labels: Node<'_>, text: &str, requested: &str) -> Option<()> {
    // Duplicates elsewhere may receive generated suffixes. Only the
    // requested verbatim label must occur exactly once in the source.
    let mut matches = 0;
    let mut cursor = labels.walk();
    for item in labels.named_children(&mut cursor) {
        let id = literal_id(item, text)?;
        if id.is_empty()
            || id.trim() != id
            || !id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-.+ ".contains(&b))
        {
            return None;
        }
        if id == requested {
            matches += 1;
        }
    }
    (matches == 1).then_some(())
}

pub(in crate::focus) fn parts(node: &str) -> Option<(&str, &str, &str)> {
    let (path, case) = node.split_once("::")?;
    let (method, label) = case.strip_suffix(']')?.split_once('[')?;
    Some((path, method, label))
}

pub(super) fn confirm(
    root: Node<'_>,
    text: &str,
    file: &str,
    line: usize,
    node: &str,
) -> Option<()> {
    let (path, method, label) = parts(node)?;
    if file != path
        || !matches!(
            python_tests_at(root, text, line, Some(method))?,
            PythonTests::PytestFunction
        )
    {
        return None;
    }
    let mut imported = false;
    let mut found = None;
    let mut cursor = root.walk();
    for item in root.named_children(&mut cursor) {
        let inner = definition(item);
        match inner.kind() {
            "import_statement" | "import_from_statement" => {
                let src = text.get(item.byte_range())?;
                if src == "import pytest" && !imported {
                    imported = true;
                } else if src.contains('*') || src.contains("pytest") || src.contains(method) {
                    return None;
                }
            }
            "function_definition" if py_name(inner, text)? == method && imported => {
                matching_id(ids(item, text)?, text, label)?;
                found = Some(());
            }
            "function_definition" | "class_definition" if py_name(inner, text)? != "pytest" => {}
            "comment" => {}
            _ => return None,
        }
    }
    found
}

#[test]
fn unrelated_duplicates_do_not_rename_a_unique_literal() {
    let src = r#"import pytest
@pytest.mark.parametrize("x", [1, 2, 3, 4], ids=["ink", "ink", "deep  blue", "deep blue"])
def test_color(x): assert x
"#;
    let tree = ap_splice::ast::parse_source_tree(src, "py").unwrap();
    for (label, ok) in [
        ("deep  blue", true),
        ("deep blue", true),
        ("ink", false),
        ("ink0", false),
        ("deep   blue", false),
    ] {
        let id = format!("test_dye.py::test_color[{label}]");
        let task = format!("请只复查 {id}。");
        assert!(matches!(request(&task), Request::Literal(v) if v == id));
        assert_eq!(
            confirm(tree.root_node(), src, "test_dye.py", 3, &id).is_some(),
            ok
        );
        assert!(matches!(
            request(&format!("{task}排除蓝色。")),
            Request::Limited
        ));
    }
}

#[test]
fn a_whole_parameter_request_can_still_have_an_exclusion() {
    for task in [
        "只运行 test_key 的全部参数。",
        "只跑 test_key 的所有参数。",
        "Run all parameters of test_key only.",
    ] {
        assert!(matches!(request(task), Request::General));
    }
    for task in [
        "只运行 test_key 的全部参数，排除参数 rim。",
        "只跑 test_key 的所有参数，但不含 rim。",
        "Run all parameters of test_key except rim.",
    ] {
        assert!(matches!(request(task), Request::Limited));
    }
}

#[test]
fn pytest_options_cannot_disappear_into_a_whole_function() {
    for prompt in [
        "pytest test_map.py::test_area -k large",
        "py -m pytest -m area test_map.py::test_area",
        "Run test_map.py::test_area with keyword large",
        "只运行 test_map.py::test_area 中匹配 large 的用例。",
        "pytest --lf test_map.py",
        "pytest -qklarge test_map.py",
        "pytest -m pytest test_map.py",
        "Run only yellow in test_map.py::test_area.",
    ] {
        assert!(pytest_filter(prompt), "{prompt}");
    }
    for prompt in [
        "python -m pytest test_map.py::test_area",
        "Run all cases of test_map.py::test_where_matching.",
        "请运行 test_map.py::test_area 的全部用例。",
        "tests/test_map.py::test_area",
        "Where is test_map.py::test_area defined?",
    ] {
        assert!(!pytest_filter(prompt), "{prompt}");
    }
}
