//! Follow a Python test supplied by a plain class to the TestCases that run it.
//! Only propagate through empty, single-base local classes. Stop when a
//! different binding or method might take the place of the selected one.
use super::{definition, py_name, Node, PythonTests};
use std::collections::HashSet;

pub(super) struct Target<'a> {
    classes: HashSet<&'a str>,
    methods: HashSet<&'a str>,
    standalone: bool,
    concrete: bool,
}

fn words(text: &str) -> impl Iterator<Item = &str> {
    text.split(|c: char| c != '_' && !c.is_alphanumeric())
}

impl<'a> Target<'a> {
    pub(super) fn new(node: Node<'_>, text: &'a str) -> Option<Self> {
        let name = py_name(node, text)?;
        let body = node.child_by_field_name("body")?;
        let mut cursor = body.walk();
        let mut methods = HashSet::new();
        for item in body.named_children(&mut cursor).map(definition) {
            if item.kind() == "function_definition" {
                let method = py_name(item, text)?;
                if method.starts_with("test") && !methods.insert(method) {
                    return None;
                }
            }
        }
        Some(Self {
            classes: HashSet::from([name]),
            methods,
            standalone: name.starts_with("Test") && !text[body.byte_range()].contains("__test__"),
            concrete: false,
        })
    }

    pub(super) fn knows(&self, name: &str) -> bool {
        self.classes.contains(name)
    }

    pub(super) fn observes_rebinding(&self, item: Node<'_>, text: &str) -> bool {
        match item.kind() {
            "comment" => false,
            "function_definition" | "class_definition" => {
                py_name(item, text).is_some_and(|name| self.knows(name))
            }
            _ => words(&text[item.byte_range()]).any(|name| self.knows(name)),
        }
    }

    pub(super) fn extend(&mut self, item: Node<'_>, text: &'a str, unittest: bool) -> Option<()> {
        if self.concrete {
            // One unshadowed consumer is enough. Other implementations
            // can be platform-specific or skipped by a class decorator.
            return Some(());
        }
        let node = definition(item);
        let body = node.child_by_field_name("body")?;
        if item != node || words(&text[body.byte_range()]).any(|word| self.methods.contains(word)) {
            return None;
        }
        if unittest {
            self.classes.insert(py_name(node, text)?);
            self.concrete = true;
        } else if node
            .child_by_field_name("superclasses")?
            .named_child_count()
            == 1
            && body.named_child_count() == 1
            && body.named_child(0)?.kind() == "pass_statement"
        {
            self.classes.insert(py_name(node, text)?);
        } else {
            return None;
        }
        Some(())
    }

    pub(super) fn suite(self) -> Option<PythonTests<'a>> {
        if self.concrete {
            Some(PythonTests::Unittest(None))
        } else {
            self.standalone.then_some(PythonTests::Pytest)
        }
    }
}
