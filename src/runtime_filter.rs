//! Explicit opt-in for local data filters. No ambient hook, command or model changes.
use crate::mod_cmd::{is_valid_slug, parse_ap_mod_toml, CompiledTransform, ModKind};
use ap_sieve::ToolFilter;
use std::fs;
use std::path::PathBuf;

pub const BUILTIN: &str = "builtin:cargo-pytest-sieve";

pub fn load(name: &str) -> Result<ToolFilter, String> {
    let (slug, text) = if name == BUILTIN {
        (
            "cargo-pytest-sieve",
            include_str!("../mods/tools/cargo-pytest-sieve/ap-mod.toml").to_string(),
        )
    } else {
        if !is_valid_slug(name) {
            return Err("expected an installed tool Mod name or builtin:cargo-pytest-sieve".into());
        }
        let mut path = PathBuf::new();
        for part in [".ap", "mods", "tools", name, "ap-mod.toml"] {
            path.push(part);
            let meta = fs::symlink_metadata(&path).map_err(|e| {
                format!("cannot open {name} in .ap/mods/tools ({e}). Run ap mod install first.")
            })?;
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                if meta.file_attributes() & 0x400 != 0 {
                    return Err("Mod paths must not contain reparse points".into());
                }
            }
            if meta.file_type().is_symlink()
                || (part == "ap-mod.toml" && (!meta.is_file() || meta.len() > 128 * 1024))
            {
                return Err("expected a regular, local Mod manifest of at most 128 KiB".into());
            }
        }
        (
            name,
            fs::read_to_string(path).map_err(|e| format!("cannot read tool Mod: {e}"))?,
        )
    };
    let manifest = parse_ap_mod_toml(&text)?;
    if manifest.mod_meta.kind != ModKind::Tool
        || manifest.mod_meta.name != slug
        || !manifest.is_filter_or_sieve()
    {
        return Err(format!("expected a filter or sieve tool named {slug}"));
    }
    let compiled = CompiledTransform::compile(&manifest.transform)?;
    let mut preserve = manifest
        .tool
        .ok_or("missing tool section")?
        .preserve_signals;
    preserve.extend(manifest.verify.must_contain);
    Ok(ToolFilter {
        name: name.into(),
        preserve,
        apply: Box::new(move |input| compiled.apply(input)),
    })
}
