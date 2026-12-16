//! Create a physical project root even if the Unix temporary base is an alias.
//! Resolve only the fixture parent. All paths under test retain their spelling.
pub fn tempdir() -> std::io::Result<tempfile::TempDir> {
    let base = std::env::temp_dir();
    #[cfg(unix)]
    let base = base.canonicalize()?;
    tempfile::tempdir_in(base)
}
