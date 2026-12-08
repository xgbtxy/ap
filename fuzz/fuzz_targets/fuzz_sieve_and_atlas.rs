#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() > 65_536 {
        return;
    }
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = ap_sieve::strip_ansi(text);

        let mut engine = ap_atlas::security_rules::SecurityRuleEngine::builtin_only();
        let _ = engine.load_rulepack_str(text);

        let builtin = ap_atlas::security_rules::SecurityRuleEngine::builtin_only();
        for (file, ext) in [
            ("src/fuzz.c", "c"),
            ("src/fuzz.rs", "rs"),
            ("src/fuzz.go", "go"),
            ("src/fuzz.ts", "ts"),
            ("src/fuzz.py", "py"),
        ] {
            let _ = ap_atlas::security_rules::scan_text_security_rules(
                file, ext, text, None, &builtin,
            );
        }
    }
});
