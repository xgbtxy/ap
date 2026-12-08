//! Post-quantum cryptography (PQC) CBOM discovery.
//!
//! Deterministic, comment/docstring/prose-string/test-aware crypto asset scanner across the
//! native AST languages (Rust, Python, TypeScript/JavaScript, Go, Java, C, C++, Solidity,
//! Vyper, Move). Every detection is anchored on a concrete API call, constructor, constant,
//! import path, or algorithm-identifier string passed to a crypto API, never on free prose.
//!
//! Findings are classified into four statuses:
//! - `broken` (MD5, SHA-1, DES, 3DES, RC4, ECB mode, RSA < 2048-bit)
//! - `quantum-vulnerable` (RSA, ECDSA, Ed25519, ECDH, X25519, DH, DSA, ElGamal, BLS12-381)
//! - `grover-safe` (AES-256-GCM, ChaCha20-Poly1305, SHA-2/SHA-3/Keccak/BLAKE3, HKDF, Argon2)
//! - `pqc-ready` (ML-KEM, ML-DSA, SLH-DSA, Falcon/FN-DSA, hybrid X25519MLKEM768)
//!
//! and exported as a CycloneDX 1.6 CBOM document.

use crate::security_rules::{is_security_test_or_generated_path, MAX_SCANNABLE_FILE_BYTES};
use regex::{Regex, RegexSet};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};
use tree_sitter::{Node, Parser, Tree};

pub const CBOM_SPEC_VERSION: &str = "1.6";
pub const CBOM_SCHEMA_URI: &str = "http://cyclonedx.org/schema/bom-1.6.schema.json";
pub const DEFAULT_CBOM_FILE: &str = "cbom.cdx.json";
pub const RULE_BROKEN: &str = "PQC-BROKEN-CRYPTO";
pub const RULE_QUANTUM_VULN: &str = "PQC-QUANTUM-VULN";
pub const RULE_GROVER_SAFE: &str = "PQC-GROVER-SAFE";
pub const RULE_READY: &str = "PQC-READY";

// ---------------------------------------------------------------------------
// Public data model (JSON contract shared with editor integrations)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PqcStatus {
    Broken,
    QuantumVulnerable,
    GroverSafe,
    PqcReady,
}

impl PqcStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Broken => "broken",
            Self::QuantumVulnerable => "quantum-vulnerable",
            Self::GroverSafe => "grover-safe",
            Self::PqcReady => "pqc-ready",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "broken" => Some(Self::Broken),
            "quantum-vulnerable" => Some(Self::QuantumVulnerable),
            "grover-safe" => Some(Self::GroverSafe),
            "pqc-ready" => Some(Self::PqcReady),
            _ => None,
        }
    }

    pub fn rule_id(self) -> &'static str {
        match self {
            Self::Broken => RULE_BROKEN,
            Self::QuantumVulnerable => RULE_QUANTUM_VULN,
            Self::GroverSafe => RULE_GROVER_SAFE,
            Self::PqcReady => RULE_READY,
        }
    }

    pub fn severity(self) -> &'static str {
        match self {
            Self::Broken => "high",
            Self::QuantumVulnerable => "medium",
            Self::GroverSafe | Self::PqcReady => "low",
        }
    }

    pub fn is_actionable(self) -> bool {
        matches!(self, Self::Broken | Self::QuantumVulnerable)
    }

    fn label(self) -> &'static str {
        match self {
            Self::Broken => "Broken/deprecated cryptography",
            Self::QuantumVulnerable => "Quantum-vulnerable (Shor) asymmetric cryptography",
            Self::GroverSafe => "Grover-safe symmetric/hash cryptography",
            Self::PqcReady => "Post-quantum (NIST FIPS 203/204/205) cryptography",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CbomFinding {
    pub rule_id: String,
    pub language: String,
    pub algorithm: String,
    pub primitive: String,
    pub status: String,
    pub nist_quantum_level: u8,
    pub severity: String,
    pub cwe: String,
    pub title: String,
    pub file: String,
    pub line: usize,
    pub snippet: String,
    pub message: String,
    pub remediation: String,
}

impl CbomFinding {
    /// `broken` and `quantum-vulnerable` findings are actionable (SARIF + `--fail-on`).
    pub fn is_actionable(&self) -> bool {
        PqcStatus::parse(&self.status).is_some_and(PqcStatus::is_actionable)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CbomSummary {
    /// Distinct cryptographic assets (one per algorithm / CycloneDX component).
    pub total_assets: usize,
    pub quantum_vulnerable: usize,
    pub broken_crypto: usize,
    pub pqc_ready: usize,
    pub grover_safe: usize,
    /// Share of assets that are `pqc-ready` or `grover-safe` (0-100, one decimal).
    pub readiness_score_pct: f64,
    /// `A` (>= 90) / `B` (>= 75) / `C` (>= 50) / `D` (>= 25) / `F`; capped at `D` when any
    /// broken crypto is present. Repos with zero crypto assets score `100.0` / `A`.
    pub readiness_grade: String,
    /// Raw source occurrences backing the assets above.
    pub total_occurrences: usize,
    /// Occurrences with `broken` or `quantum-vulnerable` status.
    pub actionable_occurrences: usize,
}

// ---------------------------------------------------------------------------
// Algorithm catalog
// ---------------------------------------------------------------------------

struct AlgoSpec {
    name: &'static str,
    primitive: &'static str,
    param: &'static str,
    status: PqcStatus,
    level: u8,
    cwe: &'static str,
    functions: &'static [&'static str],
    oid: &'static str,
    remediation: &'static str,
}

const F_HASH: &[&str] = &["digest"];
const F_CIPHER: &[&str] = &["encrypt", "decrypt"];
const F_AE: &[&str] = &["encrypt", "decrypt", "tag"];
const F_PKE: &[&str] = &["keygen", "encrypt", "decrypt", "sign", "verify"];
const F_SIG: &[&str] = &["keygen", "sign", "verify"];
const F_KA: &[&str] = &["keygen", "keyderive"];
const F_KEM: &[&str] = &["keygen", "encapsulate", "decapsulate"];
const F_KDF: &[&str] = &["keyderive"];

const REM_HASH: &str =
    "Replace with SHA-256/SHA-384, SHA-3, or BLAKE3 (use HMAC-SHA-256 for integrity tags).";
const REM_CIPHER: &str =
    "Replace with an AEAD cipher such as AES-256-GCM or ChaCha20-Poly1305 with unique nonces.";
const REM_ECB: &str =
    "Use an authenticated mode (AES-256-GCM) with unique nonces instead of ECB, which leaks plaintext structure.";
const REM_RSA_WEAK: &str = "Raise RSA modulus to >= 3072 bits now and plan migration to ML-KEM-768 (FIPS 203) / ML-DSA-65 (FIPS 204).";
const REM_KEM: &str = "Migrate key establishment to ML-KEM-768 (FIPS 203), using hybrid X25519MLKEM768 during the transition.";
const REM_SIG: &str = "Migrate signatures to ML-DSA-65 (FIPS 204) or SLH-DSA (FIPS 205); keep crypto-agile key/algorithm identifiers.";
const REM_PKE: &str = "Migrate RSA encryption/key transport to ML-KEM-768 (FIPS 203) and RSA signatures to ML-DSA-65 (FIPS 204).";
const REM_OK: &str = "No action required; keep key sizes >= 256-bit and track NIST PQC guidance.";
const REM_PQC: &str = "No action required; keep FIPS 203/204/205 parameter sets current and monitor implementation advisories.";

const ALGOS: &[AlgoSpec] = &[
    // --- broken ---
    AlgoSpec {
        name: "MD5",
        primitive: "hash",
        param: "128",
        status: PqcStatus::Broken,
        level: 0,
        cwe: "CWE-328",
        functions: F_HASH,
        oid: "1.2.840.113549.2.5",
        remediation: REM_HASH,
    },
    AlgoSpec {
        name: "SHA-1",
        primitive: "hash",
        param: "160",
        status: PqcStatus::Broken,
        level: 0,
        cwe: "CWE-328",
        functions: F_HASH,
        oid: "1.3.14.3.2.26",
        remediation: REM_HASH,
    },
    AlgoSpec {
        name: "DES",
        primitive: "block-cipher",
        param: "56",
        status: PqcStatus::Broken,
        level: 0,
        cwe: "CWE-327",
        functions: F_CIPHER,
        oid: "1.3.14.3.2.7",
        remediation: REM_CIPHER,
    },
    AlgoSpec {
        name: "3DES",
        primitive: "block-cipher",
        param: "168",
        status: PqcStatus::Broken,
        level: 0,
        cwe: "CWE-327",
        functions: F_CIPHER,
        oid: "1.2.840.113549.3.7",
        remediation: REM_CIPHER,
    },
    AlgoSpec {
        name: "RC4",
        primitive: "stream-cipher",
        param: "",
        status: PqcStatus::Broken,
        level: 0,
        cwe: "CWE-327",
        functions: F_CIPHER,
        oid: "1.2.840.113549.3.4",
        remediation: REM_CIPHER,
    },
    AlgoSpec {
        name: "AES-ECB",
        primitive: "block-cipher",
        param: "",
        status: PqcStatus::Broken,
        level: 0,
        cwe: "CWE-327",
        functions: F_CIPHER,
        oid: "",
        remediation: REM_ECB,
    },
    AlgoSpec {
        name: "RSA-WEAK",
        primitive: "pke",
        param: "",
        status: PqcStatus::Broken,
        level: 0,
        cwe: "CWE-327",
        functions: F_PKE,
        oid: "1.2.840.113549.1.1.1",
        remediation: REM_RSA_WEAK,
    },
    // --- quantum-vulnerable (Shor) ---
    AlgoSpec {
        name: "RSA",
        primitive: "pke",
        param: "",
        status: PqcStatus::QuantumVulnerable,
        level: 0,
        cwe: "CWE-327",
        functions: F_PKE,
        oid: "1.2.840.113549.1.1.1",
        remediation: REM_PKE,
    },
    AlgoSpec {
        name: "ECDSA",
        primitive: "signature",
        param: "",
        status: PqcStatus::QuantumVulnerable,
        level: 0,
        cwe: "CWE-327",
        functions: F_SIG,
        oid: "1.2.840.10045.2.1",
        remediation: REM_SIG,
    },
    AlgoSpec {
        name: "Ed25519",
        primitive: "signature",
        param: "255",
        status: PqcStatus::QuantumVulnerable,
        level: 0,
        cwe: "CWE-327",
        functions: F_SIG,
        oid: "1.3.101.112",
        remediation: REM_SIG,
    },
    AlgoSpec {
        name: "ECDH",
        primitive: "key-agree",
        param: "",
        status: PqcStatus::QuantumVulnerable,
        level: 0,
        cwe: "CWE-327",
        functions: F_KA,
        oid: "1.3.132.1.12",
        remediation: REM_KEM,
    },
    AlgoSpec {
        name: "X25519",
        primitive: "key-agree",
        param: "255",
        status: PqcStatus::QuantumVulnerable,
        level: 0,
        cwe: "CWE-327",
        functions: F_KA,
        oid: "1.3.101.110",
        remediation: REM_KEM,
    },
    AlgoSpec {
        name: "DH",
        primitive: "key-agree",
        param: "",
        status: PqcStatus::QuantumVulnerable,
        level: 0,
        cwe: "CWE-327",
        functions: F_KA,
        oid: "1.2.840.113549.1.3.1",
        remediation: REM_KEM,
    },
    AlgoSpec {
        name: "DSA",
        primitive: "signature",
        param: "",
        status: PqcStatus::QuantumVulnerable,
        level: 0,
        cwe: "CWE-327",
        functions: F_SIG,
        oid: "1.2.840.10040.4.1",
        remediation: REM_SIG,
    },
    AlgoSpec {
        name: "ElGamal",
        primitive: "pke",
        param: "",
        status: PqcStatus::QuantumVulnerable,
        level: 0,
        cwe: "CWE-327",
        functions: F_PKE,
        oid: "",
        remediation: REM_PKE,
    },
    AlgoSpec {
        name: "BLS12-381",
        primitive: "signature",
        param: "381",
        status: PqcStatus::QuantumVulnerable,
        level: 0,
        cwe: "CWE-327",
        functions: F_SIG,
        oid: "",
        remediation: REM_SIG,
    },
    // --- grover-safe (conservative NIST category floor) ---
    AlgoSpec {
        name: "AES-256-GCM",
        primitive: "ae",
        param: "256",
        status: PqcStatus::GroverSafe,
        level: 3,
        cwe: "",
        functions: F_AE,
        oid: "2.16.840.1.101.3.4.1.46",
        remediation: REM_OK,
    },
    AlgoSpec {
        name: "ChaCha20-Poly1305",
        primitive: "ae",
        param: "256",
        status: PqcStatus::GroverSafe,
        level: 3,
        cwe: "",
        functions: F_AE,
        oid: "1.2.840.113549.1.9.16.3.18",
        remediation: REM_OK,
    },
    AlgoSpec {
        name: "SHA-256",
        primitive: "hash",
        param: "256",
        status: PqcStatus::GroverSafe,
        level: 1,
        cwe: "",
        functions: F_HASH,
        oid: "2.16.840.1.101.3.4.2.1",
        remediation: REM_OK,
    },
    AlgoSpec {
        name: "SHA-384",
        primitive: "hash",
        param: "384",
        status: PqcStatus::GroverSafe,
        level: 3,
        cwe: "",
        functions: F_HASH,
        oid: "2.16.840.1.101.3.4.2.2",
        remediation: REM_OK,
    },
    AlgoSpec {
        name: "SHA-512",
        primitive: "hash",
        param: "512",
        status: PqcStatus::GroverSafe,
        level: 3,
        cwe: "",
        functions: F_HASH,
        oid: "2.16.840.1.101.3.4.2.3",
        remediation: REM_OK,
    },
    AlgoSpec {
        name: "SHA3-256",
        primitive: "hash",
        param: "256",
        status: PqcStatus::GroverSafe,
        level: 1,
        cwe: "",
        functions: F_HASH,
        oid: "2.16.840.1.101.3.4.2.8",
        remediation: REM_OK,
    },
    AlgoSpec {
        name: "SHA3-384",
        primitive: "hash",
        param: "384",
        status: PqcStatus::GroverSafe,
        level: 3,
        cwe: "",
        functions: F_HASH,
        oid: "2.16.840.1.101.3.4.2.9",
        remediation: REM_OK,
    },
    AlgoSpec {
        name: "SHA3-512",
        primitive: "hash",
        param: "512",
        status: PqcStatus::GroverSafe,
        level: 3,
        cwe: "",
        functions: F_HASH,
        oid: "2.16.840.1.101.3.4.2.10",
        remediation: REM_OK,
    },
    AlgoSpec {
        name: "Keccak-256",
        primitive: "hash",
        param: "256",
        status: PqcStatus::GroverSafe,
        level: 1,
        cwe: "",
        functions: F_HASH,
        oid: "",
        remediation: REM_OK,
    },
    AlgoSpec {
        name: "BLAKE3",
        primitive: "hash",
        param: "256",
        status: PqcStatus::GroverSafe,
        level: 1,
        cwe: "",
        functions: F_HASH,
        oid: "",
        remediation: REM_OK,
    },
    AlgoSpec {
        name: "HKDF",
        primitive: "kdf",
        param: "",
        status: PqcStatus::GroverSafe,
        level: 1,
        cwe: "",
        functions: F_KDF,
        oid: "1.2.840.113549.1.9.16.3.28",
        remediation: REM_OK,
    },
    AlgoSpec {
        name: "Argon2",
        primitive: "kdf",
        param: "",
        status: PqcStatus::GroverSafe,
        level: 1,
        cwe: "",
        functions: F_KDF,
        oid: "",
        remediation: REM_OK,
    },
    // --- pqc-ready ---
    AlgoSpec {
        name: "ML-KEM-512",
        primitive: "kem",
        param: "512",
        status: PqcStatus::PqcReady,
        level: 1,
        cwe: "",
        functions: F_KEM,
        oid: "2.16.840.1.101.3.4.4.1",
        remediation: REM_PQC,
    },
    AlgoSpec {
        name: "ML-KEM-768",
        primitive: "kem",
        param: "768",
        status: PqcStatus::PqcReady,
        level: 3,
        cwe: "",
        functions: F_KEM,
        oid: "2.16.840.1.101.3.4.4.2",
        remediation: REM_PQC,
    },
    AlgoSpec {
        name: "ML-KEM-1024",
        primitive: "kem",
        param: "1024",
        status: PqcStatus::PqcReady,
        level: 5,
        cwe: "",
        functions: F_KEM,
        oid: "2.16.840.1.101.3.4.4.3",
        remediation: REM_PQC,
    },
    AlgoSpec {
        name: "ML-KEM",
        primitive: "kem",
        param: "",
        status: PqcStatus::PqcReady,
        level: 1,
        cwe: "",
        functions: F_KEM,
        oid: "",
        remediation: REM_PQC,
    },
    AlgoSpec {
        name: "ML-DSA-44",
        primitive: "signature",
        param: "44",
        status: PqcStatus::PqcReady,
        level: 2,
        cwe: "",
        functions: F_SIG,
        oid: "2.16.840.1.101.3.4.3.17",
        remediation: REM_PQC,
    },
    AlgoSpec {
        name: "ML-DSA-65",
        primitive: "signature",
        param: "65",
        status: PqcStatus::PqcReady,
        level: 3,
        cwe: "",
        functions: F_SIG,
        oid: "2.16.840.1.101.3.4.3.18",
        remediation: REM_PQC,
    },
    AlgoSpec {
        name: "ML-DSA-87",
        primitive: "signature",
        param: "87",
        status: PqcStatus::PqcReady,
        level: 5,
        cwe: "",
        functions: F_SIG,
        oid: "2.16.840.1.101.3.4.3.19",
        remediation: REM_PQC,
    },
    AlgoSpec {
        name: "ML-DSA",
        primitive: "signature",
        param: "",
        status: PqcStatus::PqcReady,
        level: 2,
        cwe: "",
        functions: F_SIG,
        oid: "",
        remediation: REM_PQC,
    },
    AlgoSpec {
        name: "SLH-DSA",
        primitive: "signature",
        param: "",
        status: PqcStatus::PqcReady,
        level: 1,
        cwe: "",
        functions: F_SIG,
        oid: "",
        remediation: REM_PQC,
    },
    AlgoSpec {
        name: "Falcon-512",
        primitive: "signature",
        param: "512",
        status: PqcStatus::PqcReady,
        level: 1,
        cwe: "",
        functions: F_SIG,
        oid: "",
        remediation: REM_PQC,
    },
    AlgoSpec {
        name: "Falcon-1024",
        primitive: "signature",
        param: "1024",
        status: PqcStatus::PqcReady,
        level: 5,
        cwe: "",
        functions: F_SIG,
        oid: "",
        remediation: REM_PQC,
    },
    AlgoSpec {
        name: "FN-DSA",
        primitive: "signature",
        param: "",
        status: PqcStatus::PqcReady,
        level: 1,
        cwe: "",
        functions: F_SIG,
        oid: "",
        remediation: REM_PQC,
    },
    AlgoSpec {
        name: "X25519MLKEM768",
        primitive: "kem",
        param: "768",
        status: PqcStatus::PqcReady,
        level: 3,
        cwe: "",
        functions: F_KEM,
        oid: "",
        remediation: REM_PQC,
    },
];

fn algo_spec(name: &str) -> Option<&'static AlgoSpec> {
    ALGOS.iter().find(|a| a.name == name)
}

/// Resolve the catalog entry backing a finding (handles `RSA-<bits>` weak-RSA display names).
fn spec_for_algorithm(display: &str) -> Option<&'static AlgoSpec> {
    algo_spec(display).or_else(|| {
        display
            .strip_prefix("RSA-")
            .filter(|bits| !bits.is_empty() && bits.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|_| algo_spec("RSA-WEAK"))
    })
}

// ---------------------------------------------------------------------------
// Token normalization (algorithm identifiers passed to crypto APIs)
// ---------------------------------------------------------------------------

fn leading_digits(s: &str) -> &str {
    let end = s.bytes().take_while(u8::is_ascii_digit).count();
    &s[..end]
}

fn compact_key(raw: &str) -> Option<&'static str> {
    let mut c: String = raw
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .collect::<String>()
        .to_ascii_lowercase();
    for suf in [
        "basicagreement",
        "bytesgenerator",
        "agreement",
        "digest",
        "engine",
        "signer",
    ] {
        if c.len() > suf.len() && c.ends_with(suf) {
            c.truncate(c.len() - suf.len());
            break;
        }
    }
    let s = c.as_str();
    if s.is_empty() {
        return None;
    }
    if s.starts_with("x25519mlkem768") || s.starts_with("x25519kyber768") {
        return Some("X25519MLKEM768");
    }
    if let Some(rest) = s.strip_prefix("mlkem").or_else(|| s.strip_prefix("kyber")) {
        return Some(match leading_digits(rest) {
            "512" => "ML-KEM-512",
            "768" => "ML-KEM-768",
            "1024" => "ML-KEM-1024",
            _ => "ML-KEM",
        });
    }
    if let Some(rest) = s.strip_prefix("mldsa") {
        return Some(match leading_digits(rest) {
            "44" => "ML-DSA-44",
            "65" => "ML-DSA-65",
            "87" => "ML-DSA-87",
            _ => "ML-DSA",
        });
    }
    if let Some(rest) = s.strip_prefix("dilithium") {
        return Some(match leading_digits(rest) {
            "2" => "ML-DSA-44",
            "3" => "ML-DSA-65",
            "5" => "ML-DSA-87",
            _ => "ML-DSA",
        });
    }
    if s.starts_with("slhdsa") || s.starts_with("sphincs") {
        return Some("SLH-DSA");
    }
    if let Some(rest) = s.strip_prefix("falcon").or_else(|| s.strip_prefix("fndsa")) {
        return Some(match leading_digits(rest) {
            "512" => "Falcon-512",
            "1024" => "Falcon-1024",
            _ => "FN-DSA",
        });
    }
    let key = match s {
        "md5" => "MD5",
        "sha1" | "sha" => "SHA-1",
        "sha256" | "sha2256" => "SHA-256",
        "sha384" | "sha2384" => "SHA-384",
        "sha512" | "sha2512" => "SHA-512",
        "sha3256" => "SHA3-256",
        "sha3384" => "SHA3-384",
        "sha3512" => "SHA3-512",
        "keccak256" => "Keccak-256",
        "blake3" => "BLAKE3",
        "aes256gcm" => "AES-256-GCM",
        "chacha20poly1305" | "xchacha20poly1305" => "ChaCha20-Poly1305",
        "ec" | "ecdsa" | "secp256k1" | "secp256r1" | "prime256v1" | "p256" | "p384" | "p521"
        | "nistp256" | "nistp384" | "nistp521" => "ECDSA",
        "ed25519" | "eddsa" => "Ed25519",
        "x25519" | "xdh" | "curve25519" => "X25519",
        "dh" | "dhx" | "diffiehellman" => "DH",
        "dsa" => "DSA",
        "elgamal" => "ElGamal",
        _ => "",
    };
    if !key.is_empty() {
        return Some(key);
    }
    if s.starts_with("desede")
        || s.starts_with("tripledes")
        || s.starts_with("3des")
        || s.starts_with("tdes")
        || s == "des3"
    {
        return Some("3DES");
    }
    if s.starts_with("des") {
        return Some("DES");
    }
    if s.starts_with("rc4") || s == "arc4" || s == "arcfour" {
        return Some("RC4");
    }
    if s.starts_with("aes") && s.ends_with("ecb") {
        return Some("AES-ECB");
    }
    if s.starts_with("ecdsa") {
        return Some("ECDSA");
    }
    if s.starts_with("ecdh") {
        return Some("ECDH");
    }
    if s.starts_with("ffdhe") {
        return Some("DH");
    }
    if s.starts_with("rsa") {
        return Some("RSA");
    }
    if s.starts_with("hkdf") {
        return Some("HKDF");
    }
    if s.starts_with("argon2") {
        return Some("Argon2");
    }
    None
}

fn push_unique(out: &mut Vec<&'static str>, k: &'static str) {
    if !out.contains(&k) {
        out.push(k);
    }
}

/// Normalize an algorithm identifier (`"sha256"`, `"des-ede3-cbc"`, `"SHA256withRSA"`,
/// `"X25519MLKEM768:X25519"`, `"ML-KEM-768"`, ...) to catalog keys.
fn algo_keys_from_token(tok: &str) -> Vec<&'static str> {
    let mut out = Vec::new();
    for part in tok.split([':', ',']) {
        let low = part.trim().to_ascii_lowercase();
        if low.is_empty() {
            continue;
        }
        if let Some(idx) = low.find("with") {
            let (h, a) = (&low[..idx], &low[idx + 4..]);
            if !h.is_empty() && !a.is_empty() {
                for k in [compact_key(h), compact_key(a)].into_iter().flatten() {
                    push_unique(&mut out, k);
                }
                continue;
            }
        }
        if let Some(k) = compact_key(&low) {
            push_unique(&mut out, k);
        }
    }
    out
}

/// Java JCA `Cipher.getInstance("ALG/MODE/PADDING")` transformation normalization.
/// Note: a bare `"AES"` transformation defaults to `AES/ECB/PKCS5Padding` in the JDK.
fn java_cipher_keys(transformation: &str) -> Vec<&'static str> {
    let parts: Vec<String> = transformation
        .split('/')
        .map(|p| p.trim().to_ascii_lowercase())
        .collect();
    let alg = parts.first().map(String::as_str).unwrap_or("");
    let alg_c: String = alg.chars().filter(char::is_ascii_alphanumeric).collect();
    let mode = parts.get(1).map(String::as_str);
    if alg_c.starts_with("aes") {
        return match mode {
            None if alg_c == "aes" => vec!["AES-ECB"],
            Some("ecb") => vec!["AES-ECB"],
            Some("gcm") if alg_c == "aes256" => vec!["AES-256-GCM"],
            _ => Vec::new(),
        };
    }
    compact_key(alg).into_iter().collect()
}

// ---------------------------------------------------------------------------
// Source views (comment / string / test masking shared with MCP guardrails)
// ---------------------------------------------------------------------------

/// Byte-aligned views of a source file (all views keep identical line/byte layout).
pub(crate) struct SourceViews {
    /// Comments, ALL string literals, and (Rust) `#[cfg(test)]`/`#[test]` items blanked.
    pub code: Vec<String>,
    /// Comments, prose strings (any literal containing whitespace), and tests blanked.
    /// Algorithm-identifier literals such as `"sha256"` or `"crypto/md5"` survive.
    pub lit: Vec<String>,
    /// Only comments and tests blanked (all string literals intact).
    pub nocomment: Vec<String>,
}

#[derive(Default)]
struct MaskRanges {
    comments: Vec<(usize, usize)>,
    strings: Vec<(usize, usize, bool)>,
    tests: Vec<(usize, usize)>,
}

/// Canonical language family + display language for CBOM-capable file extensions.
pub fn cbom_lang_for_ext(ext: &str) -> Option<(&'static str, &'static str)> {
    match ext {
        "rs" => Some(("rust", "rust")),
        "py" | "pyi" => Some(("py", "python")),
        "ts" | "tsx" | "mts" | "cts" => Some(("ts", "typescript")),
        "js" | "jsx" | "mjs" | "cjs" => Some(("ts", "javascript")),
        "go" => Some(("go", "go")),
        "java" => Some(("java", "java")),
        "c" | "h" => Some(("c", "c")),
        "cc" | "cpp" | "cxx" | "hpp" | "hh" | "hxx" | "ipp" | "tpp" => Some(("c", "cpp")),
        "sol" => Some(("sol", "solidity")),
        "vy" | "vyi" => Some(("vy", "vyper")),
        "move" => Some(("move", "move")),
        _ => None,
    }
}

fn ts_language_for_ext(ext: &str) -> Option<tree_sitter::Language> {
    Some(match ext {
        "rs" => tree_sitter_rust::LANGUAGE.into(),
        "py" | "pyi" => tree_sitter_python::LANGUAGE.into(),
        "go" => tree_sitter_go::LANGUAGE.into(),
        "ts" | "mts" | "cts" => tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
        "tsx" => tree_sitter_typescript::LANGUAGE_TSX.into(),
        "js" | "jsx" | "mjs" | "cjs" => tree_sitter_javascript::LANGUAGE.into(),
        "c" | "h" => tree_sitter_c::LANGUAGE.into(),
        "cc" | "cpp" | "cxx" | "hpp" | "hh" | "hxx" | "ipp" | "tpp" => {
            tree_sitter_cpp::LANGUAGE.into()
        }
        "sol" => tree_sitter_solidity::LANGUAGE.into(),
        _ => return None,
    })
}

/// Parse `source` with the tree-sitter grammar matching `ext` (if any).
pub(crate) fn parse_source(source: &str, ext: &str) -> Option<Tree> {
    let lang = ts_language_for_ext(ext)?;
    let mut parser = Parser::new();
    parser.set_language(&lang).ok()?;
    parser.parse(source, None)
}

fn is_string_kind(kind: &str) -> bool {
    matches!(
        kind,
        "string"
            | "string_literal"
            | "raw_string_literal"
            | "interpreted_string_literal"
            | "template_string"
            | "hex_string_literal"
            | "unicode_string_literal"
            | "regex"
    )
}

fn rust_test_attr_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^#\s*\[\s*(?:cfg\s*\(\s*(?:all\s*\(\s*)?test\b|(?:\w+::)*test\s*[\]\(])")
            .expect("static regex")
    })
}

fn collect_tree_ranges(tree: &Tree, src: &[u8], rust: bool) -> MaskRanges {
    let mut out = MaskRanges::default();
    let mut stack: Vec<Node> = vec![tree.root_node()];
    while let Some(node) = stack.pop() {
        let kind = node.kind();
        let (s, e) = (node.start_byte(), node.end_byte().min(src.len()));
        if kind.contains("comment") {
            out.comments.push((s, e));
            continue;
        }
        if is_string_kind(kind) {
            let prose = src
                .get(s..e)
                .is_some_and(|b| b.iter().any(u8::is_ascii_whitespace));
            out.strings.push((s, e, prose));
            continue;
        }
        if rust && kind == "attribute_item" {
            let txt = src
                .get(s..e)
                .map(String::from_utf8_lossy)
                .unwrap_or_default();
            if rust_test_attr_re().is_match(&txt) {
                let mut sib = node.next_named_sibling();
                while let Some(n) = sib {
                    if n.kind() == "attribute_item" || n.kind().contains("comment") {
                        sib = n.next_named_sibling();
                    } else {
                        break;
                    }
                }
                if let Some(n) = sib {
                    out.tests
                        .push((n.start_byte(), n.end_byte().min(src.len())));
                }
            }
        }
        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            stack.push(child);
        }
    }
    out
}

/// Lexical fallback for languages without a bundled grammar (Java, Vyper, Move).
fn collect_lexical_ranges(source: &str, fam: &str) -> MaskRanges {
    let b = source.as_bytes();
    let n = b.len();
    let hash_comments = fam == "vy";
    let triple_ok = matches!(fam, "vy" | "java");
    let single_quote_strings = fam != "move";
    let mut out = MaskRanges::default();
    let mut i = 0usize;
    while i < n {
        let c = b[i];
        let nxt = b.get(i + 1).copied().unwrap_or(0);
        if !hash_comments && c == b'/' && nxt == b'/' {
            let s = i;
            while i < n && b[i] != b'\n' {
                i += 1;
            }
            out.comments.push((s, i));
            continue;
        }
        if !hash_comments && c == b'/' && nxt == b'*' {
            let s = i;
            i += 2;
            while i < n && !(b[i] == b'*' && b.get(i + 1) == Some(&b'/')) {
                i += 1;
            }
            i = (i + 2).min(n);
            out.comments.push((s, i));
            continue;
        }
        if hash_comments && c == b'#' {
            let s = i;
            while i < n && b[i] != b'\n' {
                i += 1;
            }
            out.comments.push((s, i));
            continue;
        }
        if c == b'"' || (c == b'\'' && single_quote_strings) {
            let s = i;
            if triple_ok && b.get(i + 1) == Some(&c) && b.get(i + 2) == Some(&c) {
                i += 3;
                while i < n && !(b[i] == c && b.get(i + 1) == Some(&c) && b.get(i + 2) == Some(&c))
                {
                    if b[i] == b'\\' {
                        i += 1;
                    }
                    i += 1;
                }
                i = (i + 3).min(n);
            } else {
                i += 1;
                while i < n && b[i] != c && b[i] != b'\n' {
                    if b[i] == b'\\' {
                        i += 1;
                    }
                    i += 1;
                }
                if i < n && b[i] == c {
                    i += 1;
                }
            }
            let e = i.min(n);
            let prose = b[s..e].iter().any(u8::is_ascii_whitespace);
            out.strings.push((s, e, prose));
            continue;
        }
        i += 1;
    }
    out
}

fn mask_to_lines(source: &str, ranges: &[(usize, usize)]) -> Vec<String> {
    let mut bytes = source.as_bytes().to_vec();
    let n = bytes.len();
    for &(s, e) in ranges {
        let (lo, hi) = (s.min(n), e.min(n));
        if lo >= hi {
            continue;
        }
        for b in &mut bytes[lo..hi] {
            if *b != b'\n' && *b != b'\r' {
                *b = b' ';
            }
        }
    }
    String::from_utf8_lossy(&bytes)
        .split('\n')
        .map(|l| l.trim_end_matches('\r').to_string())
        .collect()
}

fn views_from_ranges(source: &str, r: &MaskRanges) -> SourceViews {
    let mut base: Vec<(usize, usize)> = r.comments.clone();
    base.extend_from_slice(&r.tests);
    let mut code = base.clone();
    let mut lit = base.clone();
    for &(s, e, prose) in &r.strings {
        code.push((s, e));
        if prose {
            lit.push((s, e));
        }
    }
    SourceViews {
        code: mask_to_lines(source, &code),
        lit: mask_to_lines(source, &lit),
        nocomment: mask_to_lines(source, &base),
    }
}

/// Build masked views (and the parse tree when a grammar is available).
pub(crate) fn build_views_and_tree(
    source: &str,
    ext: &str,
    fam: &str,
) -> (SourceViews, Option<Tree>) {
    match parse_source(source, ext) {
        Some(tree) => {
            let ranges = collect_tree_ranges(&tree, source.as_bytes(), fam == "rust");
            (views_from_ranges(source, &ranges), Some(tree))
        }
        None => {
            let ranges = collect_lexical_ranges(source, fam);
            (views_from_ranges(source, &ranges), None)
        }
    }
}

// ---------------------------------------------------------------------------
// Detection rules
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum View {
    Code,
    Lit,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Norm {
    Fixed(&'static str),
    Token,
    JavaCipher,
}

const FLAG_KEYGEN: u8 = 1;
const FLAG_WEAK_ONLY: u8 = 2;

struct RuleSpec {
    fams: &'static [&'static str],
    view: View,
    re: &'static str,
    norm: Norm,
    gate: Option<&'static str>,
    flags: u8,
}

const ALL: &[&str] = &["rust", "py", "ts", "go", "java", "c", "sol", "vy", "move"];
const PY: &[&str] = &["py"];
const TS: &[&str] = &["ts"];
const GO: &[&str] = &["go"];
const JAVA: &[&str] = &["java"];
const C: &[&str] = &["c"];
const RUST: &[&str] = &["rust"];
const SOL_VY: &[&str] = &["sol", "vy"];
const SOL: &[&str] = &["sol"];
const MOVE: &[&str] = &["move"];

const fn r(fams: &'static [&'static str], view: View, re: &'static str, norm: Norm) -> RuleSpec {
    RuleSpec {
        fams,
        view,
        re,
        norm,
        gate: None,
        flags: 0,
    }
}

const fn rg(
    fams: &'static [&'static str],
    view: View,
    re: &'static str,
    norm: Norm,
    gate: &'static str,
) -> RuleSpec {
    RuleSpec {
        fams,
        view,
        re,
        norm,
        gate: Some(gate),
        flags: 0,
    }
}

const fn rf(
    fams: &'static [&'static str],
    view: View,
    re: &'static str,
    norm: Norm,
    flags: u8,
) -> RuleSpec {
    RuleSpec {
        fams,
        view,
        re,
        norm,
        gate: None,
        flags,
    }
}

use Norm::{Fixed, JavaCipher, Token};
use View::{Code, Lit};

const RULES: &[RuleSpec] = &[
    // ---- cross-language PQC / hybrid identifiers (code only) ----
    r(
        ALL,
        Code,
        r"\b(X25519MLKEM768|X25519Kyber768Draft00|x25519_mlkem768|X25519_MLKEM_768)\b",
        Token,
    ),
    r(
        ALL,
        Code,
        r"\b((?:ML_?KEM|MlKem|ml_?kem|Kyber|kyber|KYBER)_?(?:512|768|1024))\b",
        Token,
    ),
    r(
        ALL,
        Code,
        r"\b((?:ML_?DSA|MlDsa|ml_?dsa)_?(?:44|65|87)|(?:Dilithium|dilithium|DILITHIUM)_?[235])\b",
        Token,
    ),
    r(
        ALL,
        Code,
        r"\b(?:SLH_?DSA|SlhDsa|slh_?dsa|SPHINCS|SphincsPlus|sphincs)\w*",
        Fixed("SLH-DSA"),
    ),
    r(
        ALL,
        Code,
        r"\b((?:Falcon|falcon|FALCON)_?(?:512|1024)|(?:FnDsa|fn_dsa|FN_DSA)(?:_?(?:512|1024))?)\b",
        Token,
    ),
    // ---- Python ----
    r(
        PY,
        Code,
        r"\bhashlib\.(md5|sha1|sha256|sha384|sha512|sha3_256|sha3_384|sha3_512)\s*\(",
        Token,
    ),
    r(PY, Lit, r#"\bhashlib\.new\s*\(\s*['"]([\w-]+)['"]"#, Token),
    r(
        PY,
        Code,
        r"\b(MD5|SHA1|SHA256|SHA384|SHA512|SHA3_256|SHA3_384|SHA3_512|DES3|DES|ARC4)\.new\s*\(",
        Token,
    ),
    r(
        PY,
        Code,
        r"\b(?:AES\.MODE_ECB|modes\.ECB\s*\()",
        Fixed("AES-ECB"),
    ),
    r(PY, Code, r"\balgorithms\.(TripleDES|ARC4)\s*\(", Token),
    r(
        PY,
        Code,
        r"\bhashes\.(MD5|SHA1|SHA256|SHA384|SHA512|SHA3_256|SHA3_384|SHA3_512)\s*\(",
        Token,
    ),
    rf(
        PY,
        Code,
        r"\brsa\.generate_private_key\s*\(",
        Fixed("RSA"),
        FLAG_KEYGEN,
    ),
    rf(
        PY,
        Code,
        r"\bRSA\.generate\s*\(\s*(?P<bits>\d+)?",
        Fixed("RSA"),
        FLAG_KEYGEN,
    ),
    r(
        PY,
        Code,
        r"\b(?:padding\.(?:PKCS1v15|OAEP|PSS)|PKCS1_OAEP\.new|PKCS1_v1_5\.new|pkcs1_15\.new|RSA\.import_key|RSA\.construct)\s*\(",
        Fixed("RSA"),
    ),
    r(
        PY,
        Code,
        r"\b(?:ec\.generate_private_key|ec\.ECDSA|ECC\.generate|SigningKey\.generate\s*\(\s*curve\s*=)",
        Fixed("ECDSA"),
    ),
    r(PY, Code, r"\bec\.ECDH\s*\(", Fixed("ECDH")),
    r(
        PY,
        Code,
        r"\b(?:Ed25519PrivateKey\.(?:generate|from_private_bytes)\s*\(|nacl\.signing\.SigningKey\b)",
        Fixed("Ed25519"),
    ),
    r(
        PY,
        Code,
        r"\b(?:X25519PrivateKey\.(?:generate|from_private_bytes)\s*\(|nacl\.public\.(?:PrivateKey|Box)\b)",
        Fixed("X25519"),
    ),
    r(PY, Code, r"\bdh\.generate_parameters\s*\(", Fixed("DH")),
    r(
        PY,
        Code,
        r"\b(?:dsa\.generate_private_key|DSA\.generate)\s*\(",
        Fixed("DSA"),
    ),
    r(PY, Code, r"\bElGamal\.generate\s*\(", Fixed("ElGamal")),
    r(
        PY,
        Code,
        r"\b(?:ChaCha20Poly1305|XChaCha20Poly1305)\s*\(|\bChaCha20_Poly1305\.new\s*\(",
        Fixed("ChaCha20-Poly1305"),
    ),
    r(PY, Code, r"\bHKDF(?:Expand)?\s*\(", Fixed("HKDF")),
    rg(
        PY,
        Code,
        r"\b(?:PasswordHasher\s*\(|argon2\.(?:hash_password|low_level\.hash_secret)\w*\s*\(|Argon2id\s*\()",
        Fixed("Argon2"),
        r"\bargon2\b",
    ),
    r(
        PY,
        Code,
        r"\bblake3\.blake3\s*\(|\bblake3\s*\(",
        Fixed("BLAKE3"),
    ),
    r(
        PY,
        Lit,
        r#"\boqs\.(?:KeyEncapsulation|Signature)\s*\(\s*['"]([\w+-]+)['"]"#,
        Token,
    ),
    // ---- TypeScript / JavaScript ----
    r(TS, Lit, r#"\bcreateHash\s*\(\s*['"`]([\w-]+)['"`]"#, Token),
    r(
        TS,
        Lit,
        r#"\bcreateHmac\s*\(\s*['"`]((?i:sha256|sha384|sha512|sha3-256|sha3-512))['"`]"#,
        Token,
    ),
    r(
        TS,
        Lit,
        r#"\bcreate(?:Cipheriv|Decipheriv|Cipher|Decipher)\s*\(\s*['"`]([\w-]+)['"`]"#,
        Token,
    ),
    rf(
        TS,
        Lit,
        r#"\bgenerateKeyPair(?:Sync)?\s*\(\s*['"`]([\w-]+)['"`]"#,
        Token,
        FLAG_KEYGEN,
    ),
    r(TS, Code, r"\bcreateECDH\s*\(", Fixed("ECDH")),
    r(
        TS,
        Code,
        r"\b(?:createDiffieHellman(?:Group)?|getDiffieHellman)\s*\(",
        Fixed("DH"),
    ),
    r(
        TS,
        Code,
        r"\b(?:publicEncrypt|privateDecrypt)\s*\(",
        Fixed("RSA"),
    ),
    rg(
        TS,
        Lit,
        r#"\bname\s*:\s*['"](RSA-OAEP|RSASSA-PKCS1-v1_5|RSA-PSS|ECDSA|ECDH|Ed25519|X25519)['"]"#,
        Token,
        r"\bsubtle\b",
    ),
    rf(
        TS,
        Code,
        r"\bforge\.pki\.rsa\.generateKeyPair\s*\(",
        Fixed("RSA"),
        FLAG_KEYGEN,
    ),
    r(
        TS,
        Code,
        r"\bforge\.md\.(md5|sha1|sha256|sha384|sha512)\.create\s*\(",
        Token,
    ),
    r(
        TS,
        Lit,
        r#"\bforge\.cipher\.create(?:De)?cipher\s*\(\s*['"]([\w-]+)['"]"#,
        Token,
    ),
    r(
        TS,
        Code,
        r"\bCryptoJS\.(MD5|SHA1|SHA256|SHA512|DES|TripleDES|RC4|RC4Drop)\b",
        Token,
    ),
    r(TS, Code, r"\bCryptoJS\.mode\.ECB\b", Fixed("AES-ECB")),
    r(
        TS,
        Code,
        r"\b(?:secp256k1|p256|p384|p521)\.(?:sign|verify|getPublicKey)\s*\(",
        Fixed("ECDSA"),
    ),
    r(
        TS,
        Code,
        r"\bed25519\.(?:sign|verify|getPublicKey)\s*\(|\bnacl\.sign\b",
        Fixed("Ed25519"),
    ),
    r(
        TS,
        Code,
        r"\bx25519\.(?:getSharedSecret|getPublicKey|scalarMult)\s*\(|\bnacl\.box\b",
        Fixed("X25519"),
    ),
    // ---- Go (import-gated package usage) ----
    rg(
        GO,
        Code,
        r"\bmd5\.(?:New|Sum)\s*\(",
        Fixed("MD5"),
        r#""crypto/md5""#,
    ),
    rg(
        GO,
        Code,
        r"\bsha1\.(?:New|Sum)\s*\(",
        Fixed("SHA-1"),
        r#""crypto/sha1""#,
    ),
    rg(
        GO,
        Code,
        r"\bdes\.NewCipher\s*\(",
        Fixed("DES"),
        r#""crypto/des""#,
    ),
    rg(
        GO,
        Code,
        r"\bdes\.NewTripleDESCipher\s*\(",
        Fixed("3DES"),
        r#""crypto/des""#,
    ),
    rg(
        GO,
        Code,
        r"\brc4\.NewCipher\s*\(",
        Fixed("RC4"),
        r#""crypto/rc4""#,
    ),
    RuleSpec {
        fams: GO,
        view: Code,
        re: r"\brsa\.(?:GenerateKey|GenerateMultiPrimeKey)\s*\([^,()]*(?:\([^()]*\))?[^,()]*,\s*(?P<bits>\d+)?",
        norm: Fixed("RSA"),
        gate: Some(r#""crypto/rsa""#),
        flags: FLAG_KEYGEN,
    },
    rg(
        GO,
        Code,
        r"\brsa\.(?:EncryptPKCS1v15|DecryptPKCS1v15|EncryptOAEP|DecryptOAEP|SignPKCS1v15|SignPSS|VerifyPKCS1v15|VerifyPSS)\s*\(",
        Fixed("RSA"),
        r#""crypto/rsa""#,
    ),
    rg(
        GO,
        Code,
        r"\becdsa\.(?:GenerateKey|Sign|SignASN1|Verify|VerifyASN1)\s*\(",
        Fixed("ECDSA"),
        r#""crypto/ecdsa""#,
    ),
    rg(
        GO,
        Code,
        r"\bed25519\.(?:GenerateKey|Sign|Verify|NewKeyFromSeed)\s*\(",
        Fixed("Ed25519"),
        r#""crypto/ed25519""#,
    ),
    rg(
        GO,
        Code,
        r"\becdh\.(?:P256|P384|P521)\s*\(",
        Fixed("ECDH"),
        r#""crypto/ecdh""#,
    ),
    rg(
        GO,
        Code,
        r"\becdh\.X25519\s*\(",
        Fixed("X25519"),
        r#""crypto/ecdh""#,
    ),
    rg(
        GO,
        Code,
        r"\bcurve25519\.(?:X25519|ScalarMult|ScalarBaseMult)\s*\(",
        Fixed("X25519"),
        r#"/curve25519""#,
    ),
    rg(
        GO,
        Code,
        r"\bdsa\.(?:GenerateKey|GenerateParameters|Sign|Verify)\s*\(",
        Fixed("DSA"),
        r#""crypto/dsa""#,
    ),
    rg(
        GO,
        Code,
        r"\bsha256\.(?:New|Sum256)\s*\(",
        Fixed("SHA-256"),
        r#""crypto/sha256""#,
    ),
    rg(
        GO,
        Code,
        r"\bsha512\.(?:New384|Sum384)\s*\(",
        Fixed("SHA-384"),
        r#""crypto/sha512""#,
    ),
    rg(
        GO,
        Code,
        r"\bsha512\.(?:New|Sum512)\s*\(",
        Fixed("SHA-512"),
        r#""crypto/sha512""#,
    ),
    rg(
        GO,
        Code,
        r"\bsha3\.(?:New256|Sum256)\s*\(",
        Fixed("SHA3-256"),
        r#"sha3""#,
    ),
    rg(
        GO,
        Code,
        r"\bsha3\.(?:New384|Sum384)\s*\(",
        Fixed("SHA3-384"),
        r#"sha3""#,
    ),
    rg(
        GO,
        Code,
        r"\bsha3\.(?:New512|Sum512)\s*\(",
        Fixed("SHA3-512"),
        r#"sha3""#,
    ),
    rg(
        GO,
        Code,
        r"\bsha3\.NewLegacyKeccak256\s*\(",
        Fixed("Keccak-256"),
        r#"sha3""#,
    ),
    r(
        GO,
        Code,
        r"\bchacha20poly1305\.(?:New|NewX)\s*\(",
        Fixed("ChaCha20-Poly1305"),
    ),
    rg(
        GO,
        Code,
        r"\bhkdf\.(?:New|Extract|Expand|Key)\s*\(",
        Fixed("HKDF"),
        r#"hkdf""#,
    ),
    rg(
        GO,
        Code,
        r"\bargon2\.(?:IDKey|Key)\s*\(",
        Fixed("Argon2"),
        r#"/argon2""#,
    ),
    rg(
        GO,
        Code,
        r"\bblake3\.(?:New|Sum256|Sum512)\s*\(",
        Fixed("BLAKE3"),
        r#"blake3""#,
    ),
    rg(
        GO,
        Code,
        r"\bmlkem\.\w*768\b",
        Fixed("ML-KEM-768"),
        r#"mlkem""#,
    ),
    rg(
        GO,
        Code,
        r"\bmlkem\.\w*1024\b",
        Fixed("ML-KEM-1024"),
        r#"mlkem""#,
    ),
    rg(
        GO,
        Code,
        r"\bcrypto\.(MD5|SHA1|SHA256|SHA384|SHA512)\b",
        Token,
        r#""crypto""#,
    ),
    // ---- Java (JCA / BouncyCastle / Guava / commons-codec) ----
    r(
        JAVA,
        Lit,
        r#"\bMessageDigest\.getInstance\s*\(\s*"([\w-]+)""#,
        Token,
    ),
    r(
        JAVA,
        Lit,
        r#"\bCipher\.getInstance\s*\(\s*"([^"]+)""#,
        JavaCipher,
    ),
    rf(
        JAVA,
        Lit,
        r#"\b(?:KeyPairGenerator|KeyFactory|KeyAgreement|KeyGenerator|KEM)\.getInstance\s*\(\s*"([\w-]+)""#,
        Token,
        FLAG_KEYGEN,
    ),
    r(
        JAVA,
        Lit,
        r#"\bSignature\.getInstance\s*\(\s*"([\w-]+)""#,
        Token,
    ),
    RuleSpec {
        fams: JAVA,
        view: Code,
        re: r"\.initialize\s*\(\s*(?P<bits>512|768|1024|1536)\b",
        norm: Fixed("RSA"),
        gate: Some(r#"KeyPairGenerator\.getInstance\s*\(\s*"RSA""#),
        flags: FLAG_WEAK_ONLY,
    },
    r(
        JAVA,
        Code,
        r"\bnew\s+(MD5Digest|SHA1Digest|SHA256Digest|SHA384Digest|SHA512Digest|DESEngine|DESedeEngine|RC4Engine|RSAEngine|ECDSASigner|DSASigner|Ed25519Signer|X25519Agreement|ECDHBasicAgreement|DHBasicAgreement|ElGamalEngine|ChaCha20Poly1305|Argon2BytesGenerator|HKDFBytesGenerator)\s*\(",
        Token,
    ),
    r(
        JAVA,
        Code,
        r"\bDigestUtils\.(md5|sha1|sha256|sha384|sha512)(?:Hex)?\s*\(",
        Token,
    ),
    r(
        JAVA,
        Code,
        r"\bHashing\.(md5|sha1|sha256|sha384|sha512)\s*\(",
        Token,
    ),
    // ---- C / C++ (OpenSSL, libsodium, liboqs) ----
    r(
        C,
        Code,
        r"\bEVP_(md5|sha1|sha256|sha384|sha512|sha3_256|sha3_384|sha3_512|rc4|chacha20_poly1305|aes_256_gcm)\s*\(",
        Token,
    ),
    r(C, Code, r"\bEVP_(des_\w+)\s*\(", Token),
    r(
        C,
        Code,
        r"\bEVP_aes_(?:128|192|256)_ecb\s*\(",
        Fixed("AES-ECB"),
    ),
    r(
        C,
        Code,
        r"\b(MD5|SHA1)(?:_Init|_Update|_Final)?\s*\(",
        Token,
    ),
    rf(
        C,
        Code,
        r"\bRSA_generate_key_ex\s*\(\s*[\w>.\-]+\s*,\s*(?P<bits>\d+)?",
        Fixed("RSA"),
        FLAG_KEYGEN,
    ),
    rf(
        C,
        Code,
        r"\bRSA_generate_key\s*\(\s*(?P<bits>\d+)?",
        Fixed("RSA"),
        FLAG_KEYGEN,
    ),
    rf(
        C,
        Code,
        r"\bEVP_PKEY_CTX_set_rsa_keygen_bits\s*\(\s*[\w>.\-]+\s*,\s*(?P<bits>\d+)?",
        Fixed("RSA"),
        FLAG_KEYGEN,
    ),
    r(
        C,
        Code,
        r"\b(?:RSA_new|RSA_public_encrypt|RSA_private_decrypt|RSA_sign|RSA_verify|EVP_RSA_gen)\s*\(|\bEVP_PKEY_RSA\b",
        Fixed("RSA"),
    ),
    r(
        C,
        Code,
        r"\b(?:ECDSA_(?:do_)?sign|ECDSA_(?:do_)?verify|EC_KEY_new_by_curve_name|EC_KEY_generate_key)\s*\(|\bEVP_PKEY_EC\b",
        Fixed("ECDSA"),
    ),
    r(C, Code, r"\bECDH_compute_key\s*\(", Fixed("ECDH")),
    r(
        C,
        Code,
        r"\b(?:DH_new|DH_generate_key|DH_compute_key|DH_generate_parameters(?:_ex)?)\s*\(",
        Fixed("DH"),
    ),
    r(
        C,
        Code,
        r"\b(?:DSA_new|DSA_generate_parameters(?:_ex)?|DSA_generate_key|DSA_sign|DSA_verify)\s*\(",
        Fixed("DSA"),
    ),
    r(
        C,
        Code,
        r"\bEVP_PKEY_ED25519\b|\bcrypto_sign(?:_ed25519)?(?:_keypair|_detached|_verify_detached|_open)?\s*\(",
        Fixed("Ed25519"),
    ),
    r(
        C,
        Code,
        r"\bEVP_PKEY_X25519\b|\bcrypto_(?:box|kx|scalarmult)(?:_\w+)?\s*\(",
        Fixed("X25519"),
    ),
    r(
        C,
        Code,
        r"\bcrypto_aead_x?chacha20poly1305_\w+\s*\(",
        Fixed("ChaCha20-Poly1305"),
    ),
    r(
        C,
        Code,
        r"\bcrypto_aead_aes256gcm_\w+\s*\(",
        Fixed("AES-256-GCM"),
    ),
    r(
        C,
        Code,
        r"\bcrypto_pwhash(?:_str)?(?:_verify)?\s*\(",
        Fixed("Argon2"),
    ),
    r(C, Code, r"\bcrypto_kdf_hkdf_sha\d+_\w+\s*\(", Fixed("HKDF")),
    r(C, Code, r"\bcrypto_hash_(sha256|sha512)\s*\(", Token),
    r(C, Code, r"\bOQS_KEM_alg_(ml_kem_\d+|kyber_\d+)\b", Token),
    r(
        C,
        Code,
        r"\bOQS_SIG_alg_(ml_dsa_\d+|dilithium_\d|falcon_\d+|sphincs\w*|slh_dsa\w*)\b",
        Token,
    ),
    r(
        C,
        Lit,
        r#"\bEVP_(?:PKEY_CTX_new_from_name|MD_fetch|CIPHER_fetch|SIGNATURE_fetch|KEM_fetch|PKEY_Q_keygen)\s*\(\s*[\w>.\-]+\s*,\s*"([\w-]+)""#,
        Token,
    ),
    r(
        C,
        Lit,
        r#"\bSSL_(?:CTX_)?set1_groups_list\s*\([^"]*"([\w:,-]+)""#,
        Token,
    ),
    r(C, Code, r"\bAES_ecb_encrypt\s*\(", Fixed("AES-ECB")),
    r(
        C,
        Code,
        r"\bDES_(?:ecb3|ede3_cbc)_encrypt\s*\(",
        Fixed("3DES"),
    ),
    r(
        C,
        Code,
        r"\bDES_(?:ecb|ncbc|cbc)_encrypt\s*\(",
        Fixed("DES"),
    ),
    r(C, Code, r"\bRC4(?:_set_key)?\s*\(", Fixed("RC4")),
    // ---- Solidity / Vyper / Move ----
    r(SOL_VY, Code, r"\becrecover\s*\(", Fixed("ECDSA")),
    r(SOL_VY, Code, r"\bsha256\s*\(", Fixed("SHA-256")),
    r(SOL_VY, Code, r"\bkeccak256\s*\(", Fixed("Keccak-256")),
    r(
        SOL,
        Code,
        r"\b(?:ECDSA\.(?:recover|tryRecover)|P256\.verify(?:Native|Solidity)?)\s*\(",
        Fixed("ECDSA"),
    ),
    r(SOL, Code, r"\bRSA\.pkcs1Sha256\s*\(", Fixed("RSA")),
    r(
        MOVE,
        Code,
        r"\b(?:ecdsa_k1|ecdsa_r1)::\w+|\bsecp256k1::ecdsa_recover\b",
        Fixed("ECDSA"),
    ),
    r(MOVE, Code, r"\bed25519::\w+", Fixed("Ed25519")),
    r(MOVE, Code, r"\bbls12381::\w+", Fixed("BLS12-381")),
    r(MOVE, Code, r"\b(?:hash::)?sha2_256\s*\(", Fixed("SHA-256")),
    r(MOVE, Code, r"\b(?:hash::)?sha3_256\s*\(", Fixed("SHA3-256")),
    r(
        MOVE,
        Code,
        r"\b(?:aptos_hash::|hash::)?keccak256\s*\(",
        Fixed("Keccak-256"),
    ),
    // ---- Rust (RustCrypto, ring, openssl, dalek, pqcrypto) ----
    r(
        RUST,
        Code,
        r"\b(?:Md5::(?:new|digest|default)|md5::(?:compute|Md5|Context))\b",
        Fixed("MD5"),
    ),
    r(
        RUST,
        Code,
        r"\b(?:Sha1::(?:new|digest|default|from)|sha1::Sha1|sha1_smol::Sha1|SHA1_FOR_LEGACY_USE_ONLY)\b|RSA_PKCS1_SHA1_FOR_LEGACY_USE_ONLY",
        Fixed("SHA-1"),
    ),
    r(RUST, Code, r"\b(?:des::Des|Des::new)\b", Fixed("DES")),
    r(RUST, Code, r"\b(?:TdesEde3|TdesEde2)\b", Fixed("3DES")),
    r(RUST, Code, r"\b(?:rc4::Rc4|Rc4::new)\b", Fixed("RC4")),
    r(
        RUST,
        Code,
        r"\becb::(?:Encryptor|Decryptor)\b",
        Fixed("AES-ECB"),
    ),
    r(
        RUST,
        Code,
        r"\bCipher::(aes_\d+_ecb|des_\w+|rc4|aes_256_gcm|chacha20_poly1305)\s*\(",
        Token,
    ),
    r(
        RUST,
        Code,
        r"\bMessageDigest::(md5|sha1|sha256|sha384|sha512|sha3_256|sha3_384|sha3_512)\s*\(",
        Token,
    ),
    rf(
        RUST,
        Code,
        r"\bRsaPrivateKey::new\s*\(\s*&mut\s+[\w.]+\s*,\s*(?P<bits>\d+)?",
        Fixed("RSA"),
        FLAG_KEYGEN,
    ),
    rf(
        RUST,
        Code,
        r"\bRsa::generate\s*\(\s*(?P<bits>\d+)?",
        Fixed("RSA"),
        FLAG_KEYGEN,
    ),
    r(
        RUST,
        Code,
        r"\b(?:RsaPrivateKey|RsaPublicKey|RsaKeyPair)::\w+|\brsa::(?:Oaep|Pkcs1v15Encrypt|Pkcs1v15Sign|pss)\b|\bsignature::RSA_\w+",
        Fixed("RSA"),
    ),
    r(
        RUST,
        Code,
        r"\b(?:p256|p384|p521|k256)::ecdsa::\w+|\becdsa::(?:SigningKey|VerifyingKey)\b|\bEcdsaKeyPair::\w+|\bsignature::ECDSA_\w+|\bSecp256k1::(?:new|signing_only|verification_only)\b",
        Fixed("ECDSA"),
    ),
    r(
        RUST,
        Code,
        r"\bed25519_dalek::\w+|\bsignature::ED25519\b|\bEd25519KeyPair::\w+",
        Fixed("Ed25519"),
    ),
    r(
        RUST,
        Code,
        r"\bx25519_dalek::\w+|\bagreement::X25519\b",
        Fixed("X25519"),
    ),
    r(
        RUST,
        Code,
        r"\b(?:p256|p384)::ecdh::\w+|\bagreement::ECDH_P(?:256|384)\b",
        Fixed("ECDH"),
    ),
    r(
        RUST,
        Code,
        r"\b(?:Sha256::(?:new|digest|default)|sha2::Sha256|digest::SHA256)\b",
        Fixed("SHA-256"),
    ),
    r(
        RUST,
        Code,
        r"\b(?:Sha384::(?:new|digest|default)|sha2::Sha384|digest::SHA384)\b",
        Fixed("SHA-384"),
    ),
    r(
        RUST,
        Code,
        r"\b(?:Sha512::(?:new|digest|default)|sha2::Sha512|digest::SHA512)\b",
        Fixed("SHA-512"),
    ),
    r(
        RUST,
        Code,
        r"\b(?:Sha3_256::(?:new|digest|default)|sha3::Sha3_256)\b",
        Fixed("SHA3-256"),
    ),
    r(
        RUST,
        Code,
        r"\b(?:Sha3_384::(?:new|digest|default)|sha3::Sha3_384)\b",
        Fixed("SHA3-384"),
    ),
    r(
        RUST,
        Code,
        r"\b(?:Sha3_512::(?:new|digest|default)|sha3::Sha3_512)\b",
        Fixed("SHA3-512"),
    ),
    r(
        RUST,
        Code,
        r"\bKeccak256::(?:new|digest|default)\b",
        Fixed("Keccak-256"),
    ),
    r(
        RUST,
        Code,
        r"\bblake3::(?:hash|Hasher|keyed_hash|derive_key)\b",
        Fixed("BLAKE3"),
    ),
    r(
        RUST,
        Code,
        r"\bHkdf::|\bhkdf::(?:Hkdf|HKDF_SHA\d+)\b",
        Fixed("HKDF"),
    ),
    r(
        RUST,
        Code,
        r"\b(?:Argon2::(?:default|new)|argon2::Argon2)\b",
        Fixed("Argon2"),
    ),
    r(
        RUST,
        Code,
        r"\b(?:Aes256Gcm|aead::AES_256_GCM)\b",
        Fixed("AES-256-GCM"),
    ),
    r(
        RUST,
        Code,
        r"\b(?:ChaCha20Poly1305|XChaCha20Poly1305|aead::CHACHA20_POLY1305)\b",
        Fixed("ChaCha20-Poly1305"),
    ),
];

struct CompiledRule {
    spec: &'static RuleSpec,
    re: Regex,
    gate: Option<Regex>,
}

struct FamRules {
    code_ids: Vec<usize>,
    code_set: Option<RegexSet>,
    lit_ids: Vec<usize>,
    lit_set: Option<RegexSet>,
}

fn compiled_rules() -> &'static Vec<CompiledRule> {
    static RULES_C: OnceLock<Vec<CompiledRule>> = OnceLock::new();
    RULES_C.get_or_init(|| {
        RULES
            .iter()
            .filter_map(|spec| {
                let re = Regex::new(spec.re).ok()?;
                let gate = match spec.gate {
                    Some(g) => Some(Regex::new(g).ok()?),
                    None => None,
                };
                Some(CompiledRule { spec, re, gate })
            })
            .collect()
    })
}

fn fam_rules(fam: &str) -> Option<&'static FamRules> {
    static FAMS: OnceLock<HashMap<&'static str, FamRules>> = OnceLock::new();
    FAMS.get_or_init(|| {
        let rules = compiled_rules();
        let mut out = HashMap::new();
        for f in ALL {
            let mut code_ids = Vec::new();
            let mut lit_ids = Vec::new();
            for (i, cr) in rules.iter().enumerate() {
                if !cr.spec.fams.contains(f) {
                    continue;
                }
                match cr.spec.view {
                    View::Code => code_ids.push(i),
                    View::Lit => lit_ids.push(i),
                }
            }
            let code_set = RegexSet::new(code_ids.iter().map(|&i| rules[i].spec.re)).ok();
            let lit_set = RegexSet::new(lit_ids.iter().map(|&i| rules[i].spec.re)).ok();
            out.insert(
                *f,
                FamRules {
                    code_ids,
                    code_set,
                    lit_ids,
                    lit_set,
                },
            );
        }
        out
    })
    .get(fam)
}

fn prefilter_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)md5|sha|des|rc4|ecb|rsa|ec[dh]|ed25519|25519|diffie|dsa|elgamal|aes|chacha|blake|hkdf|argon|kem|kyber|dilithium|sphincs|falcon|ecrecover|keccak|secp|p256|p384|crypto_|evp_|bls12381|nacl|forge|subtle|dh_",
        )
        .expect("static regex")
    })
}

fn rsa_bits_window_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\b(?:key_size|keysize|modulus_?length|key_?bits|modulus_?bits|bits)\s*[:=]\s*(\d{3,5})\b")
            .expect("static regex")
    })
}

fn line_allowed(lineno: usize, allowed: Option<&[(usize, usize)]>) -> bool {
    allowed.map_or(true, |rs| {
        rs.iter().any(|&(s, e)| lineno >= s && lineno <= e)
    })
}

fn clip_snippet(raw_lines: &[&str], idx0: usize) -> String {
    raw_lines
        .get(idx0)
        .map(|s| s.trim().chars().take(180).collect())
        .unwrap_or_default()
}

struct Hit {
    idx0: usize,
    key: &'static str,
    bits: Option<u32>,
}

/// Scan a single source file for cryptographic assets.
pub fn scan_text_cbom(
    rel_file: &str,
    ext: &str,
    source: &str,
    allowed_ranges: Option<&[(usize, usize)]>,
) -> Vec<CbomFinding> {
    if source.is_empty()
        || source.len() as u64 > MAX_SCANNABLE_FILE_BYTES
        || is_security_test_or_generated_path(rel_file)
    {
        return Vec::new();
    }
    let Some((fam, display_lang)) = cbom_lang_for_ext(&ext.to_ascii_lowercase()) else {
        return Vec::new();
    };
    if !prefilter_re().is_match(source) {
        return Vec::new();
    }
    let Some(fr) = fam_rules(fam) else {
        return Vec::new();
    };
    let ext_low = ext.to_ascii_lowercase();
    let (views, _tree) = build_views_and_tree(source, &ext_low, fam);
    let raw_lines: Vec<&str> = source
        .split('\n')
        .map(|l| l.trim_end_matches('\r'))
        .collect();
    let rules = compiled_rules();
    let lit_joined = views.lit.join("\n");
    let mut gate_cache: HashMap<usize, bool> = HashMap::new();
    let mut seen: HashSet<(usize, &'static str)> = HashSet::new();
    let mut hits: Vec<Hit> = Vec::new();

    for (lines, ids, set) in [
        (&views.code, &fr.code_ids, fr.code_set.as_ref()),
        (&views.lit, &fr.lit_ids, fr.lit_set.as_ref()),
    ] {
        let Some(set) = set else { continue };
        for (idx0, line) in lines.iter().enumerate() {
            if line.trim().is_empty() || !line_allowed(idx0 + 1, allowed_ranges) {
                continue;
            }
            for set_idx in set.matches(line).into_iter() {
                let Some(&ri) = ids.get(set_idx) else {
                    continue;
                };
                let cr = &rules[ri];
                if let Some(g) = &cr.gate {
                    let ok = *gate_cache
                        .entry(ri)
                        .or_insert_with(|| g.is_match(&lit_joined));
                    if !ok {
                        continue;
                    }
                }
                for caps in cr.re.captures_iter(line) {
                    let token = caps
                        .name("alg")
                        .or_else(|| caps.get(1).filter(|_| caps.name("bits").is_none()))
                        .map(|m| m.as_str())
                        .unwrap_or("");
                    let keys: Vec<&'static str> = match cr.spec.norm {
                        Norm::Fixed(k) => vec![k],
                        Norm::Token => algo_keys_from_token(token),
                        Norm::JavaCipher => java_cipher_keys(token),
                    };
                    let inline_bits = caps
                        .name("bits")
                        .and_then(|m| m.as_str().parse::<u32>().ok());
                    for k in keys {
                        let (key, bits) = if k == "RSA" {
                            let bits = if inline_bits.is_some() {
                                inline_bits
                            } else if cr.spec.flags & FLAG_KEYGEN != 0 {
                                let hi = (idx0 + 7).min(views.lit.len());
                                let win = views.lit.get(idx0..hi).unwrap_or_default().join("\n");
                                rsa_bits_window_re()
                                    .captures(&win)
                                    .and_then(|c| c.get(1))
                                    .and_then(|m| m.as_str().parse::<u32>().ok())
                            } else {
                                None
                            };
                            match bits {
                                Some(b) if b < 2048 => ("RSA-WEAK", Some(b)),
                                _ => ("RSA", None),
                            }
                        } else {
                            (k, None)
                        };
                        if cr.spec.flags & FLAG_WEAK_ONLY != 0 && key != "RSA-WEAK" {
                            continue;
                        }
                        if seen.insert((idx0, key)) {
                            hits.push(Hit { idx0, key, bits });
                        }
                    }
                }
            }
        }
    }

    let weak_lines: HashSet<usize> = hits
        .iter()
        .filter(|h| h.key == "RSA-WEAK")
        .map(|h| h.idx0)
        .collect();
    hits.retain(|h| !(h.key == "RSA" && weak_lines.contains(&h.idx0)));
    hits.sort_by(|a, b| a.idx0.cmp(&b.idx0).then_with(|| a.key.cmp(b.key)));

    hits.into_iter()
        .filter_map(|h| {
            let spec = algo_spec(h.key)?;
            let algorithm = match (h.key, h.bits) {
                ("RSA-WEAK", Some(b)) => format!("RSA-{b}"),
                ("RSA-WEAK", None) => "RSA-1024".to_string(),
                _ => spec.name.to_string(),
            };
            Some(make_finding(
                spec,
                algorithm,
                display_lang,
                rel_file,
                h.idx0 + 1,
                clip_snippet(&raw_lines, h.idx0),
            ))
        })
        .collect()
}

fn make_finding(
    spec: &AlgoSpec,
    algorithm: String,
    lang: &str,
    rel_file: &str,
    line: usize,
    snippet: String,
) -> CbomFinding {
    let status = spec.status;
    let title = format!("{} ({})", algorithm, status.as_str());
    let message = match status {
        PqcStatus::Broken => format!(
            "{algorithm} is broken/deprecated cryptography ({}) and must be replaced",
            spec.cwe
        ),
        PqcStatus::QuantumVulnerable => format!(
            "{algorithm} ({}) is breakable by Shor's algorithm on a cryptographically relevant quantum computer (harvest-now-decrypt-later risk)",
            spec.primitive
        ),
        PqcStatus::GroverSafe => format!(
            "{algorithm} ({}) retains >= NIST category {} security under Grover's algorithm",
            spec.primitive, spec.level
        ),
        PqcStatus::PqcReady => format!(
            "{algorithm} ({}) is post-quantum ready (NIST security category {})",
            spec.primitive, spec.level
        ),
    };
    CbomFinding {
        rule_id: status.rule_id().to_string(),
        language: lang.to_string(),
        algorithm,
        primitive: spec.primitive.to_string(),
        status: status.as_str().to_string(),
        nist_quantum_level: spec.level,
        severity: status.severity().to_string(),
        cwe: spec.cwe.to_string(),
        title,
        file: rel_file.to_string(),
        line,
        snippet,
        message,
        remediation: spec.remediation.to_string(),
    }
}

/// Sort + dedup findings gathered across files.
pub fn finalize_findings(findings: &mut Vec<CbomFinding>) {
    findings.sort_by(|a, b| {
        a.file
            .cmp(&b.file)
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.algorithm.cmp(&b.algorithm))
    });
    let mut seen: HashSet<(String, usize, String)> = HashSet::new();
    findings.retain(|f| seen.insert((f.file.clone(), f.line, f.algorithm.clone())));
}

fn grade_for(score: f64, broken: usize) -> &'static str {
    let g = if score >= 90.0 {
        "A"
    } else if score >= 75.0 {
        "B"
    } else if score >= 50.0 {
        "C"
    } else if score >= 25.0 {
        "D"
    } else {
        "F"
    };
    if broken > 0 && matches!(g, "A" | "B" | "C") {
        "D"
    } else {
        g
    }
}

/// Compute the CBOM readiness summary (distinct assets = distinct algorithms).
pub fn summarize(findings: &[CbomFinding]) -> CbomSummary {
    let mut by_algo: BTreeMap<&str, &str> = BTreeMap::new();
    for f in findings {
        by_algo
            .entry(f.algorithm.as_str())
            .or_insert(f.status.as_str());
    }
    let count = |st: PqcStatus| {
        by_algo
            .values()
            .filter(|s| PqcStatus::parse(s) == Some(st))
            .count()
    };
    let broken = count(PqcStatus::Broken);
    let qv = count(PqcStatus::QuantumVulnerable);
    let gs = count(PqcStatus::GroverSafe);
    let ready = count(PqcStatus::PqcReady);
    let total = by_algo.len();
    let score = if total == 0 {
        100.0
    } else {
        (((ready + gs) as f64 / total as f64) * 1000.0).round() / 10.0
    };
    CbomSummary {
        total_assets: total,
        quantum_vulnerable: qv,
        broken_crypto: broken,
        pqc_ready: ready,
        grover_safe: gs,
        readiness_score_pct: score,
        readiness_grade: grade_for(score, broken).to_string(),
        total_occurrences: findings.len(),
        actionable_occurrences: findings.iter().filter(|f| f.is_actionable()).count(),
    }
}

// ---------------------------------------------------------------------------
// CycloneDX 1.6 CBOM export
// ---------------------------------------------------------------------------

fn slug(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        } else if !out.ends_with('-') {
            out.push('-');
        }
    }
    out.trim_matches('-').to_string()
}

fn fnv1a64(input: &[u8], seed: u64) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325 ^ seed;
    for b in input {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = (if z >= 0 { z } else { z - 146_096 }) / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn rfc3339_now() -> (String, u128) {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let secs = dur.as_secs() as i64;
    let (y, mo, d) = civil_from_days(secs.div_euclid(86_400));
    let rem = secs.rem_euclid(86_400);
    (
        format!(
            "{y:04}-{mo:02}-{d:02}T{:02}:{:02}:{:02}Z",
            rem / 3600,
            (rem % 3600) / 60,
            rem % 60
        ),
        dur.as_nanos(),
    )
}

/// Build CycloneDX 1.6 `cryptographic-asset` component entries (one per distinct algorithm).
/// When `include_snippets` is `false`, raw source `additionalContext` excerpts are omitted
/// for zero-source-retention compliance bundles (e.g. EU CRA offline packs).
pub fn build_cbom_components(
    findings: &[CbomFinding],
    include_snippets: bool,
    root_hints: &[&str],
) -> Vec<Value> {
    let mut groups: BTreeMap<&str, Vec<&CbomFinding>> = BTreeMap::new();
    for f in findings {
        groups.entry(f.algorithm.as_str()).or_default().push(f);
    }
    let mut components: Vec<Value> = Vec::with_capacity(groups.len());
    for (name, occs) in &groups {
        let Some(first) = occs.first() else { continue };
        let spec = spec_for_algorithm(name);
        let primitive = spec
            .map(|s| s.primitive)
            .unwrap_or(first.primitive.as_str());
        let mut algo_props = json!({
            "primitive": primitive,
            "executionEnvironment": "software-plain-ram",
            "implementationPlatform": "generic",
            "cryptoFunctions": spec.map(|s| s.functions.to_vec()).unwrap_or_else(|| vec!["unknown"]),
            "nistQuantumSecurityLevel": first.nist_quantum_level,
        });
        let param = match name.strip_prefix("RSA-") {
            Some(bits) if bits.bytes().all(|b| b.is_ascii_digit()) => bits.to_string(),
            _ => spec.map(|s| s.param.to_string()).unwrap_or_default(),
        };
        if !param.is_empty() {
            algo_props["parameterSetIdentifier"] = json!(param);
        }
        match *name {
            "AES-ECB" => algo_props["mode"] = json!("ecb"),
            "AES-256-GCM" => algo_props["mode"] = json!("gcm"),
            _ => {}
        }
        let mut crypto_props = json!({
            "assetType": "algorithm",
            "algorithmProperties": algo_props,
        });
        if let Some(oid) = spec.map(|s| s.oid).filter(|o| !o.is_empty()) {
            crypto_props["oid"] = json!(oid);
        }
        let occurrences: Vec<Value> = occs
            .iter()
            .map(|f| {
                let location = if include_snippets {
                    f.file.replace('\\', "/")
                } else {
                    crate::compliance::sanitize_evidence_path(&f.file, root_hints)
                };
                if include_snippets {
                    json!({
                        "location": location,
                        "line": f.line,
                        "additionalContext": f.snippet,
                    })
                } else {
                    json!({
                        "location": location,
                        "line": f.line,
                    })
                }
            })
            .collect();
        let langs: BTreeSet<&str> = occs.iter().map(|f| f.language.as_str()).collect();
        let mut props = vec![
            json!({"name": "ap:pqc-status", "value": first.status}),
            json!({"name": "ap:severity", "value": first.severity}),
            json!({"name": "ap:rule-id", "value": first.rule_id}),
        ];
        if !first.cwe.is_empty() {
            props.push(json!({"name": "ap:cwe", "value": first.cwe}));
        }
        props.push(json!({"name": "ap:remediation", "value": first.remediation}));
        props.push(json!({"name": "ap:languages", "value": langs.into_iter().collect::<Vec<_>>().join(",")}));
        props.push(json!({"name": "ap:occurrences", "value": occs.len().to_string()}));
        components.push(json!({
            "type": "cryptographic-asset",
            "bom-ref": format!("crypto/algorithm/{}", slug(name)),
            "name": name,
            "cryptoProperties": crypto_props,
            "evidence": { "occurrences": occurrences },
            "properties": props,
        }));
    }
    components
}

/// Build a CycloneDX 1.6 CBOM document (one `cryptographic-asset` component per algorithm).
pub fn build_cyclonedx_cbom(findings: &[CbomFinding], root_label: &str) -> Value {
    let components = build_cbom_components(findings, true, &[]);

    let summary = summarize(findings);
    let (timestamp, nanos) = rfc3339_now();
    let mut seed_material = String::new();
    for f in findings {
        seed_material.push_str(&f.file);
        seed_material.push_str(&f.line.to_string());
        seed_material.push_str(&f.algorithm);
    }
    let hi = fnv1a64(seed_material.as_bytes(), nanos as u64);
    let lo = fnv1a64(
        root_label.as_bytes(),
        (nanos >> 64) as u64 ^ hi.rotate_left(17),
    );
    let serial = format!(
        "urn:uuid:{:08x}-{:04x}-4{:03x}-{:04x}-{:012x}",
        (hi >> 32) as u32,
        (hi >> 16) as u16,
        (hi & 0x0fff) as u16,
        ((lo >> 48) as u16 & 0x3fff) | 0x8000,
        lo & 0xffff_ffff_ffff
    );
    let label = if root_label.trim().is_empty() {
        "workspace"
    } else {
        root_label
    };
    json!({
        "$schema": CBOM_SCHEMA_URI,
        "bomFormat": "CycloneDX",
        "specVersion": CBOM_SPEC_VERSION,
        "serialNumber": serial,
        "version": 1,
        "metadata": {
            "timestamp": timestamp,
            "tools": {
                "components": [{
                    "type": "application",
                    "name": "ap",
                    "version": env!("CARGO_PKG_VERSION"),
                    "externalReferences": [{ "type": "vcs", "url": "https://github.com/xgbtxy/ap" }]
                }]
            },
            "component": {
                "type": "application",
                "bom-ref": "root-application",
                "name": label
            },
            "properties": [
                {"name": "ap:cbom:total-assets", "value": summary.total_assets.to_string()},
                {"name": "ap:cbom:broken-crypto", "value": summary.broken_crypto.to_string()},
                {"name": "ap:cbom:quantum-vulnerable", "value": summary.quantum_vulnerable.to_string()},
                {"name": "ap:cbom:grover-safe", "value": summary.grover_safe.to_string()},
                {"name": "ap:cbom:pqc-ready", "value": summary.pqc_ready.to_string()},
                {"name": "ap:cbom:readiness-score-pct", "value": format!("{:.1}", summary.readiness_score_pct)},
                {"name": "ap:cbom:readiness-grade", "value": summary.readiness_grade}
            ]
        },
        "components": components,
    })
}

/// Write a CBOM document to `target` (`-` = stdout). Refuses symlinked output paths.
pub fn write_cbom_output(target: &str, doc: &Value) -> Result<(), String> {
    let mut rendered =
        serde_json::to_string_pretty(doc).map_err(|e| format!("CBOM encode error: {e}"))?;
    rendered.push('\n');
    if target == "-" {
        print!("{rendered}");
        return Ok(());
    }
    if target.contains(['\n', '\r', '\0']) {
        return Err("invalid --cbom output path (control characters)".to_string());
    }
    let out_path = Path::new(target);
    if out_path.is_dir() {
        return Err(format!(
            "--cbom output `{target}` is a directory (pass a file path such as `{DEFAULT_CBOM_FILE}`)"
        ));
    }
    if let Ok(sm) = fs::symlink_metadata(out_path) {
        if sm.file_type().is_symlink() {
            return Err(format!(
                "refusing to overwrite symlinked CBOM output path `{target}`"
            ));
        }
    }
    if let Some(parent) = out_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create parent directory for `{target}`: {e}"))?;
    }
    fs::write(out_path, rendered.as_bytes())
        .map_err(|e| format!("failed to write CBOM `{target}`: {e}"))
}

/// SARIF rule metadata for actionable PQC statuses (`broken`, `quantum-vulnerable`).
pub fn sarif_rule_meta(status: PqcStatus) -> crate::security_rules::RuleMetadata {
    let (cwe, title, remediation) = match status {
        PqcStatus::Broken => (
            "CWE-327/CWE-328",
            "Broken or deprecated cryptographic algorithm (MD5, SHA-1, DES, 3DES, RC4, ECB, RSA < 2048)",
            "Replace with SHA-256/SHA-3 hashes, AES-256-GCM/ChaCha20-Poly1305 AEAD, and >= 3072-bit RSA or ML-KEM/ML-DSA.",
        ),
        PqcStatus::QuantumVulnerable => (
            "CWE-327",
            "Quantum-vulnerable asymmetric cryptography (RSA/ECC/DH/DSA) without post-quantum migration",
            "Migrate key establishment to ML-KEM-768 (FIPS 203, hybrid X25519MLKEM768 during transition) and signatures to ML-DSA-65 (FIPS 204) / SLH-DSA (FIPS 205).",
        ),
        PqcStatus::GroverSafe | PqcStatus::PqcReady => ("", status.label(), REM_OK),
    };
    crate::security_rules::RuleMetadata {
        id: status.rule_id().to_string(),
        languages: vec!["*".to_string()],
        severity: status.severity().to_string(),
        cwe: cwe.to_string(),
        title: title.to_string(),
        remediation: remediation.to_string(),
        pack: Some("pqc-cbom".to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn algos(rel: &str, ext: &str, code: &str) -> Vec<(String, String, usize)> {
        scan_text_cbom(rel, ext, code, None)
            .into_iter()
            .map(|f| (f.algorithm, f.status, f.line))
            .collect()
    }

    fn has(v: &[(String, String, usize)], algo: &str) -> bool {
        v.iter().any(|(a, _, _)| a == algo)
    }

    #[test]
    fn all_static_rules_compile() {
        assert_eq!(compiled_rules().len(), RULES.len());
        for f in ALL {
            let fr = fam_rules(f).expect("fam rules");
            assert!(fr.code_set.is_some());
            assert!(fr.lit_set.is_some() || fr.lit_ids.is_empty());
        }
        for spec in RULES {
            if let Norm::Fixed(k) = spec.norm {
                assert!(algo_spec(k).is_some(), "unknown fixed key {k}");
            }
        }
    }

    #[test]
    fn token_normalization_covers_catalog_aliases() {
        assert_eq!(algo_keys_from_token("sha256"), vec!["SHA-256"]);
        assert_eq!(algo_keys_from_token("SHA-1"), vec!["SHA-1"]);
        assert_eq!(algo_keys_from_token("des-ede3-cbc"), vec!["3DES"]);
        assert_eq!(algo_keys_from_token("des-cbc"), vec!["DES"]);
        assert_eq!(algo_keys_from_token("aes-128-ecb"), vec!["AES-ECB"]);
        assert_eq!(algo_keys_from_token("aes-256-gcm"), vec!["AES-256-GCM"]);
        assert!(algo_keys_from_token("aes-256-cbc").is_empty());
        assert_eq!(
            algo_keys_from_token("SHA256withRSA"),
            vec!["SHA-256", "RSA"]
        );
        assert_eq!(
            algo_keys_from_token("SHA1withECDSA"),
            vec!["SHA-1", "ECDSA"]
        );
        assert_eq!(
            algo_keys_from_token("X25519MLKEM768:X25519"),
            vec!["X25519MLKEM768", "X25519"]
        );
        assert_eq!(algo_keys_from_token("ML-KEM-768"), vec!["ML-KEM-768"]);
        assert_eq!(algo_keys_from_token("Kyber1024"), vec!["ML-KEM-1024"]);
        assert_eq!(algo_keys_from_token("Dilithium3"), vec!["ML-DSA-65"]);
        assert_eq!(algo_keys_from_token("ML-DSA-87"), vec!["ML-DSA-87"]);
        assert_eq!(
            algo_keys_from_token("SPHINCS+-SHA2-128f-simple"),
            vec!["SLH-DSA"]
        );
        assert_eq!(algo_keys_from_token("Falcon-512"), vec!["Falcon-512"]);
        assert_eq!(algo_keys_from_token("DESedeEngine"), vec!["3DES"]);
        assert_eq!(algo_keys_from_token("ECDHBasicAgreement"), vec!["ECDH"]);
        assert_eq!(java_cipher_keys("AES"), vec!["AES-ECB"]);
        assert_eq!(java_cipher_keys("AES/ECB/PKCS5Padding"), vec!["AES-ECB"]);
        assert!(java_cipher_keys("AES/GCM/NoPadding").is_empty());
        assert_eq!(
            java_cipher_keys("AES_256/GCM/NoPadding"),
            vec!["AES-256-GCM"]
        );
        assert_eq!(
            java_cipher_keys("RSA/ECB/OAEPWithSHA-256AndMGF1Padding"),
            vec!["RSA"]
        );
        assert_eq!(java_cipher_keys("DESede/CBC/PKCS5Padding"), vec!["3DES"]);
    }

    #[test]
    fn python_detects_all_statuses_and_skips_docstrings_comments_prose() {
        let code = r#"import hashlib
from cryptography.hazmat.primitives.asymmetric import rsa, ec, padding
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

def legacy_digest(data):
    """Uses hashlib.md5(data) and hashlib.sha1(x) in prose only."""
    # hashlib.md5(data) in a comment
    note = "call hashlib.new('md5') here"
    return hashlib.md5(data).hexdigest()

def keys():
    weak = rsa.generate_private_key(
        public_exponent=65537,
        key_size=1024,
    )
    strong = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    sk = ec.generate_private_key(ec.SECP256R1())
    aead = ChaCha20Poly1305(key)
    h = hashlib.new("sha256")
    kem = oqs.KeyEncapsulation("ML-KEM-768")
    return weak, strong, sk, aead, h, kem
"#;
        let hits = algos("src/crypto_util.py", "py", code);
        let md5: Vec<_> = hits.iter().filter(|(a, _, _)| a == "MD5").collect();
        assert_eq!(md5.len(), 1, "{hits:?}");
        assert_eq!(md5[0].2, 9);
        assert!(!has(&hits, "SHA-1"), "{hits:?}");
        assert!(hits
            .iter()
            .any(|(a, s, l)| a == "RSA-1024" && s == "broken" && *l == 12));
        assert!(hits
            .iter()
            .any(|(a, s, l)| a == "RSA" && s == "quantum-vulnerable" && *l == 16));
        assert!(has(&hits, "ECDSA"));
        assert!(hits
            .iter()
            .any(|(a, s, _)| a == "ChaCha20-Poly1305" && s == "grover-safe"));
        assert!(has(&hits, "SHA-256"));
        assert!(hits
            .iter()
            .any(|(a, s, _)| a == "ML-KEM-768" && s == "pqc-ready"));
        // Multi-line triple-quoted docstrings never leak into code view.
        let doc_only = "def f():\n    \"\"\"\n    hashlib.md5(x)\n    rsa.generate_private_key(key_size=512)\n    \"\"\"\n    return 1\n";
        assert!(algos("src/a.py", "py", doc_only).is_empty());
    }

    #[test]
    fn typescript_node_crypto_webcrypto_noble_and_prose_negative() {
        let code = r#"import { createHash, createCipheriv, generateKeyPairSync } from 'node:crypto';
import { ml_kem768 } from '@noble/post-quantum/ml-kem';
// createHash('md5') in a comment
const msg = "never call createHash('md5') in production";
export function run(key: Buffer, iv: Buffer) {
  const a = createHash('md5').update('x').digest('hex');
  const b = createCipheriv('aes-256-gcm', key, iv);
  const c = createCipheriv('des-ede3-cbc', key, iv);
  const { publicKey } = generateKeyPairSync('rsa', { modulusLength: 1024 });
  const kp = ml_kem768.keygen();
  return [a, b, c, publicKey, kp, msg];
}
"#;
        let hits = algos("src/run.ts", "ts", code);
        let md5: Vec<_> = hits.iter().filter(|(a, _, _)| a == "MD5").collect();
        assert_eq!(md5.len(), 1, "{hits:?}");
        assert_eq!(md5[0].2, 6);
        assert!(has(&hits, "AES-256-GCM"));
        assert!(has(&hits, "3DES"));
        assert!(
            hits.iter().any(|(a, _, l)| a == "RSA-1024" && *l == 9),
            "{hits:?}"
        );
        assert!(has(&hits, "ML-KEM-768"));
    }

    #[test]
    fn go_java_c_rust_solidity_move_vyper_detection() {
        let go = "package main\nimport (\n  \"crypto/md5\"\n  \"crypto/rsa\"\n  \"crypto/rand\"\n  \"crypto/mlkem\"\n)\nfunc f() {\n  _ = md5.Sum([]byte(\"x\"))\n  k, _ := rsa.GenerateKey(rand.Reader, 1024)\n  dk, _ := mlkem.GenerateKey768()\n  _ = k; _ = dk\n}\n";
        let g = algos("cmd/main.go", "go", go);
        assert!(
            has(&g, "MD5") && has(&g, "RSA-1024") && has(&g, "ML-KEM-768"),
            "{g:?}"
        );

        let go_no_import = "package main\nfunc f() { _ = md5.Sum(nil) }\n";
        assert!(algos("cmd/x.go", "go", go_no_import).is_empty());

        let java = "class C {\n  void f() throws Exception {\n    MessageDigest md = MessageDigest.getInstance(\"SHA-1\");\n    Cipher c = Cipher.getInstance(\"AES\");\n    KeyPairGenerator kpg = KeyPairGenerator.getInstance(\"RSA\");\n    kpg.initialize(1024);\n    Signature s = Signature.getInstance(\"ML-DSA-65\");\n    // MessageDigest.getInstance(\"MD5\")\n  }\n}\n";
        let j = algos("src/main/java/C.java", "java", java);
        assert!(
            has(&j, "SHA-1") && has(&j, "AES-ECB") && has(&j, "RSA") && has(&j, "ML-DSA-65"),
            "{j:?}"
        );
        assert!(
            j.iter().any(|(a, _, l)| a == "RSA-1024" && *l == 6),
            "{j:?}"
        );
        assert!(!has(&j, "MD5"));

        let c = "#include <openssl/evp.h>\nvoid f(EVP_PKEY_CTX *ctx) {\n  const EVP_MD *m = EVP_md5();\n  EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 4096);\n  /* EVP_sha1() */\n  OQS_KEM *k = OQS_KEM_new(OQS_KEM_alg_ml_kem_1024);\n  SSL_CTX_set1_groups_list(sctx, \"X25519MLKEM768:X25519\");\n}\n";
        let ch = algos("src/f.c", "c", c);
        assert!(
            has(&ch, "MD5")
                && has(&ch, "RSA")
                && has(&ch, "ML-KEM-1024")
                && has(&ch, "X25519MLKEM768")
                && has(&ch, "X25519"),
            "{ch:?}"
        );
        assert!(!has(&ch, "SHA-1"));

        let rs = "use sha2::{Digest, Sha256};\nuse rsa::RsaPrivateKey;\nfn f() {\n    let h = Sha256::new();\n    let k = RsaPrivateKey::new(&mut rng, 1024);\n    let s = \"Md5::new() in a string\";\n}\n#[cfg(test)]\nmod tests {\n    fn t() { let _ = Md5::new(); }\n}\n";
        let r = algos("src/lib.rs", "rs", rs);
        assert!(has(&r, "SHA-256") && has(&r, "RSA-1024"), "{r:?}");
        assert!(!has(&r, "MD5"), "{r:?}");

        let sol = "contract V {\n  function f(bytes32 h, uint8 v, bytes32 r, bytes32 s) public pure returns (address) {\n    // ecrecover(h, v, r, s)\n    bytes32 k = keccak256(abi.encode(h));\n    return ecrecover(k, v, r, s);\n  }\n}\n";
        let so = algos("contracts/V.sol", "sol", sol);
        assert!(
            so.iter()
                .any(|(a, s, l)| a == "ECDSA" && s == "quantum-vulnerable" && *l == 5),
            "{so:?}"
        );
        assert!(has(&so, "Keccak-256"));

        let mv = "module 0x1::m {\n    use sui::ecdsa_k1;\n    fun f(sig: vector<u8>, pk: vector<u8>, msg: vector<u8>): bool {\n        ecdsa_k1::secp256k1_verify(&sig, &pk, &msg, 1)\n    }\n}\n";
        assert!(has(&algos("sources/m.move", "move", mv), "ECDSA"));

        let vy = "# ecrecover(h, v, r, s)\n@external\ndef f(h: bytes32) -> bytes32:\n    \"\"\"keccak256(h) docs\"\"\"\n    return sha256(h)\n";
        let v = algos("contracts/v.vy", "vy", vy);
        assert!(
            has(&v, "SHA-256") && !has(&v, "ECDSA") && !has(&v, "Keccak-256"),
            "{v:?}"
        );
    }

    #[test]
    fn test_paths_and_non_crypto_sources_are_skipped() {
        let code = "import hashlib\nhashlib.md5(b'x')\n";
        assert!(algos("tests/test_x.py", "py", code).is_empty());
        assert!(algos("src/fixtures/x.py", "py", code).is_empty());
        assert!(algos("src/x.py", "py", "def add(a, b):\n    return a + b\n").is_empty());
        assert!(algos("README.md", "md", code).is_empty());
    }

    #[test]
    fn summary_grades_and_zero_asset_repo_has_no_nan() {
        let empty = summarize(&[]);
        assert_eq!(empty.total_assets, 0);
        assert_eq!(empty.readiness_score_pct, 100.0);
        assert_eq!(empty.readiness_grade, "A");
        assert!(empty.readiness_score_pct.is_finite());

        let code = "import hashlib\nfrom cryptography.hazmat.primitives.asymmetric import rsa\nhashlib.md5(b'x')\nhashlib.sha256(b'x')\nhashlib.sha256(b'y')\nrsa.generate_private_key(public_exponent=65537, key_size=4096)\n";
        let f = scan_text_cbom("src/x.py", "py", code, None);
        let s = summarize(&f);
        assert_eq!(s.total_assets, 3);
        assert_eq!(s.broken_crypto, 1);
        assert_eq!(s.quantum_vulnerable, 1);
        assert_eq!(s.grover_safe, 1);
        assert_eq!(s.total_occurrences, 4);
        assert_eq!(s.actionable_occurrences, 2);
        assert!((s.readiness_score_pct - 33.3).abs() < 0.05);
        assert_eq!(s.readiness_grade, "D");
        assert_eq!(grade_for(95.0, 1), "D");
        assert_eq!(grade_for(95.0, 0), "A");
        assert_eq!(grade_for(10.0, 0), "F");
    }

    #[test]
    fn cyclonedx_1_6_document_shape() {
        let code = "import hashlib\nimport oqs\nhashlib.md5(b'x')\nhashlib.md5(b'y')\nkem = oqs.KeyEncapsulation(\"ML-KEM-768\")\n";
        let f = scan_text_cbom("src/x.py", "py", code, None);
        let doc = build_cyclonedx_cbom(&f, "demo");
        assert_eq!(doc["bomFormat"], "CycloneDX");
        assert_eq!(doc["specVersion"], "1.6");
        assert_eq!(doc["version"], 1);
        assert!(doc["serialNumber"]
            .as_str()
            .unwrap()
            .starts_with("urn:uuid:"));
        assert_eq!(doc["metadata"]["tools"]["components"][0]["name"], "ap");
        let comps = doc["components"].as_array().unwrap();
        assert_eq!(comps.len(), 2);
        let md5 = comps.iter().find(|c| c["name"] == "MD5").unwrap();
        assert_eq!(md5["type"], "cryptographic-asset");
        assert_eq!(md5["bom-ref"], "crypto/algorithm/md5");
        assert_eq!(md5["cryptoProperties"]["assetType"], "algorithm");
        assert_eq!(
            md5["cryptoProperties"]["algorithmProperties"]["primitive"],
            "hash"
        );
        assert_eq!(
            md5["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"],
            0
        );
        assert_eq!(md5["cryptoProperties"]["oid"], "1.2.840.113549.2.5");
        assert_eq!(md5["evidence"]["occurrences"].as_array().unwrap().len(), 2);
        assert_eq!(md5["evidence"]["occurrences"][0]["location"], "src/x.py");
        assert_eq!(md5["evidence"]["occurrences"][0]["line"], 3);
        let props = md5["properties"].as_array().unwrap();
        assert!(props
            .iter()
            .any(|p| p["name"] == "ap:pqc-status" && p["value"] == "broken"));
        assert!(props
            .iter()
            .any(|p| p["name"] == "ap:cwe" && p["value"] == "CWE-328"));
        assert!(props.iter().any(|p| p["name"] == "ap:remediation"));
        let kem = comps.iter().find(|c| c["name"] == "ML-KEM-768").unwrap();
        assert_eq!(
            kem["cryptoProperties"]["algorithmProperties"]["parameterSetIdentifier"],
            "768"
        );
        assert_eq!(
            kem["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"],
            3
        );

        let empty = build_cyclonedx_cbom(&[], "");
        assert_eq!(empty["components"].as_array().unwrap().len(), 0);
        assert_eq!(empty["metadata"]["component"]["name"], "workspace");
    }

    #[test]
    fn finding_json_contract_matches_editor_parser_fields() {
        let f = scan_text_cbom(
            "src/x.py",
            "py",
            "import hashlib\nhashlib.sha1(b'x')\n",
            None,
        );
        let v = serde_json::to_value(&f[0]).unwrap();
        for key in [
            "rule_id",
            "language",
            "algorithm",
            "primitive",
            "status",
            "nist_quantum_level",
            "severity",
            "cwe",
            "title",
            "file",
            "line",
            "snippet",
            "message",
            "remediation",
        ] {
            assert!(v.get(key).is_some(), "missing {key}");
        }
        assert_eq!(v["rule_id"], "PQC-BROKEN-CRYPTO");
        assert_eq!(v["status"], "broken");
        assert_eq!(v["severity"], "high");
        assert_eq!(v["language"], "python");
        assert!(f[0].is_actionable());
    }

    #[test]
    fn utf8_heavy_and_malformed_sources_never_panic() {
        let src = "// 中文注释 hashlib.md5\nconst s = '密码学 createHash(\"md5\")';\nconst t = `${'é'.repeat(3)}`;\n\u{1F600} createHash('sha1')\n";
        let _ = scan_text_cbom("src/u.ts", "ts", src, None);
        let _ = scan_text_cbom(
            "src/u.java",
            "java",
            "\"unterminated MessageDigest.getInstance(\"MD5\n/* open",
            None,
        );
        let _ = scan_text_cbom("src/u.vy", "vy", "\"\"\"never closed sha256(x)", None);
        let _ = scan_text_cbom(
            "src/u.rs",
            "rs",
            "fn f() { let c = '\u{10FFFF}'; Md5::new(); }",
            None,
        );
    }
}
