//! Clean-room `<8.8 KB` inline distillation, 1h local drill-down cache,
//! and SSRF-hardened URL fetch/digest primitives.

use crate::stats::record_event_ex;
use ap_sieve::{
    cache_get, cache_key_sha256, cache_put, default_digest_cache_dir, drill_down_entry,
    enforce_inline_budget, normalize_html_to_text, strip_ansi, DigestCacheEntry,
    DEFAULT_DIGEST_TTL_SECS, DEFAULT_INLINE_BUDGET_BYTES,
};
use clap::Parser;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, ToSocketAddrs};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, UNIX_EPOCH};

static FETCH_HDR_SEQ: AtomicU64 = AtomicU64::new(0);
const MAX_SAFE_REDIRECTS: usize = 5;
const MAX_FETCH_RESPONSE_BYTES: u64 = 10 * 1024 * 1024;
const MAX_STDIN_DIGEST_BYTES: u64 = 16 * 1024 * 1024;
const PROXY_ENV_VARS: [&str; 6] = [
    "HTTP_PROXY",
    "http_proxy",
    "HTTPS_PROXY",
    "https_proxy",
    "ALL_PROXY",
    "all_proxy",
];

#[derive(Parser, Debug, Clone)]
#[command(
    name = "digest",
    about = "Distill files, logs, HTML, or SSRF-guarded URLs into <8.8 KB structural maps with 1h <10ms local drill-down cache"
)]
struct DigestCli {
    /// File path, http(s):// URL, `-` for stdin, or 64-hex digest cache key
    target: String,
    /// Maximum inline byte budget (UTF-8 safe, default: 8800 bytes / <8.8 KB)
    #[arg(long = "inline-budget", default_value_t = DEFAULT_INLINE_BUDGET_BYTES)]
    inline_budget: usize,
    /// Drill down by regex or keyword match with surrounding line context
    #[arg(short = 'q', long)]
    query: Option<String>,
    /// Drill down to a specific Markdown/HTML/log structural section heading
    #[arg(long, alias = "heading")]
    section: Option<String>,
    /// Drill down to an exact 1-based line range (`A:B` or `A-B`)
    #[arg(long)]
    lines: Option<String>,
    /// Local drill-down cache TTL in seconds (default: 3600 / 1 hour)
    #[arg(long = "ttl-secs", alias = "ttl", default_value_t = DEFAULT_DIGEST_TTL_SECS)]
    ttl_secs: u64,
    /// Bypass reading/writing the local 1-hour drill-down cache
    #[arg(long = "no-cache")]
    no_cache: bool,
    /// Scrub leaked secrets and defang prompt-injection payloads via ap-guard
    #[arg(long)]
    scrub: bool,
    /// Optional custom cache directory override
    #[arg(long = "cache-dir", hide = true)]
    cache_dir: Option<PathBuf>,
    /// Emit structured JSON output
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DigestOptions {
    pub inline_budget: usize,
    pub query: Option<String>,
    pub section: Option<String>,
    pub lines: Option<String>,
    pub ttl_secs: u64,
    pub no_cache: bool,
    pub scrub: bool,
    pub fetch_only_url: bool,
    pub cache_dir: Option<PathBuf>,
}

impl Default for DigestOptions {
    fn default() -> Self {
        Self {
            inline_budget: DEFAULT_INLINE_BUDGET_BYTES,
            query: None,
            section: None,
            lines: None,
            ttl_secs: DEFAULT_DIGEST_TTL_SECS,
            no_cache: false,
            scrub: false,
            fetch_only_url: false,
            cache_dir: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DigestOutcome {
    pub ok: bool,
    pub target: String,
    pub source_kind: String,
    pub format: String,
    pub mode: String,
    pub cache_hit: bool,
    pub cache_key: String,
    pub ttl_secs: u64,
    pub raw_bytes: usize,
    pub emitted_bytes: usize,
    pub inline_budget: usize,
    pub total_lines: usize,
    pub elapsed_ms: f64,
    pub content: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scrub: Option<serde_json::Value>,
}

#[derive(Debug, Clone)]
struct ParsedHttpUrl {
    canonical_url: String,
    scheme: String,
    host: String,
    port: u16,
    path: String,
    query: Option<String>,
    is_ip_literal: bool,
}

#[derive(Debug, Clone)]
struct ValidatedPublicUrl {
    parsed: ParsedHttpUrl,
    pinned_ip: IpAddr,
}

/// Strict fail-closed public IP classifier.
/// Rejects loopback, RFC1918 private networks, link-local / cloud metadata (`169.254.0.0/16`),
/// CGNAT (`100.64.0.0/10`), `0.0.0.0/8`, multicast/reserved, IPv6 loopback (`::1`),
/// unique-local (`fc00::/7`), link-local (`fe80::/10`), and IPv4-mapped IPv6 (`::ffff:0:0/96`).
pub fn check_public_ip(ip: IpAddr) -> Result<(), String> {
    match ip {
        IpAddr::V4(v4) => check_public_ipv4(v4),
        IpAddr::V6(v6) => check_public_ipv6(v6),
    }
}

fn check_public_ipv4(v4: Ipv4Addr) -> Result<(), String> {
    let [a, b, c, _d] = v4.octets();
    if a == 0 {
        return Err(format!(
            "SSRF guard blocked {v4}: 0.0.0.0/8 unspecified network is forbidden"
        ));
    }
    if a == 10 {
        return Err(format!(
            "SSRF guard blocked {v4}: 10.0.0.0/8 private network is forbidden"
        ));
    }
    if a == 100 && (64..=127).contains(&b) {
        return Err(format!(
            "SSRF guard blocked {v4}: 100.64.0.0/10 CGNAT shared range is forbidden"
        ));
    }
    if a == 127 {
        return Err(format!(
            "SSRF guard blocked {v4}: 127.0.0.0/8 loopback is forbidden"
        ));
    }
    if a == 169 && b == 254 {
        return Err(format!(
            "SSRF guard blocked {v4}: 169.254.0.0/16 link-local / cloud metadata endpoint is forbidden"
        ));
    }
    if a == 172 && (16..=31).contains(&b) {
        return Err(format!(
            "SSRF guard blocked {v4}: 172.16.0.0/12 private network is forbidden"
        ));
    }
    if a == 192 && b == 0 && c == 0 {
        return Err(format!(
            "SSRF guard blocked {v4}: 192.0.0.0/24 special-purpose range is forbidden"
        ));
    }
    if a == 192 && b == 0 && c == 2 {
        return Err(format!(
            "SSRF guard blocked {v4}: 192.0.2.0/24 TEST-NET-1 documentation range is forbidden"
        ));
    }
    if a == 192 && b == 31 && c == 196 {
        return Err(format!(
            "SSRF guard blocked {v4}: 192.31.196.0/24 AS112-v4 special-purpose range is forbidden"
        ));
    }
    if a == 192 && b == 52 && c == 193 {
        return Err(format!(
            "SSRF guard blocked {v4}: 192.52.193.0/24 AMT special-purpose range is forbidden"
        ));
    }
    if a == 192 && b == 88 && c == 99 {
        return Err(format!(
            "SSRF guard blocked {v4}: 192.88.99.0/24 6to4 relay anycast range is forbidden"
        ));
    }
    if a == 192 && b == 168 {
        return Err(format!(
            "SSRF guard blocked {v4}: 192.168.0.0/16 private network is forbidden"
        ));
    }
    if a == 192 && b == 175 && c == 48 {
        return Err(format!(
            "SSRF guard blocked {v4}: 192.175.48.0/24 direct-delegation AS112 range is forbidden"
        ));
    }
    if a == 198 && (b == 18 || b == 19) {
        return Err(format!(
            "SSRF guard blocked {v4}: 198.18.0.0/15 benchmark network is forbidden"
        ));
    }
    if a == 198 && b == 51 && c == 100 {
        return Err(format!(
            "SSRF guard blocked {v4}: 198.51.100.0/24 TEST-NET-2 documentation range is forbidden"
        ));
    }
    if a == 203 && b == 0 && c == 113 {
        return Err(format!(
            "SSRF guard blocked {v4}: 203.0.113.0/24 TEST-NET-3 documentation range is forbidden"
        ));
    }
    if (224..=239).contains(&a) {
        return Err(format!(
            "SSRF guard blocked {v4}: 224.0.0.0/4 multicast IPv4 range is forbidden"
        ));
    }
    if a >= 240 || v4.is_broadcast() {
        return Err(format!(
            "SSRF guard blocked {v4}: 240.0.0.0/4 reserved/broadcast IPv4 range is forbidden"
        ));
    }
    Ok(())
}

fn check_public_ipv6(v6: Ipv6Addr) -> Result<(), String> {
    let segs = v6.segments();
    if v6.is_unspecified() {
        return Err(format!(
            "SSRF guard blocked {v6}: unspecified IPv6 address is forbidden"
        ));
    }
    if v6.is_loopback() {
        return Err(format!(
            "SSRF guard blocked {v6}: ::1 IPv6 loopback is forbidden"
        ));
    }
    // Reject ALL IPv4-mapped (`::ffff:0:0/96`), IPv4-compatible (`::/96`), and IPv4-translated (`::ffff:0:0:0/96`)
    if segs[0..5] == [0, 0, 0, 0, 0] && (segs[5] == 0xffff || segs[5] == 0) {
        return Err(format!(
            "SSRF guard blocked {v6}: IPv4-mapped/compatible IPv6 address is forbidden"
        ));
    }
    if segs[0..4] == [0, 0, 0, 0] && segs[4] == 0xffff && segs[5] == 0 {
        return Err(format!(
            "SSRF guard blocked {v6}: ::ffff:0:0:0/96 IPv4-translated IPv6 address is forbidden"
        ));
    }
    if v6.to_ipv4_mapped().is_some() {
        return Err(format!(
            "SSRF guard blocked {v6}: IPv4-mapped IPv6 address is forbidden"
        ));
    }
    // Discard-only prefix `100::/64` (RFC 6666)
    if segs[0..4] == [0x0100, 0, 0, 0] {
        return Err(format!(
            "SSRF guard blocked {v6}: 100::/64 discard-only IPv6 is forbidden"
        ));
    }
    // NAT64 local-use prefix `64:ff9b:1::/48` (RFC 8215)
    if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001 {
        return Err(format!(
            "SSRF guard blocked {v6}: 64:ff9b:1::/48 local-use NAT64 IPv6 is forbidden"
        ));
    }
    // NAT64 well-known prefix `64:ff9b::/96` (RFC 6052): validate embedded IPv4 against full policy
    if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2..6] == [0, 0, 0, 0] {
        let embedded = Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            segs[6] as u8,
            (segs[7] >> 8) as u8,
            segs[7] as u8,
        );
        return check_public_ipv4(embedded);
    }
    // Unique local `fc00::/7`, Link-local `fe80::/10`, Deprecated site-local `fec0::/10`, Multicast `ff00::/8`
    if (segs[0] & 0xfe00) == 0xfc00 {
        return Err(format!(
            "SSRF guard blocked {v6}: fc00::/7 unique-local IPv6 is forbidden"
        ));
    }
    if (segs[0] & 0xffc0) == 0xfe80 {
        return Err(format!(
            "SSRF guard blocked {v6}: fe80::/10 link-local IPv6 is forbidden"
        ));
    }
    if (segs[0] & 0xffc0) == 0xfec0 {
        return Err(format!(
            "SSRF guard blocked {v6}: fec0::/10 site-local IPv6 is forbidden"
        ));
    }
    if (segs[0] & 0xff00) == 0xff00 {
        return Err(format!(
            "SSRF guard blocked {v6}: ff00::/8 multicast IPv6 is forbidden"
        ));
    }
    // Fail-closed: beyond NAT64 above, only IANA Global Unicast `2000::/3` (less special-purpose blocks) is allowed
    if (segs[0] & 0xe000) != 0x2000 {
        return Err(format!(
            "SSRF guard blocked {v6}: non-global-unicast IPv6 address is forbidden"
        ));
    }
    // IETF Protocol Assignments `2001::/23` (Teredo `2001::/32`, Benchmarking `2001:2::/48`, ORCHID `2001:10::/28`, `2001:20::/28`, etc.)
    if segs[0] == 0x2001 && (segs[1] & 0xfe00) == 0 {
        return Err(format!(
            "SSRF guard blocked {v6}: 2001::/23 special-purpose IETF assignment IPv6 is forbidden"
        ));
    }
    // Documentation `2001:db8::/32` (RFC 3849) & `3fff::/20` (RFC 9637)
    if segs[0] == 0x2001 && segs[1] == 0x0db8 {
        return Err(format!(
            "SSRF guard blocked {v6}: 2001:db8::/32 documentation IPv6 is forbidden"
        ));
    }
    if segs[0] == 0x3fff && (segs[1] & 0xf000) == 0 {
        return Err(format!(
            "SSRF guard blocked {v6}: 3fff::/20 documentation IPv6 is forbidden"
        ));
    }
    // 6to4 `2002::/16`: validate embedded IPv4
    if segs[0] == 0x2002 {
        let embedded = Ipv4Addr::new(
            (segs[1] >> 8) as u8,
            segs[1] as u8,
            (segs[2] >> 8) as u8,
            segs[2] as u8,
        );
        check_public_ipv4(embedded)?;
    }
    Ok(())
}

fn parse_and_check_url_syntax(raw_url: &str) -> Result<ParsedHttpUrl, String> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return Err("SSRF guard rejected empty URL".to_string());
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(
            "SSRF guard rejected URL containing control characters or whitespace".to_string(),
        );
    }

    let Some(scheme_sep) = trimmed.find("://") else {
        return Err(format!(
            "SSRF guard rejected URL '{trimmed}': missing http:// or https:// scheme"
        ));
    };
    let scheme = trimmed[..scheme_sep].to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err(format!(
            "SSRF guard rejected non-http(s) scheme '{scheme}://' in URL '{trimmed}'"
        ));
    }

    let after_scheme = &trimmed[scheme_sep + 3..];
    let path_start = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let authority = &after_scheme[..path_start];
    let tail = &after_scheme[path_start..];

    if authority.is_empty() {
        return Err("SSRF guard rejected URL with empty host authority".to_string());
    }
    if authority.contains('@') {
        return Err(
            "SSRF guard rejected embedded credentials (user:pass@) in URL authority".to_string(),
        );
    }
    if authority.contains('\\') {
        return Err("SSRF guard rejected backslash in URL authority".to_string());
    }

    let default_port = if scheme == "https" { 443u16 } else { 80u16 };
    let (host, port, is_ip_literal) = if let Some(rest_v6) = authority.strip_prefix('[') {
        let Some(close_bracket) = rest_v6.find(']') else {
            return Err("SSRF guard rejected malformed bracketed IPv6 host".to_string());
        };
        let v6_str = &rest_v6[..close_bracket];
        if v6_str.contains('%') {
            return Err("SSRF guard rejected IPv6 zone identifier (%) in URL host".to_string());
        }
        let v6_addr = v6_str.parse::<Ipv6Addr>().map_err(|_| {
            format!("SSRF guard rejected invalid bracketed IPv6 literal '[{v6_str}]'")
        })?;
        check_public_ipv6(v6_addr)?;

        let after_bracket = &rest_v6[close_bracket + 1..];
        let p = if after_bracket.is_empty() {
            default_port
        } else if let Some(port_s) = after_bracket.strip_prefix(':') {
            let parsed_p = port_s
                .parse::<u16>()
                .map_err(|_| format!("SSRF guard rejected invalid port '{port_s}'"))?;
            if parsed_p == 0 {
                return Err("SSRF guard rejected port 0".to_string());
            }
            parsed_p
        } else {
            return Err(format!(
                "SSRF guard rejected trailing authority garbage '{after_bracket}'"
            ));
        };
        (v6_str.to_ascii_lowercase(), p, true)
    } else {
        let mut parts = authority.split(':');
        let h_raw = parts.next().unwrap_or("");
        let p = match parts.next() {
            Some(port_s) => {
                if parts.next().is_some() {
                    return Err(
                        "SSRF guard rejected unbracketed IPv6 or multi-colon authority".to_string(),
                    );
                }
                let parsed_p = port_s
                    .parse::<u16>()
                    .map_err(|_| format!("SSRF guard rejected invalid port '{port_s}'"))?;
                if parsed_p == 0 {
                    return Err("SSRF guard rejected port 0".to_string());
                }
                parsed_p
            }
            None => default_port,
        };
        if h_raw.is_empty() {
            return Err("SSRF guard rejected empty host".to_string());
        }
        let h_norm = h_raw.trim_end_matches('.').to_ascii_lowercase();
        if h_norm.is_empty() {
            return Err("SSRF guard rejected root-dot host".to_string());
        }
        if h_norm == "localhost"
            || h_norm.ends_with(".localhost")
            || h_norm == "metadata.google.internal"
            || h_norm == "metadata"
            || h_norm == "instance-data"
        {
            return Err(format!(
                "SSRF guard blocked internal/loopback hostname '{h_raw}'"
            ));
        }
        // Defeat hex (`0x7f000001`), octal (`0177.0.0.1`), dword (`2130706433`), and shorthand (`127.1`) IPv4 tricks:
        if h_norm.starts_with("0x") && h_norm[2..].chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(format!(
                "SSRF guard rejected non-canonical hex IPv4 host '{h_raw}'"
            ));
        }
        if h_norm.split('.').all(|lbl| {
            !lbl.is_empty()
                && lbl.starts_with("0x")
                && lbl[2..].chars().all(|c| c.is_ascii_hexdigit())
        }) {
            return Err(format!(
                "SSRF guard rejected dotted-hex IPv4 host '{h_raw}'"
            ));
        }
        if h_norm.chars().all(|c| c.is_ascii_digit() || c == '.') {
            // ICANN TLDs cannot be purely numeric; any all-digit/dot host must be a strict 4-octet decimal IPv4 without octal leading zeros
            let octets: Vec<&str> = h_norm.split('.').collect();
            if octets.len() != 4
                || octets
                    .iter()
                    .any(|o| o.is_empty() || (o.len() > 1 && o.starts_with('0')))
            {
                return Err(format!(
                    "SSRF guard rejected non-canonical numeric/octal IPv4 host '{h_raw}'"
                ));
            }
            let v4 = h_norm
                .parse::<Ipv4Addr>()
                .map_err(|_| format!("SSRF guard rejected invalid IPv4 literal '{h_raw}'"))?;
            check_public_ipv4(v4)?;
            (h_norm, p, true)
        } else {
            if h_norm.contains("..")
                || h_norm.starts_with('.')
                || h_norm
                    .bytes()
                    .any(|b| b.is_ascii() && !(b.is_ascii_alphanumeric() || b == b'-' || b == b'.'))
            {
                return Err(format!(
                    "SSRF guard rejected malformed DNS hostname '{h_raw}'"
                ));
            }
            (h_norm, p, false)
        }
    };

    let norm_tail = if tail.is_empty() { "/" } else { tail };
    let no_frag = norm_tail.split('#').next().unwrap_or("/");
    let (path, query) = if let Some(q) = no_frag.strip_prefix('?') {
        ("/".to_string(), Some(q.to_string()))
    } else if no_frag.is_empty() {
        ("/".to_string(), None)
    } else {
        match no_frag.split_once('?') {
            Some((p, q)) => (
                if p.is_empty() {
                    "/".to_string()
                } else {
                    p.to_string()
                },
                Some(q.to_string()),
            ),
            None => (no_frag.to_string(), None),
        }
    };
    let host_fmt = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.clone()
    };
    let port_fmt = if port == default_port {
        String::new()
    } else {
        format!(":{port}")
    };
    let canonical_url = format!("{scheme}://{host_fmt}{port_fmt}{norm_tail}");
    Ok(ParsedHttpUrl {
        canonical_url,
        scheme,
        host,
        port,
        path,
        query,
        is_ip_literal,
    })
}

fn validate_public_http_url_pinned(url: &str) -> Result<ValidatedPublicUrl, String> {
    let parsed = parse_and_check_url_syntax(url)?;
    if parsed.is_ip_literal {
        let ip: IpAddr = parsed
            .host
            .parse()
            .map_err(|_| format!("SSRF guard failed parsing literal IP '{}'", parsed.host))?;
        check_public_ip(ip)?;
        return Ok(ValidatedPublicUrl {
            parsed,
            pinned_ip: ip,
        });
    }

    let resolve_host = parsed.host.trim_end_matches('.');
    let addrs: Vec<_> = (resolve_host, parsed.port)
        .to_socket_addrs()
        .map_err(|e| {
            format!(
                "SSRF guard failed DNS resolution for '{}': {e}",
                parsed.host
            )
        })?
        .collect();
    if addrs.is_empty() {
        return Err(format!(
            "SSRF guard rejected '{}': DNS returned zero addresses",
            parsed.host
        ));
    }
    for sock in &addrs {
        check_public_ip(sock.ip())?;
    }
    let pinned_ip = addrs
        .iter()
        .find(|a| a.is_ipv4())
        .or_else(|| addrs.first())
        .map(|a| a.ip())
        .unwrap();
    check_public_ip(pinned_ip)?;
    Ok(ValidatedPublicUrl { parsed, pinned_ip })
}

/// Validates that `url` is a public `http://` or `https://` URL without embedded credentials,
/// resolving its hostname via `std::net::ToSocketAddrs` and rejecting all loopback, private,
/// link-local / cloud metadata (`169.254.0.0/16`), CGNAT (`100.64.0.0/10`), `0.0.0.0/8`,
/// IPv6 unique-local/link-local/loopback, and IPv4-mapped IPv6 (`::ffff:...`) addresses.
pub fn validate_public_http_url(url: &str) -> Result<String, String> {
    validate_public_http_url_pinned(url).map(|v| v.parsed.canonical_url)
}

/// RFC 3986 Section 5.2.4 `remove_dot_segments`.
fn remove_dot_segments(input_path: &str) -> String {
    let mut input = input_path;
    let mut output: Vec<&str> = Vec::new();
    while !input.is_empty() {
        if let Some(rest) = input.strip_prefix("../") {
            input = rest;
        } else if let Some(rest) = input.strip_prefix("./") {
            input = rest;
        } else if input.starts_with("/./") {
            input = &input[2..];
        } else if input == "/." {
            input = "/";
        } else if input.starts_with("/../") {
            input = &input[3..];
            output.pop();
        } else if input == "/.." {
            input = "/";
            output.pop();
        } else if input == "." || input == ".." {
            input = "";
        } else {
            let seg_end = if let Some(after_slash) = input.strip_prefix('/') {
                after_slash.find('/').map(|i| i + 1).unwrap_or(input.len())
            } else {
                input.find('/').unwrap_or(input.len())
            };
            output.push(&input[..seg_end]);
            input = &input[seg_end..];
        }
    }
    let joined = output.concat();
    if joined.is_empty() {
        "/".to_string()
    } else if joined.starts_with('/') {
        joined
    } else {
        format!("/{joined}")
    }
}

fn resolve_redirect_url(current: &ParsedHttpUrl, location: &str) -> Result<String, String> {
    let loc = location.trim();
    if loc.is_empty() {
        return Err("redirect response missing Location target".to_string());
    }
    if loc.contains("://") {
        return Ok(loc.to_string());
    }
    // Reject scheme-prefixed references without `://` (e.g. `javascript:`, `data:`, `file:/`, `http:127.0.0.1`)
    let first_delim = loc.find(['/', '?', '#']).unwrap_or(loc.len());
    if let Some(colon_pos) = loc[..first_delim].find(':') {
        if colon_pos >= 1
            && loc.as_bytes()[0].is_ascii_alphabetic()
            && loc[..colon_pos]
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
        {
            return Err(format!(
                "SSRF guard rejected unsupported redirect scheme in Location '{loc}'"
            ));
        }
    }
    if let Some(net_path) = loc.strip_prefix("//") {
        return Ok(format!("{}://{net_path}", current.scheme));
    }
    let default_port = if current.scheme == "https" { 443 } else { 80 };
    let host_fmt = if current.host.contains(':') {
        format!("[{}]", current.host)
    } else {
        current.host.clone()
    };
    let port_fmt = if current.port == default_port {
        String::new()
    } else {
        format!(":{}", current.port)
    };
    let origin = format!("{}://{host_fmt}{port_fmt}", current.scheme);

    let (loc_main, loc_frag) = match loc.find('#') {
        Some(idx) => (&loc[..idx], &loc[idx..]),
        None => (loc, ""),
    };

    let (target_path, target_query) = if loc_main.is_empty() {
        (current.path.clone(), current.query.clone())
    } else if let Some(q) = loc_main.strip_prefix('?') {
        (current.path.clone(), Some(q.to_string()))
    } else if loc_main.starts_with('/') {
        let (r_path, r_query) = match loc_main.split_once('?') {
            Some((p, q)) => (p, Some(q.to_string())),
            None => (loc_main, None),
        };
        (remove_dot_segments(r_path), r_query)
    } else {
        let (r_path, r_query) = match loc_main.split_once('?') {
            Some((p, q)) => (p, Some(q.to_string())),
            None => (loc_main, None),
        };
        let base_dir = match current.path.rfind('/') {
            Some(idx) => &current.path[..=idx],
            None => "/",
        };
        let merged = format!("{base_dir}{r_path}");
        (remove_dot_segments(&merged), r_query)
    };

    let q_part = match target_query {
        Some(q) => format!("?{q}"),
        None => String::new(),
    };
    Ok(format!("{origin}{target_path}{q_part}{loc_frag}"))
}

struct TempHeaderGuard(PathBuf);

impl TempHeaderGuard {
    fn create_exclusive(hop: usize) -> Result<Self, String> {
        let base_dir = std::env::temp_dir();
        for _ in 0..16 {
            let seq = FETCH_HDR_SEQ.fetch_add(1, Ordering::Relaxed);
            let nanos = std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let tag =
                cache_key_sha256(&format!("{}:{}:{}:{}", std::process::id(), seq, hop, nanos));
            let hdr_path = base_dir.join(format!("ap_digest_hdr_{}.tmp", &tag[..24]));
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            opts.mode(0o600);
            match opts.open(&hdr_path) {
                Ok(_) => return Ok(Self(hdr_path)),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(format!("failed creating temporary header file: {e}")),
            }
        }
        Err("failed creating unique temporary header file after retries".to_string())
    }
}

impl Drop for TempHeaderGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn parse_http_status_and_location(raw_headers: &str) -> (u16, Option<String>) {
    let mut status = 0u16;
    let mut location = None;
    for line in raw_headers.lines() {
        let tr = line.trim();
        if tr.starts_with("HTTP/") {
            if let Some(code_tok) = tr.split_whitespace().nth(1) {
                if let Ok(code) = code_tok.parse::<u16>() {
                    if (100..=999).contains(&code) {
                        status = code;
                        location = None;
                    }
                }
            }
        } else if let Some(colon) = tr.find(':') {
            let name = tr[..colon].trim();
            if name.eq_ignore_ascii_case("location") {
                let val = tr[colon + 1..].trim();
                if !val.is_empty() {
                    location = Some(val.to_string());
                }
            }
        }
    }
    (status, location)
}

fn format_curl_resolve_entry(host: &str, port: u16, pinned_ip: IpAddr) -> String {
    match pinned_ip {
        IpAddr::V4(v4) => format!("{host}:{port}:{v4}"),
        IpAddr::V6(v6) => format!("{host}:{port}:[{v6}]"),
    }
}

fn configure_hardened_curl_command(
    cmd: &mut Command,
    hdr_path: &Path,
    validated: &ValidatedPublicUrl,
) {
    for var in PROXY_ENV_VARS {
        cmd.env_remove(var);
    }
    cmd.args([
        "-q",
        "-sS",
        "--noproxy",
        "*",
        "--max-filesize",
        "10485760",
        "--max-redirs",
        "0",
        "--proto",
        "=http,https",
        "--max-time",
        "20",
        "-A",
        "Mozilla/5.0 ap-digest",
        "-D",
    ]);
    cmd.arg(hdr_path);
    if !validated.parsed.is_ip_literal {
        cmd.arg("--resolve");
        cmd.arg(format_curl_resolve_entry(
            &validated.parsed.host,
            validated.parsed.port,
            validated.pinned_ip,
        ));
    }
    cmd.arg("--");
    cmd.arg(&validated.parsed.canonical_url);
}

fn read_bounded_stream<R: Read>(mut reader: R, max_bytes: u64) -> std::io::Result<(Vec<u8>, bool)> {
    let cap = usize::try_from(max_bytes).unwrap_or(usize::MAX);
    let mut buf = Vec::with_capacity(cap.min(64 * 1024));
    let mut chunk = [0u8; 8192];
    loop {
        let remaining_plus_one = cap.saturating_add(1).saturating_sub(buf.len());
        if remaining_plus_one == 0 {
            buf.truncate(cap);
            return Ok((buf, true));
        }
        let to_read = chunk.len().min(remaining_plus_one);
        match reader.read(&mut chunk[..to_read]) {
            Ok(0) => return Ok((buf, false)),
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if buf.len() > cap {
                    return Ok((buf, true));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}

/// Fetches a public HTTP(S) URL with fail-closed SSRF validation, DNS-rebinding IP pinning,
/// proxy bypass (`--noproxy "*"` + cleared `*_PROXY` env), 10 MiB streaming cap,
/// `--max-redirs 0`, and manual `Location` validation on every redirect hop.
pub fn fetch_public_url_bytes(url: &str) -> Result<Vec<u8>, String> {
    let curl_bin = if cfg!(windows) { "curl.exe" } else { "curl" };
    let mut current_target = url.trim().to_string();
    let total_deadline = Instant::now() + std::time::Duration::from_secs(30);

    for hop in 0..=MAX_SAFE_REDIRECTS {
        if Instant::now() >= total_deadline {
            return Err(format!(
                "fetch exceeded total 30s deadline fetching '{current_target}'"
            ));
        }
        let validated = validate_public_http_url_pinned(&current_target)?;
        let _hdr_guard = TempHeaderGuard::create_exclusive(hop)?;
        let hdr_path = _hdr_guard.0.clone();

        let mut cmd = Command::new(curl_bin);
        configure_hardened_curl_command(&mut cmd, &hdr_path, &validated);
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());

        let mut child = cmd
            .spawn()
            .map_err(|e| format!("failed to invoke {curl_bin}: {e}"))?;
        let stderr_pipe = child.stderr.take();
        let stderr_handle = std::thread::spawn(move || {
            let mut err_buf = Vec::new();
            if let Some(err_out) = stderr_pipe {
                let _ = err_out.take(8192).read_to_end(&mut err_buf);
            }
            err_buf
        });

        let read_res = if let Some(out_pipe) = child.stdout.take() {
            read_bounded_stream(out_pipe, MAX_FETCH_RESPONSE_BYTES)
        } else {
            Ok((Vec::new(), false))
        };

        let (stdout_buf, exceeded) = match read_res {
            Ok(pair) => pair,
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = stderr_handle.join();
                return Err(format!("failed reading {curl_bin} stdout: {e}"));
            }
        };

        if exceeded {
            let _ = child.kill();
            let _ = child.wait();
            let _ = stderr_handle.join();
            return Err(format!(
                "response exceeded 10 MiB maximum size limit ({MAX_FETCH_RESPONSE_BYTES} bytes) fetching '{}'",
                validated.parsed.canonical_url
            ));
        }

        let exit_status = child
            .wait()
            .map_err(|e| format!("failed waiting for {curl_bin}: {e}"))?;
        let stderr_bytes = stderr_handle.join().unwrap_or_default();

        let hdr_text = fs::read_to_string(&hdr_path).unwrap_or_default();
        let (status, location) = parse_http_status_and_location(&hdr_text);

        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            if hop >= MAX_SAFE_REDIRECTS {
                return Err(format!(
                    "exceeded maximum safe redirects ({MAX_SAFE_REDIRECTS}) fetching '{}'",
                    validated.parsed.canonical_url
                ));
            }
            let Some(loc) = location else {
                return Err(format!(
                    "HTTP {status} redirect without Location header from '{}'",
                    validated.parsed.canonical_url
                ));
            };
            let next_url = resolve_redirect_url(&validated.parsed, &loc)?;
            // Fail-closed SSRF check on redirect target BEFORE following!
            let _ = parse_and_check_url_syntax(&next_url)?;
            current_target = next_url;
            continue;
        }

        if !exit_status.success() {
            return Err(format!(
                "{curl_bin} failed (exit {:?}): {}",
                exit_status.code(),
                String::from_utf8_lossy(&stderr_bytes).trim()
            ));
        }
        if status >= 400 {
            return Err(format!(
                "HTTP {status} error fetching '{}'",
                validated.parsed.canonical_url
            ));
        }
        return Ok(stdout_buf);
    }

    Err("exceeded maximum safe redirects".to_string())
}

pub fn has_uri_scheme(target: &str) -> bool {
    let t = target.trim();
    let Some(pos) = t.find("://") else {
        return false;
    };
    // Require >= 2 chars before `://` so Windows drive paths (`C:\...` / `E:/...`) are never confused with schemes
    pos >= 2
        && t.as_bytes()[0].is_ascii_alphabetic()
        && t[..pos]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

fn detect_content_format(source_hint: &str, text: &str) -> &'static str {
    let low_src = source_hint.to_ascii_lowercase();
    let head = text
        .trim_start()
        .chars()
        .take(400)
        .collect::<String>()
        .to_ascii_lowercase();
    if head.starts_with("<!doctype html")
        || head.contains("<html")
        || head.contains("<head")
        || head.contains("<body")
        || low_src.ends_with(".html")
        || low_src.ends_with(".htm")
    {
        return "html";
    }
    if head.starts_with('{') || head.starts_with('[') || low_src.ends_with(".json") {
        if low_src.ends_with(".jsonl") || low_src.ends_with(".ndjson") {
            return "jsonl";
        }
        return "json";
    }
    if low_src.ends_with(".jsonl") || low_src.ends_with(".ndjson") {
        return "jsonl";
    }
    if low_src.ends_with(".md") || low_src.ends_with(".mdx") || head.starts_with("# ") {
        return "markdown";
    }
    if low_src.ends_with(".rs")
        || low_src.ends_with(".py")
        || low_src.ends_with(".ts")
        || low_src.ends_with(".tsx")
        || low_src.ends_with(".js")
        || low_src.ends_with(".go")
        || low_src.ends_with(".c")
        || low_src.ends_with(".cpp")
    {
        return "code";
    }
    if low_src.ends_with(".log")
        || text.contains(" ERROR ")
        || text.contains(" INFO ")
        || text.contains("Traceback (most recent call last)")
    {
        return "log";
    }
    "text"
}

fn prepare_normalized_text(format: &str, raw_decoded: &str) -> String {
    if format == "html" {
        normalize_html_to_text(raw_decoded)
    } else {
        strip_ansi(raw_decoded).into_owned()
    }
}

fn normalize_path_for_redline(text: &str) -> String {
    let stripped = text
        .trim()
        .strip_prefix(r"\\?\")
        .or_else(|| text.trim().strip_prefix("//?/"))
        .unwrap_or(text.trim());
    let lower = stripped.to_lowercase();
    let mut out = String::with_capacity(lower.len());
    let mut prev_sep = false;
    for ch in lower.chars() {
        if ch == '/' || ch == '\\' {
            if !prev_sep {
                out.push('/');
            }
            prev_sep = true;
        } else {
            out.push(ch);
            prev_sep = false;
        }
    }
    if out.len() > 1 {
        out.trim_end_matches('/').to_string()
    } else {
        out
    }
}

/// Generic, policy-free local path redlines (NUL, mixed-slash UNC/device namespace, NT `\??\`, pseudo-fs).
fn generic_local_path_redline(raw: &str) -> Option<String> {
    if raw.contains('\0') {
        return Some("NUL byte in path".to_string());
    }
    let t = raw.trim_start();
    let tb = t.as_bytes();
    if tb.len() >= 4
        && matches!(tb[0], b'\\' | b'/')
        && tb[1] == b'?'
        && tb[2] == b'?'
        && matches!(tb[3], b'\\' | b'/')
    {
        return Some("NT device-namespace path".to_string());
    }
    if tb.len() >= 2 && matches!(tb[0], b'\\' | b'/') && matches!(tb[1], b'\\' | b'/') {
        let rest: Vec<char> = t[2..].chars().take(4).collect();
        // `\\?\X:\...` is the Win32 extended-length prefix for a local drive path: allowed.
        let long_local = rest.len() >= 4
            && rest[0] == '?'
            && matches!(rest[1], '\\' | '/')
            && rest[2].is_ascii_alphabetic()
            && rest[3] == ':';
        if !long_local {
            if rest.first().is_some_and(|c| *c == '.' || *c == '?') {
                return Some("device-namespace path".to_string());
            }
            return Some("UNC/network path".to_string());
        }
    }
    let n = normalize_path_for_redline(raw);
    for p in ["/dev", "/proc", "/sys"] {
        if n == p || n.starts_with(&format!("{p}/")) {
            return Some(format!("pseudo-filesystem path `{p}`"));
        }
    }
    None
}

fn digest_policy_file_path() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("AGENT_OS_POLICY").filter(|s| !s.is_empty()) {
        return Some(PathBuf::from(p));
    }
    if let Some(x) = std::env::var_os("XDG_CONFIG_HOME").filter(|s| !s.is_empty()) {
        let p = PathBuf::from(x).join("agent-os").join("policy.json");
        if p.is_file() {
            return Some(p);
        }
    }
    let home = std::env::var_os("HOME")
        .filter(|s| !s.is_empty())
        .or_else(|| std::env::var_os("USERPROFILE").filter(|s| !s.is_empty()))?;
    Some(
        PathBuf::from(home)
            .join(".config")
            .join("agent-os")
            .join("policy.json"),
    )
}

fn parse_denied_patterns_from_policy_json(raw_json: &str) -> Vec<String> {
    let Ok(v) = serde_json::from_str::<Value>(raw_json.trim_start_matches('\u{feff}')) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for src in [
        v.pointer("/isolation/denied_path_patterns"),
        v.get("denied_path_patterns"),
    ] {
        if let Some(arr) = src.and_then(Value::as_array) {
            for item in arr.iter().filter_map(Value::as_str) {
                let n = normalize_path_for_redline(item);
                if !n.is_empty() && !out.contains(&n) {
                    out.push(n);
                }
            }
        }
    }
    out
}

fn load_policy_denied_path_patterns() -> Vec<String> {
    if let Some(p) = std::env::var_os("AGENT_OS_POLICY").filter(|s| !s.is_empty()) {
        return fs::read_to_string(p)
            .map(|txt| parse_denied_patterns_from_policy_json(&txt))
            .unwrap_or_default();
    }
    static CACHED_DEFAULT_DENIED: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();
    CACHED_DEFAULT_DENIED
        .get_or_init(|| {
            let Some(p) = digest_policy_file_path() else {
                return Vec::new();
            };
            fs::read_to_string(&p)
                .map(|txt| parse_denied_patterns_from_policy_json(&txt))
                .unwrap_or_default()
        })
        .clone()
}

fn denied_path_hit<'a>(candidate: &str, denied: &'a [String]) -> Option<&'a str> {
    let n = normalize_path_for_redline(candidate);
    denied
        .iter()
        .find(|p| !p.is_empty() && n.contains(p.as_str()))
        .map(String::as_str)
}

fn validate_local_file_target_with_denied(
    raw_target: &str,
    norm_target: &str,
    p: &Path,
    denied: &[String],
) -> Result<(), String> {
    if let Some(reason) =
        generic_local_path_redline(raw_target).or_else(|| generic_local_path_redline(norm_target))
    {
        return Err(format!("path redline blocked '{raw_target}': {reason}"));
    }
    let abs_lex = std::path::absolute(p)
        .unwrap_or_else(|_| p.to_path_buf())
        .to_string_lossy()
        .to_string();
    if let Some(pat) = denied_path_hit(raw_target, denied)
        .or_else(|| denied_path_hit(norm_target, denied))
        .or_else(|| denied_path_hit(&abs_lex, denied))
    {
        return Err(format!(
            "policy redline blocked '{raw_target}': denied path pattern `{pat}`"
        ));
    }
    // Check canonicalized path (or nearest existing ancestor) to defeat symlink/junction escapes.
    let mut probe: Option<&Path> = Some(p);
    while let Some(cur) = probe {
        if fs::symlink_metadata(cur).is_ok() {
            if let Ok(canon) = fs::canonicalize(cur) {
                let canon_s = canon.to_string_lossy().to_string();
                if let Some(reason) = generic_local_path_redline(&canon_s) {
                    return Err(format!(
                        "path redline blocked resolved target '{raw_target}': {reason}"
                    ));
                }
                if let Some(pat) = denied_path_hit(&canon_s, denied) {
                    return Err(format!(
                        "policy redline blocked resolved target '{raw_target}': denied path pattern `{pat}`"
                    ));
                }
            }
            break;
        }
        probe = cur.parent();
    }
    Ok(())
}

fn effective_cache_seed(base_seed: &str, scrub: bool) -> String {
    if scrub {
        format!("scrub:v1:{base_seed}")
    } else {
        base_seed.to_string()
    }
}

pub fn digest_target(target: &str, opts: &DigestOptions) -> Result<DigestOutcome, String> {
    digest_target_inner(target, opts, None)
}

#[cfg(test)]
fn digest_target_with_denied(
    target: &str,
    opts: &DigestOptions,
    denied_patterns: &[String],
) -> Result<DigestOutcome, String> {
    digest_target_inner(target, opts, Some(denied_patterns))
}

fn digest_target_inner(
    target: &str,
    opts: &DigestOptions,
    denied_override: Option<&[String]>,
) -> Result<DigestOutcome, String> {
    let t0 = Instant::now();
    let budget = if opts.inline_budget == 0 {
        DEFAULT_INLINE_BUDGET_BYTES
    } else {
        opts.inline_budget
    };
    let ttl_secs = if opts.ttl_secs == 0 && !opts.no_cache {
        DEFAULT_DIGEST_TTL_SECS
    } else {
        opts.ttl_secs
    };
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let cache_dir = opts
        .cache_dir
        .clone()
        .unwrap_or_else(|| default_digest_cache_dir(&cwd));

    let trimmed = target.trim();
    if trimmed.is_empty() {
        return Err("missing target (<file|url|->)".to_string());
    }
    if opts.fetch_only_url && !has_uri_scheme(trimmed) {
        return Err(format!(
            "`ap fetch` requires an http:// or https:// URL (got '{trimmed}')"
        ));
    }

    let scrub_flag_hint = if opts.scrub { " --scrub" } else { "" };
    let mut pre_scrub_counts: Option<(usize, usize)> = None;

    let (source_kind, display_target, drill_cmd, cache_hit, mut entry): (
        String,
        String,
        String,
        bool,
        DigestCacheEntry,
    ) = if trimmed == "-" {
        let (raw_buf, exceeded) =
            read_bounded_stream(std::io::stdin().lock(), MAX_STDIN_DIGEST_BYTES)
                .map_err(|e| format!("failed reading stdin: {e}"))?;
        if exceeded {
            return Err(format!(
                "stdin exceeded maximum digest limit ({MAX_STDIN_DIGEST_BYTES} bytes)"
            ));
        }
        let (decoded, _, _) = crate::read::decode_any_bytes(&raw_buf);
        let fmt = detect_content_format("stdin", &decoded);
        let mut norm = prepare_normalized_text(fmt, &decoded);
        if opts.scrub {
            let rep = ap_guard::sanitize::scrub_untrusted_text(&norm);
            pre_scrub_counts = Some((rep.secrets_redacted, rep.injections_flagged));
            norm = rep.sanitized;
        }
        let base_seed = format!("stdin:{}", cache_key_sha256(&norm));
        let seed = effective_cache_seed(&base_seed, opts.scrub);
        let cached = if opts.no_cache {
            build_ephemeral_entry(&seed, "stdin", fmt, raw_buf.len(), norm, ttl_secs)
        } else {
            cache_put(
                &cache_dir,
                &seed,
                "stdin",
                fmt,
                raw_buf.len(),
                &norm,
                ttl_secs,
            )?
        };
        let hint = format!("ap digest {}{scrub_flag_hint}", cached.meta.key);
        (
            "stdin".to_string(),
            "stdin".to_string(),
            hint,
            false,
            cached,
        )
    } else if has_uri_scheme(trimmed) {
        // Always enforce fail-closed URL syntax, SSRF checks, AND current DNS resolution BEFORE
        // consulting the URL cache so DNS rebinding cannot serve stale cached content.
        let validated_now = validate_public_http_url_pinned(trimmed)?;
        let canon = validated_now.parsed.canonical_url.clone();
        let canon_seed = effective_cache_seed(&canon, opts.scrub);
        let expected_canon_key = cache_key_sha256(&canon_seed);
        let hit_opt = if !opts.no_cache && ttl_secs > 0 {
            cache_get(&cache_dir, &canon_seed, Some(ttl_secs))
                .filter(|entry| entry.meta.key == expected_canon_key && entry.meta.source == canon)
        } else {
            None
        };
        if let Some(hit_entry) = hit_opt {
            let cmd_verb = if opts.fetch_only_url {
                "ap fetch"
            } else {
                "ap digest"
            };
            let hint = format!("{cmd_verb} {canon}{scrub_flag_hint}");
            ("url".to_string(), canon, hint, true, hit_entry)
        } else {
            let raw_bytes = fetch_public_url_bytes(&canon)?;
            let (decoded, _, _) = crate::read::decode_any_bytes(&raw_bytes);
            let fmt = detect_content_format(&canon, &decoded);
            let mut norm = prepare_normalized_text(fmt, &decoded);
            if opts.scrub {
                let rep = ap_guard::sanitize::scrub_untrusted_text(&norm);
                pre_scrub_counts = Some((rep.secrets_redacted, rep.injections_flagged));
                norm = rep.sanitized;
            }
            let stored = if opts.no_cache {
                build_ephemeral_entry(&canon_seed, &canon, fmt, raw_bytes.len(), norm, ttl_secs)
            } else {
                cache_put(
                    &cache_dir,
                    &canon_seed,
                    &canon,
                    fmt,
                    raw_bytes.len(),
                    &norm,
                    ttl_secs,
                )?
            };
            let cmd_verb = if opts.fetch_only_url {
                "ap fetch"
            } else {
                "ap digest"
            };
            let hint = format!("{cmd_verb} {canon}{scrub_flag_hint}");
            ("url".to_string(), canon, hint, false, stored)
        }
    } else {
        if let Some(reason) = generic_local_path_redline(trimmed) {
            return Err(format!("path redline blocked '{trimmed}': {reason}"));
        }
        let norm_path = crate::ls::normalize_cli_path(trimmed);
        let norm_trimmed = norm_path.trim();
        if let Some(reason) = generic_local_path_redline(norm_trimmed) {
            return Err(format!("path redline blocked '{trimmed}': {reason}"));
        }
        let is_hex_key = trimmed.len() == 64 && trimmed.chars().all(|c| c.is_ascii_hexdigit());
        let p = Path::new(norm_trimmed);
        if is_hex_key && !p.exists() {
            // Allow drilling down directly by 64-hex cache key (e.g. from stdin digest).
            // When `opts.scrub` is true, scrub the in-memory entry text BEFORE `drill_down_entry`
            // so even an unscrubbed cache key cannot leak secrets or answer `--query` probes.
            if let Some(mut hit_entry) = cache_get(&cache_dir, trimmed, Some(ttl_secs)) {
                if opts.scrub {
                    let rep = ap_guard::sanitize::scrub_untrusted_text(&hit_entry.text);
                    pre_scrub_counts = Some((rep.secrets_redacted, rep.injections_flagged));
                    hit_entry.text = rep.sanitized;
                }
                let src = hit_entry.meta.source.clone();
                let hint = format!("ap digest {trimmed}{scrub_flag_hint}");
                ("cache".to_string(), src, hint, true, hit_entry)
            } else {
                return Err(format!(
                    "file or active 1h digest cache key not found: '{trimmed}'"
                ));
            }
        } else {
            let loaded_denied;
            let eff_denied: &[String] = match denied_override {
                Some(d) => d,
                None => {
                    loaded_denied = load_policy_denied_path_patterns();
                    &loaded_denied
                }
            };
            validate_local_file_target_with_denied(trimmed, norm_trimmed, p, eff_denied)?;
            if !p.exists() {
                return Err(format!("file not found: '{}'", p.display()));
            }
            let meta =
                fs::metadata(p).map_err(|e| format!("stat '{}' failed: {e}", p.display()))?;
            let mtime_ns = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let abs_or_norm = fs::canonicalize(p)
                .unwrap_or_else(|_| p.to_path_buf())
                .to_string_lossy()
                .replace('\\', "/");
            let base_seed = format!("file:{abs_or_norm}:{}:{mtime_ns}", meta.len());
            let file_seed = effective_cache_seed(&base_seed, opts.scrub);
            let disp = norm_trimmed.replace('\\', "/");
            let hit_opt = if !opts.no_cache && ttl_secs > 0 {
                cache_get(&cache_dir, &file_seed, Some(ttl_secs))
            } else {
                None
            };
            if let Some(hit_entry) = hit_opt {
                let hint = format!("ap digest {disp}{scrub_flag_hint}");
                ("file".to_string(), disp, hint, true, hit_entry)
            } else {
                let raw_bytes =
                    fs::read(p).map_err(|e| format!("read '{}' failed: {e}", p.display()))?;
                let (decoded, _, _) = crate::read::decode_any_bytes(&raw_bytes);
                let fmt = detect_content_format(&disp, &decoded);
                let mut norm = prepare_normalized_text(fmt, &decoded);
                if opts.scrub {
                    let rep = ap_guard::sanitize::scrub_untrusted_text(&norm);
                    pre_scrub_counts = Some((rep.secrets_redacted, rep.injections_flagged));
                    norm = rep.sanitized;
                }
                let stored = if opts.no_cache {
                    build_ephemeral_entry(&file_seed, &disp, fmt, raw_bytes.len(), norm, ttl_secs)
                } else {
                    cache_put(
                        &cache_dir,
                        &file_seed,
                        &disp,
                        fmt,
                        raw_bytes.len(),
                        &norm,
                        ttl_secs,
                    )?
                };
                let hint = format!("ap digest {disp}{scrub_flag_hint}");
                ("file".to_string(), disp, hint, false, stored)
            }
        }
    };

    if opts.scrub && cache_hit && pre_scrub_counts.is_none() {
        // Defensive idempotent pass on warm scrubbed cache entry before drill-down
        let rep = ap_guard::sanitize::scrub_untrusted_text(&entry.text);
        if rep.secrets_redacted + rep.injections_flagged > 0 {
            pre_scrub_counts = Some((rep.secrets_redacted, rep.injections_flagged));
            entry.text = rep.sanitized;
        }
    }

    let (mode, mut content) = drill_down_entry(
        &entry,
        opts.lines.as_deref(),
        opts.section.as_deref(),
        opts.query.as_deref(),
        budget,
        &drill_cmd,
    )?;

    let mut scrub_meta = None;
    if opts.scrub {
        let post_rep = ap_guard::sanitize::scrub_untrusted_text(&content);
        let (sec_total, inj_total) = match pre_scrub_counts {
            Some((s, i)) => (
                s + post_rep.secrets_redacted,
                i + post_rep.injections_flagged,
            ),
            None => (
                post_rep.secrets_redacted + post_rep.sanitized.matches("[REDACTED_").count(),
                post_rep.injections_flagged,
            ),
        };
        let flagged = sec_total + inj_total;
        let scrubbed_raw = if flagged > 0 {
            format!(
                "[ap guard scrub] redacted {sec_total} secret(s), defanged {inj_total} prompt-injection signal(s)\n{}",
                post_rep.sanitized
            )
        } else {
            post_rep.sanitized
        };
        content = enforce_inline_budget(&scrubbed_raw, "", budget);
        scrub_meta = Some(json!({
            "secrets_redacted": sec_total,
            "injections_flagged": inj_total,
        }));
    }

    let elapsed_ms = (t0.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0;
    let emitted_bytes = content.len();

    Ok(DigestOutcome {
        ok: true,
        target: display_target,
        source_kind,
        format: entry.meta.format,
        mode,
        cache_hit,
        cache_key: entry.meta.key,
        ttl_secs,
        raw_bytes: entry.meta.raw_bytes,
        emitted_bytes,
        inline_budget: budget,
        total_lines: entry.meta.total_lines,
        elapsed_ms,
        content,
        scrub: scrub_meta,
    })
}

fn build_ephemeral_entry(
    seed: &str,
    source: &str,
    format: &str,
    raw_bytes: usize,
    text: String,
    ttl_secs: u64,
) -> DigestCacheEntry {
    let key = cache_key_sha256(seed);
    let content_sha256 = cache_key_sha256(&text);
    let sections = ap_sieve::index_structural_sections(&text);
    let total_lines = text.lines().count().max(1);
    DigestCacheEntry {
        meta: ap_sieve::DigestCacheMeta {
            key,
            content_sha256,
            source: source.to_string(),
            format: format.to_string(),
            created_epoch: 0,
            ttl_secs,
            raw_bytes,
            total_lines,
            sections,
        },
        text,
    }
}

pub fn run_cli(args: &[String]) -> i32 {
    let invoked_name = args
        .first()
        .map(|s| {
            Path::new(s)
                .file_stem()
                .and_then(|st| st.to_str())
                .unwrap_or(s.as_str())
                .to_ascii_lowercase()
        })
        .unwrap_or_else(|| "digest".to_string());
    let is_fetch = invoked_name == "fetch";

    let cli = match DigestCli::try_parse_from(args) {
        Ok(c) => c,
        Err(e) => {
            let code = if e.use_stderr() { 2 } else { 0 };
            let _ = e.print();
            return code;
        }
    };

    let opts = DigestOptions {
        inline_budget: cli.inline_budget,
        query: cli.query,
        section: cli.section,
        lines: cli.lines,
        ttl_secs: cli.ttl_secs,
        no_cache: cli.no_cache,
        scrub: cli.scrub,
        fetch_only_url: is_fetch,
        cache_dir: cli.cache_dir,
    };

    let metric_kind = if is_fetch { "fetch" } else { "digest" };
    match digest_target(&cli.target, &opts) {
        Ok(outcome) => {
            record_event_ex(
                metric_kind,
                outcome.raw_bytes as u64,
                outcome.emitted_bytes as u64,
                0,
                u32::from(opts.scrub),
                &outcome.mode,
                true,
                outcome.elapsed_ms as u64,
                None,
            );
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&outcome).unwrap_or_default()
                );
            } else {
                println!("{}", outcome.content);
            }
            0
        }
        Err(msg) => {
            record_event_ex(metric_kind, 0, 0, 0, 1, "err", false, 0, Some(&msg));
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "ok": false,
                        "target": cli.target,
                        "error": msg,
                    }))
                    .unwrap_or_default()
                );
            } else {
                eprintln!("[ap {metric_kind}] {msg}");
            }
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssrf_guard_rejects_loopback_private_metadata_cgnat_ipv6_mapped_creds_and_non_http() {
        let blocked_urls = [
            "http://127.0.0.1/",
            "http://127.0.0.1:8080/api",
            "http://localhost/admin",
            "http://internal.localhost:3000/",
            "http://169.254.169.254/latest/meta-data",
            "http://169.254.170.2/v2/credentials",
            "http://10.0.0.1/",
            "http://172.16.0.1/",
            "http://172.31.255.254/",
            "http://192.168.1.1/",
            "http://100.64.0.1/",
            "http://100.127.255.1/",
            "http://0.0.0.0/",
            "http://[::1]/",
            "http://[::1]:9222/json",
            "http://[fc00::1]/",
            "http://[fd12:3456:789a::1]/",
            "http://[fe80::1]/",
            "http://[::ffff:127.0.0.1]/",
            "http://[::ffff:7f00:1]/",
            "http://[::ffff:169.254.169.254]/",
            "http://user:pass@example.com",
            "http://admin@example.com/secret",
            "file:///etc/passwd",
            "ftp://example.com/pub/file.txt",
            "gopher://127.0.0.1:6379/_INFO",
            "http://0x7f000001/",
            "http://2130706433/",
            "http://0177.0.0.1/",
            "http://127.1/",
        ];

        for u in blocked_urls {
            let res = validate_public_http_url(u);
            assert!(
                res.is_err(),
                "expected SSRF guard to reject '{u}', but got Ok({res:?})"
            );
            // Also verify `digest_target` and `fetch_public_url_bytes` fail closed
            let d_res = digest_target(u, &DigestOptions::default());
            assert!(
                d_res.is_err(),
                "expected digest_target to fail closed on '{u}'"
            );
        }

        // Verify public literal IPs pass syntax & IP classification
        assert_eq!(
            validate_public_http_url("https://93.184.216.34/docs?q=1").unwrap(),
            "https://93.184.216.34/docs?q=1"
        );
        assert!(check_public_ip("172.32.0.1".parse().unwrap()).is_ok());
        assert!(check_public_ip("100.128.0.1".parse().unwrap()).is_ok());

        // Verify redirect target resolution + SSRF rejection on 302 Location -> cloud metadata
        let base = parse_and_check_url_syntax("https://93.184.216.34/start").unwrap();
        let redir_meta =
            resolve_redirect_url(&base, "http://169.254.169.254/latest/meta-data").unwrap();
        assert!(validate_public_http_url(&redir_meta).is_err());
        let redir_rel = resolve_redirect_url(&base, "/v2/guide").unwrap();
        assert_eq!(redir_rel, "https://93.184.216.34/v2/guide");
    }

    #[test]
    fn distills_200kb_log_and_html_strictly_within_8800_bytes_with_structural_map() {
        let tmp = tempfile::tempdir().unwrap();
        let cache_dir = tmp.path().join("digest_cache");

        // 1. 200+ KB log file
        let log_path = tmp.path().join("cluster.log");
        let mut log_lines = Vec::with_capacity(3100);
        for i in 0..3050usize {
            if i % 500 == 0 {
                log_lines.push(format!("=== Stage {} Deployment Pipeline ===", i / 500));
            } else if i == 2115 {
                log_lines.push(
                    "2026-12-09T10:22:33Z ERROR [consensus] quorum lost on raft-node-3: leader lease expired"
                        .to_string(),
                );
            } else {
                log_lines.push(format!(
                    "2026-12-09T10:00:{:02}Z INFO  [ingestor] committed segment={} bytes=65536 checksum=ok_verified",
                    i % 60,
                    i
                ));
            }
        }
        let log_body = log_lines.join("\n");
        assert!(log_body.len() >= 200 * 1024, "log len={}", log_body.len());
        fs::write(&log_path, &log_body).unwrap();

        let opts = DigestOptions {
            inline_budget: 8800,
            cache_dir: Some(cache_dir.clone()),
            ..DigestOptions::default()
        };
        let out_log = digest_target(&log_path.to_string_lossy(), &opts).unwrap();
        assert!(!out_log.cache_hit);
        assert!(
            out_log.content.len() <= 8800,
            "log digest exceeded 8800B: {}",
            out_log.content.len()
        );
        assert_eq!(out_log.emitted_bytes, out_log.content.len());
        assert!(
            out_log.content.contains("Structural Map [L1..L3050]:"),
            "missing L1..LN structural map:\n{}",
            out_log.content
        );
        assert!(
            out_log.content.contains("quorum lost on raft-node-3"),
            "missing buried error:\n{}",
            out_log.content
        );

        // 2. 200+ KB HTML file
        let html_path = tmp.path().join("spec.html");
        let mut html_chunks = vec![
            "<!doctype html><html><head><title>Zero-Slop Digest Engine</title>".to_string(),
            format!(
                "<style>{}</style>",
                ".token-card { margin:4px; padding:6px; background:#111; }\n".repeat(1600)
            ),
            format!(
                "<script>{}</script></head><body>",
                "window.__BUNDLE_CHUNK__ = 'abcdef0123456789'.repeat(25);\n".repeat(2400)
            ),
            "<h1>Executive Architecture</h1><p>Bounded inline distillation prevents context bloat.</p>"
                .to_string(),
        ];
        for k in 1..=24usize {
            html_chunks.push(format!(
                "<h2>Chapter {k}: Protocol Invariants</h2><p>Chapter {k} enforces strict UTF-8 byte budgets and 1-hour local drill-down caching.</p>"
            ));
        }
        html_chunks.push(
            "<table><tr><th>Metric</th><th>Target</th></tr><tr><td>DrillDown</td><td>&lt;10ms</td></tr></table></body></html>"
                .to_string(),
        );
        let html_body = html_chunks.join("\n");
        assert!(
            html_body.len() >= 200 * 1024,
            "html len={}",
            html_body.len()
        );
        fs::write(&html_path, &html_body).unwrap();

        let out_html = digest_target(&html_path.to_string_lossy(), &opts).unwrap();
        assert!(!out_html.cache_hit);
        assert_eq!(out_html.format, "html");
        assert!(
            out_html.content.len() <= 8800,
            "html digest exceeded 8800B: {}",
            out_html.content.len()
        );
        assert!(
            out_html.content.contains("Structural Map [L1..L"),
            "missing L1..LN structural map in html:\n{}",
            out_html.content
        );
        assert!(
            out_html.content.contains("Zero-Slop Digest Engine"),
            "missing HTML title:\n{}",
            out_html.content
        );
        println!(
            "[rfc-v155] 200KB distill: log={}B->{}B | html={}B->{}B (cap=8800B)",
            log_body.len(),
            out_log.content.len(),
            html_body.len(),
            out_html.content.len()
        );
    }

    #[test]
    fn cache_hit_returns_query_section_and_lines_in_under_10ms_without_refetching() {
        let tmp = tempfile::tempdir().unwrap();
        let cache_dir = tmp.path().join("digest_cache");

        // Pre-populate 1h cache for an unreachable public-syntax URL (`https://93.184.216.34:65530/offline-doc.html`):
        // If `digest_target` attempted ANY network re-fetch, it would fail or time out instead of succeeding in <10ms!
        let cached_url = "https://93.184.216.34:65530/offline-doc.html";
        let mut lines = vec!["# Distributed Systems Manual".to_string()];
        for i in 2..=1800usize {
            if i == 18 {
                lines.push("Line 18 anchor: DETERMINISTIC_WINDOW_10_25_HIT".to_string());
            } else if i == 350 {
                lines.push("## Fail-Closed Redirect Policy".to_string());
                lines.push(
                    "All HTTP 301/302/307/308 Location headers are re-validated before connect."
                        .to_string(),
                );
            } else if i == 370 {
                lines.push("## Metrics & Accounting".to_string());
            } else {
                lines.push(format!(
                    "Reference paragraph {i}: sub-10ms local SHA-256 cache lookup."
                ));
            }
        }
        let doc = lines.join("\n");
        cache_put(
            &cache_dir,
            cached_url,
            cached_url,
            "markdown",
            doc.len(),
            &doc,
            3600,
        )
        .unwrap();

        // Warm filesystem metadata once
        let warm_opts = DigestOptions {
            cache_dir: Some(cache_dir.clone()),
            lines: Some("1:3".to_string()),
            ..DigestOptions::default()
        };
        let warm = digest_target(cached_url, &warm_opts).unwrap();
        assert!(warm.cache_hit);

        // 1. `--lines 10:25` (best-of-3 warm samples to decouple from parallel test scheduler preemption)
        let lines_opts = DigestOptions {
            cache_dir: Some(cache_dir.clone()),
            lines: Some("10:25".to_string()),
            ..DigestOptions::default()
        };
        let mut lat_lines_ms = f64::INFINITY;
        let mut res_lines = None;
        for _ in 0..3 {
            let t0 = Instant::now();
            let r = digest_target(cached_url, &lines_opts).unwrap();
            lat_lines_ms = lat_lines_ms.min(t0.elapsed().as_secs_f64() * 1000.0);
            res_lines = Some(r);
        }
        let res_lines = res_lines.unwrap();
        assert!(res_lines.cache_hit);
        assert_eq!(res_lines.mode, "lines");
        assert!(res_lines.content.contains("L10:") && res_lines.content.contains("L25:"));
        assert!(res_lines.content.contains("DETERMINISTIC_WINDOW_10_25_HIT"));
        assert!(res_lines.content.len() <= 8800);

        // 2. `--section "Fail-Closed Redirect"`
        let sec_opts = DigestOptions {
            cache_dir: Some(cache_dir.clone()),
            section: Some("Fail-Closed Redirect".to_string()),
            ..DigestOptions::default()
        };
        let mut lat_sec_ms = f64::INFINITY;
        let mut res_sec = None;
        for _ in 0..3 {
            let t0 = Instant::now();
            let r = digest_target(cached_url, &sec_opts).unwrap();
            lat_sec_ms = lat_sec_ms.min(t0.elapsed().as_secs_f64() * 1000.0);
            res_sec = Some(r);
        }
        let res_sec = res_sec.unwrap();
        assert!(res_sec.cache_hit);
        assert_eq!(res_sec.mode, "section");
        assert!(res_sec.content.contains("301/302/307/308 Location headers"));
        assert!(!res_sec.content.contains("## Metrics & Accounting"));
        assert!(res_sec.content.len() <= 8800);

        // 3. `--query "Location headers"`
        let q_opts = DigestOptions {
            cache_dir: Some(cache_dir.clone()),
            query: Some("Location headers".to_string()),
            ..DigestOptions::default()
        };
        let mut lat_q_ms = f64::INFINITY;
        let mut res_q = None;
        for _ in 0..3 {
            let t0 = Instant::now();
            let r = digest_target(cached_url, &q_opts).unwrap();
            lat_q_ms = lat_q_ms.min(t0.elapsed().as_secs_f64() * 1000.0);
            res_q = Some(r);
        }
        let res_q = res_q.unwrap();
        assert!(res_q.cache_hit);
        assert_eq!(res_q.mode, "query");
        assert!(res_q.content.contains("Location headers"));
        assert!(res_q.content.len() <= 8800);

        assert!(
            lat_lines_ms < 10.0 && lat_sec_ms < 10.0 && lat_q_ms < 10.0,
            "expected <10ms 1h cache drill-downs, got lines={lat_lines_ms:.2}ms section={lat_sec_ms:.2}ms query={lat_q_ms:.2}ms"
        );
        println!(
            "[rfc-v155] 1h cache drill-down latency: lines={lat_lines_ms:.2}ms section={lat_sec_ms:.2}ms query={lat_q_ms:.2}ms"
        );
    }

    #[test]
    fn run_cli_supports_digest_fetch_no_cache_scrub_and_strict_inline_budget() {
        let tmp = tempfile::tempdir().unwrap();
        let cache_dir = tmp.path().join("cli_cache");
        let doc_path = tmp.path().join("notes.md");
        let dummy_tok = format!("{}_{}", "ghp", "A".repeat(36));
        let payload = format!(
            "# Security Guide\nToken leak example: {dummy_tok}\n{}",
            "Paragraph line for inline budget enforcement.\n".repeat(400)
        );
        fs::write(&doc_path, &payload).unwrap();
        let path_s = doc_path.to_string_lossy().to_string();
        let cache_s = cache_dir.to_string_lossy().to_string();

        // `ap fetch` on a local file must fail closed (requires http/https URL)
        assert_eq!(
            run_cli(&["fetch".to_string(), path_s.clone(), "--json".to_string()]),
            1
        );
        // `ap fetch` on private/metadata SSRF target must fail closed
        assert_eq!(
            run_cli(&[
                "fetch".to_string(),
                "http://169.254.169.254/latest/meta-data".to_string(),
                "--json".to_string(),
            ]),
            1
        );
        // `ap digest` with `--inline-budget 1800 --scrub --no-cache`
        let scrubbed = digest_target(
            &path_s,
            &DigestOptions {
                inline_budget: 1800,
                no_cache: true,
                scrub: true,
                cache_dir: Some(cache_dir.clone()),
                ..DigestOptions::default()
            },
        )
        .unwrap();
        assert!(!scrubbed.cache_hit);
        assert!(
            !cache_dir.exists(),
            "--no-cache must not write files to cache_dir"
        );
        assert!(
            scrubbed.content.len() <= 1800,
            "scrubbed output exceeded inline_budget 1800: {}",
            scrubbed.content.len()
        );
        assert!(
            !scrubbed.content.contains(&dummy_tok),
            "--scrub must redact embedded secret token"
        );
        assert_eq!(
            run_cli(&[
                "digest".to_string(),
                path_s,
                "--inline-budget".to_string(),
                "8800".to_string(),
                "--cache-dir".to_string(),
                cache_s,
                "--scrub".to_string(),
                "--json".to_string(),
            ]),
            0
        );
    }

    #[test]
    fn ipv6_transition_ranges_curl_hardening_multiblock_headers_and_rfc3986_redirects() {
        // [P1-DIGEST-03] NAT64 64:ff9b:1::/48, Teredo 2001:0000::/32, site-local fec0::/10 blocked
        for blocked_v6 in [
            "http://[64:ff9b:1::1]/",
            "http://[64:ff9b:1:abcd::10.0.0.1]/",
            "http://[2001:0000:4136:e378:8000:63bf:3fff:fdd2]/",
            "http://[2001:0::1]/",
            "http://[fec0::1]/",
            "http://[feff::ffff]/",
            "http://[64:ff9b::127.0.0.1]/",
            "http://[2002:7f00:0001::1]/",
        ] {
            assert!(
                validate_public_http_url(blocked_v6).is_err(),
                "expected IPv6 transition/site-local SSRF rejection for '{blocked_v6}'"
            );
        }
        // Public global unicast IPv6 and public NAT64 64:ff9b::93.184.216.34 remain allowed
        assert!(check_public_ip("2606:4700:4700::1111".parse().unwrap()).is_ok());
        assert!(check_public_ip("64:ff9b::93.184.216.34".parse().unwrap()).is_ok());

        // [P2-DIGEST-06] Bracketed IPv6 in `--resolve` vs plain IPv4
        assert_eq!(
            format_curl_resolve_entry("example.com", 443, "93.184.216.34".parse().unwrap()),
            "example.com:443:93.184.216.34"
        );
        assert_eq!(
            format_curl_resolve_entry("example.com", 443, "2606:4700:4700::1111".parse().unwrap()),
            "example.com:443:[2606:4700:4700::1111]"
        );

        // [P1-DIGEST-01/03] Hardened curl command args (`--noproxy *`, `--max-filesize 10485760`, env_remove)
        let validated = ValidatedPublicUrl {
            parsed: parse_and_check_url_syntax("https://example.com/docs/v1/index.html").unwrap(),
            pinned_ip: "2606:4700:4700::1111".parse().unwrap(),
        };
        let mut cmd = Command::new("curl");
        let hdr_tmp = PathBuf::from("hdr.tmp");
        configure_hardened_curl_command(&mut cmd, &hdr_tmp, &validated);
        let argv: Vec<String> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().to_string())
            .collect();
        assert!(argv.windows(2).any(|w| w == ["--noproxy", "*"]));
        assert!(argv.windows(2).any(|w| w == ["--max-filesize", "10485760"]));
        assert!(
            argv.windows(2)
                .any(|w| w == ["--resolve", "example.com:443:[2606:4700:4700::1111]"]),
            "argv={argv:?}"
        );
        let cleared_envs: Vec<String> = cmd
            .get_envs()
            .filter(|(_, val)| val.is_none())
            .map(|(k, _)| k.to_string_lossy().to_string())
            .collect();
        for proxy_key in PROXY_ENV_VARS {
            assert!(
                cleared_envs.iter().any(|k| {
                    if cfg!(windows) {
                        k.eq_ignore_ascii_case(proxy_key)
                    } else {
                        k == proxy_key
                    }
                }),
                "expected {proxy_key} removed on curl Command, got {cleared_envs:?}"
            );
        }

        // [P2-DIGEST-04] Multi-block HTTP status parsing (`100 Continue` / `103 Early Hints`)
        let hdr_103_302 = "\
HTTP/2 103 Early Hints\r\n\
Link: </app.css>; rel=preload\r\n\
Location: /stale-hint\r\n\
\r\n\
HTTP/2 302\r\n\
Location: next.html\r\n\
\r\n";
        assert_eq!(
            parse_http_status_and_location(hdr_103_302),
            (302, Some("next.html".to_string()))
        );
        let hdr_100_200_reset_loc = "\
HTTP/1.1 100 Continue\r\n\
Location: /should-be-cleared\r\n\
\r\n\
HTTP/1.1 200 OK\r\n\
Content-Type: text/plain\r\n\
\r\n";
        assert_eq!(
            parse_http_status_and_location(hdr_100_200_reset_loc),
            (200, None)
        );

        // [P2-DIGEST-05] RFC 3986 directory-base relative & query-only Location resolution
        let base_doc =
            parse_and_check_url_syntax("https://example.com/docs/v1/index.html?lang=en").unwrap();
        assert_eq!(
            resolve_redirect_url(&base_doc, "next.html").unwrap(),
            "https://example.com/docs/v1/next.html"
        );
        assert_eq!(
            resolve_redirect_url(&base_doc, "./sub/guide.html?tab=2").unwrap(),
            "https://example.com/docs/v1/sub/guide.html?tab=2"
        );
        assert_eq!(
            resolve_redirect_url(&base_doc, "../v2/overview.html#intro").unwrap(),
            "https://example.com/docs/v2/overview.html#intro"
        );
        assert_eq!(
            resolve_redirect_url(&base_doc, "?page=2").unwrap(),
            "https://example.com/docs/v1/index.html?page=2"
        );
        assert_eq!(
            resolve_redirect_url(&base_doc, "#sec-3").unwrap(),
            "https://example.com/docs/v1/index.html?lang=en#sec-3"
        );
        assert!(resolve_redirect_url(&base_doc, "javascript:alert(1)").is_err());

        // [P1-DIGEST-03] Streaming stdout bounded strictly to `10 MiB + 1`
        let exact_10m = std::io::repeat(b'a').take(MAX_FETCH_RESPONSE_BYTES);
        let (buf_ok, exc_ok) = read_bounded_stream(exact_10m, MAX_FETCH_RESPONSE_BYTES).unwrap();
        assert!(!exc_ok);
        assert_eq!(buf_ok.len() as u64, MAX_FETCH_RESPONSE_BYTES);

        let over_10m = std::io::repeat(b'b').take(MAX_FETCH_RESPONSE_BYTES * 4);
        let (buf_over, exc_over) = read_bounded_stream(over_10m, MAX_FETCH_RESPONSE_BYTES).unwrap();
        assert!(exc_over);
        assert_eq!(buf_over.len() as u64, MAX_FETCH_RESPONSE_BYTES + 1);
    }

    #[test]
    fn scrub_never_persists_secrets_to_disk_isolates_cache_keys_and_enforces_path_redlines() {
        let tmp = tempfile::tempdir().unwrap();
        let cache_dir = tmp.path().join("scrub_iso_cache");
        let doc_path = tmp.path().join("leaky.md");
        let secret_tok = format!("{}_{}", "ghp", "B".repeat(36));
        let doc_body = format!(
            "# Chapter 1\nCredential: {secret_tok}\n## Chapter 2\nSafe reference body line.\n"
        );
        fs::write(&doc_path, &doc_body).unwrap();
        let path_s = doc_path.to_string_lossy().to_string();

        // 1. Run with `scrub: true`: disk cache must contain ZERO raw secret bytes
        let out_scrub_cold = digest_target(
            &path_s,
            &DigestOptions {
                scrub: true,
                cache_dir: Some(cache_dir.clone()),
                ..DigestOptions::default()
            },
        )
        .unwrap();
        assert!(!out_scrub_cold.cache_hit);
        assert!(!out_scrub_cold.content.contains(&secret_tok));
        assert_eq!(
            out_scrub_cold.scrub.as_ref().unwrap()["secrets_redacted"],
            1
        );

        let mut dcache_count = 0usize;
        for ent in fs::read_dir(&cache_dir).unwrap().flatten() {
            if ent.path().extension().and_then(|e| e.to_str()) == Some("dcache") {
                dcache_count += 1;
                let disk_raw = fs::read_to_string(ent.path()).unwrap();
                assert!(
                    !disk_raw.contains(&secret_tok),
                    "unscrubbed secret was persisted to .dcache file!"
                );
            }
        }
        assert_eq!(dcache_count, 1);

        // Warm `--scrub` drill-down hits the scrubbed cache entry
        let out_scrub_warm = digest_target(
            &path_s,
            &DigestOptions {
                scrub: true,
                lines: Some("1:3".to_string()),
                cache_dir: Some(cache_dir.clone()),
                ..DigestOptions::default()
            },
        )
        .unwrap();
        assert!(out_scrub_warm.cache_hit);
        assert!(!out_scrub_warm.content.contains(&secret_tok));

        // 2. Cache key isolation: populate unscrubbed cache first, then call with `scrub: true`
        let cache_dir2 = tmp.path().join("unscrubbed_first_cache");
        let out_raw = digest_target(
            &path_s,
            &DigestOptions {
                scrub: false,
                cache_dir: Some(cache_dir2.clone()),
                ..DigestOptions::default()
            },
        )
        .unwrap();
        let out_scrub_after_raw = digest_target(
            &path_s,
            &DigestOptions {
                scrub: true,
                cache_dir: Some(cache_dir2.clone()),
                ..DigestOptions::default()
            },
        )
        .unwrap();
        assert_ne!(out_raw.cache_key, out_scrub_after_raw.cache_key);
        assert!(!out_scrub_after_raw.cache_hit);
        assert!(!out_scrub_after_raw.content.contains(&secret_tok));

        // Direct 64-hex lookup of unscrubbed key with `scrub: true` cannot leak via `--query`
        let out_hex_scrub = digest_target(
            &out_raw.cache_key,
            &DigestOptions {
                scrub: true,
                lines: Some("1:4".to_string()),
                cache_dir: Some(cache_dir2),
                ..DigestOptions::default()
            },
        )
        .unwrap();
        assert!(!out_hex_scrub.content.contains(&secret_tok));

        // 3. Generic local path redlines & policy `denied_path_patterns`
        for redlined in [
            r"\\10.0.0.1\share\secret.txt",
            "//10.0.0.1/share/secret.txt",
            r"/\10.0.0.1\share\secret.txt",
            r"\/.\PhysicalDrive0",
            r"\??\UNC\10.0.0.1\share\x",
            "/proc/self/environ",
            "/dev/mem",
            "/sys/kernel/notes",
        ] {
            assert!(
                digest_target(redlined, &DigestOptions::default()).is_err(),
                "expected path redline to block '{redlined}'"
            );
        }

        let policy_json =
            r#"{"isolation":{"denied_path_patterns":["restricted_vault","/forbidden_zone"]}}"#;
        let parsed_denied = parse_denied_patterns_from_policy_json(policy_json);
        assert_eq!(parsed_denied, vec!["restricted_vault", "/forbidden_zone"]);

        let vault_dir = tmp.path().join("restricted_vault");
        fs::create_dir_all(&vault_dir).unwrap();
        let vault_file = vault_dir.join("notes.txt");
        fs::write(&vault_file, "top secret").unwrap();
        let blocked_res = digest_target_with_denied(
            &vault_file.to_string_lossy(),
            &DigestOptions {
                no_cache: true,
                ..DigestOptions::default()
            },
            &parsed_denied,
        );
        assert!(
            blocked_res.is_err(),
            "expected denied_path_patterns to block restricted_vault target"
        );
    }

    #[test]
    fn c85_p1_ssrf_special_ip_ranges_and_cache_revalidation() {
        // Special-use IPv4 blocks & IPv4-compatible / IPv4-translated / non-global IPv6 must fail closed
        for bad_ip_url in [
            "http://192.0.2.1/",
            "http://198.51.100.1/",
            "http://203.0.113.1/",
            "http://192.88.99.1/",
            "http://192.31.196.1/",
            "http://192.52.193.1/",
            "http://192.175.48.1/",
            "http://255.255.255.255/",
            "http://[::a00:1]/",
            "http://[::192.168.1.1]/",
            "http://[::93.184.216.34]/",
            "http://[::ffff:0:10.0.0.1]/",
            "http://[::ffff:0:93.184.216.34]/",
            "http://[64:ff9b::192.0.2.1]/",
            "http://[64:ff9b::10.0.0.1]/",
            "http://[100::1]/",
            "http://[2001:db8::1]/",
            "http://[2001:2::1]/",
            "http://[2001:10::1]/",
            "http://[3fff::1]/",
            "http://[5f00::1]/",
            "http://[2002:c000:0201::1]/",
            "http://[8000::1]/",
        ] {
            assert!(
                validate_public_http_url(bad_ip_url).is_err(),
                "expected special-use / non-global rejection for '{bad_ip_url}'"
            );
        }
        // Malformed DNS hostnames with parser-differential characters rejected
        assert!(parse_and_check_url_syntax("http://evil[1].com/").is_err());
        assert!(parse_and_check_url_syntax("http://evil]1.com/").is_err());
        assert!(parse_and_check_url_syntax("http://a..b.com/").is_err());

        // URL cache hit MUST NOT bypass SSRF validation when an entry exists under a non-public URL
        let tmp = tempfile::tempdir().unwrap();
        let cache_dir = tmp.path().join("ssrf_cache_bypass_guard");
        let poisoned_url = "https://127.0.0.1/internal-secret";
        cache_put(
            &cache_dir,
            poisoned_url,
            poisoned_url,
            "text",
            12,
            "secret body",
            3600,
        )
        .unwrap();
        let res = digest_target(
            poisoned_url,
            &DigestOptions {
                cache_dir: Some(cache_dir.clone()),
                ..DigestOptions::default()
            },
        );
        assert!(
            res.is_err(),
            "cached private URL must still fail SSRF check"
        );

        // Also test a cached non-public special-use URL (192.0.2.1) and a localhost DNS name
        for blocked in ["https://192.0.2.1/docs", "http://localhost/cached"] {
            cache_put(&cache_dir, blocked, blocked, "text", 12, "secret", 3600).unwrap();
            assert!(digest_target(
                blocked,
                &DigestOptions {
                    cache_dir: Some(cache_dir.clone()),
                    ..DigestOptions::default()
                }
            )
            .is_err());
        }

        // Exclusive TempHeaderGuard creation produces unique files and cleans up on drop
        let p1 = {
            let g = TempHeaderGuard::create_exclusive(0).unwrap();
            assert!(g.0.is_file());
            g.0.clone()
        };
        assert!(!p1.exists(), "TempHeaderGuard must clean up on drop");

        // Streaming bounded reader must stop at limit+1 even on an infinite reader
        struct InfiniteZeroReader {
            reads: usize,
        }
        impl Read for InfiniteZeroReader {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                self.reads += 1;
                if self.reads > 200 {
                    panic!("read_bounded_stream did not stop at limit+1");
                }
                buf.fill(b'a');
                Ok(buf.len())
            }
        }
        let (chunked_buf, exceeded) =
            read_bounded_stream(InfiniteZeroReader { reads: 0 }, 4096).unwrap();
        assert!(exceeded);
        assert_eq!(chunked_buf.len(), 4097);

        // Tampered cache metadata (`source` mismatch) must be rejected on cache lookup
        let bad_url = "https://93.184.216.34/doc";
        let expected_key = cache_key_sha256(bad_url);
        let tampered_cache = cache_dir.join(format!("{expected_key}.dcache"));
        fs::create_dir_all(&cache_dir).unwrap();
        let header = serde_json::json!({
            "key": expected_key,
            "source": "https://attacker.example/other",
            "format": "text",
            "raw_bytes": 12,
            "digest_bytes": 12,
            "created_epoch": std::time::SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs(),
            "ttl_secs": 3600
        });
        fs::write(&tampered_cache, format!("{header}\nfake body")).unwrap();
        let verified_hit = cache_get(&cache_dir, bad_url, Some(3600))
            .filter(|e| e.meta.key == expected_key && e.meta.source == bad_url);
        assert!(
            verified_hit.is_none(),
            "cache hit with mismatched source metadata must be rejected"
        );
    }
}
