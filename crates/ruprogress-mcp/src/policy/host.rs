//! Hostname grammar shared by every config host surface.

use std::net::IpAddr;

/// Hostname grammar shared by every config host surface: dot-separated
/// labels of letters, digits, hyphens, and underscores (internal names),
/// no empty or hyphen-edged label, or an IP literal (bracketed or bare).
/// Anything else — sub-delimiters, percent-encoding, wildcards — can
/// launder a secret-bearing component into a stored, logged, or
/// client-emitted value and is rejected.
pub(crate) fn is_valid_hostname(host: &str) -> bool {
    // Brackets are IP-literal syntax only, never a domain wrapper.
    if let Some(inner) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        return inner.parse::<IpAddr>().is_ok();
    }
    if host.parse::<IpAddr>().is_ok() {
        return true;
    }
    let name = host.strip_suffix('.').unwrap_or(host);
    // WHATWG ends-in-a-number: a final label that is all digits or a
    // `0x` hex form (bare `0x` included) makes the whole host an IPv4
    // spelling, not a hostname (`127.000.0.1`, `127.1`, `0x7f000001`,
    // `example.123`). Only the canonical dotted quad, without a
    // trailing dot, may pass; anything else could never match a
    // candidate's normalised host. `example.com.` stays a hostname.
    let numeric_label = |label: &str| {
        !label.is_empty()
            && (label.bytes().all(|b| b.is_ascii_digit())
                || label
                    .strip_prefix("0x")
                    .or_else(|| label.strip_prefix("0X"))
                    .is_some_and(|hex| hex.bytes().all(|b| b.is_ascii_hexdigit())))
    };
    if name.rsplit('.').next().is_some_and(numeric_label) {
        return !host.ends_with('.')
            && name
                .parse::<std::net::Ipv4Addr>()
                .is_ok_and(|ip| ip.to_string() == name);
    }
    !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        })
}

/// The raw port component of an authority (`host:port` or
/// `[ip]:port`), or `None` when no port separator is present. Raw,
/// because a present-but-empty or malformed port is normalised away
/// by URL/authority parsing yet reads as unspecified downstream.
pub(crate) fn raw_port(authority: &str) -> Option<&str> {
    authority
        .strip_prefix('[')
        .and_then(|a| a.split_once(']'))
        .map_or_else(
            || authority.rsplit_once(':').map(|(_, port)| port),
            |(_, rest)| rest.strip_prefix(':'),
        )
}

/// A present port component must be a nonzero TCP port, digits only;
/// empty or malformed reads as unspecified (match-any-port)
/// downstream.
pub(crate) fn is_valid_port(raw: &str) -> bool {
    !raw.is_empty()
        && raw.bytes().all(|b| b.is_ascii_digit())
        && raw.parse::<u16>().is_ok_and(|port| port != 0)
}

/// The IP literal a host component names, bracketed or bare, in
/// canonical form: non-canonical spellings (`127.000.0.1`,
/// `0:0:0:0:0:0:0:1`) parse to the same address a candidate's
/// normalised host carries, so storing this form is what makes an
/// allowlist entry matchable.
pub(crate) fn canonical_ip(host: &str) -> Option<IpAddr> {
    let inner = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    inner.parse().ok()
}

/// WHATWG host serialisation of an IP literal: the form `Url` and
/// browsers carry (`::ffff:127.0.0.1` serialises as `::ffff:7f00:1`),
/// unlike Rust's `Display`. Stored allowlist/pattern forms must use
/// this or they can never match a candidate. IPv6 is bracketed only
/// when `bracket_v6` (a port follows, or the candidate form).
pub(crate) fn canonical_ip_form(ip: IpAddr, bracket_v6: bool) -> String {
    let raw = match ip {
        IpAddr::V6(v6) => format!("http://[{v6}]/"),
        IpAddr::V4(v4) => format!("http://{v4}/"),
    };
    let host = url::Url::parse(&raw)
        .ok()
        .and_then(|url| url.host_str().map(str::to_string))
        .unwrap_or_else(|| ip.to_string());
    if bracket_v6 {
        host
    } else {
        host.trim_start_matches('[')
            .trim_end_matches(']')
            .to_string()
    }
}
