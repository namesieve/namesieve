//! Validation and normalization of domain names.

use idna::AsciiDenyList;
use idna::uts46::{DnsLength, Hyphens, Uts46};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Longest name that Pi-hole accepts, in bytes.
const MAX_NAME: usize = 255;
/// Longest label, in bytes.
const MAX_LABEL: usize = 63;
/// Longest text of a name before the change to ASCII, in bytes. One character can have 4 bytes.
const MAX_TEXT: usize = 4 * (MAX_NAME + 1);

/// The text is not a valid domain name.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid domain name: {0:?}")]
pub struct DomainError(String);

/// Return the form that is used for all lookups: lower case, punycode, and no trailing dot.
pub fn normalize(name: &str) -> Result<String, DomainError> {
    let bare = name.strip_suffix('.').unwrap_or(name);
    to_ascii(bare).filter(|n| is_valid(n, false)).ok_or_else(|| DomainError(name.to_owned()))
}

/// Change a name to lower case ASCII. The result can still be an invalid name.
pub(crate) fn to_ascii(name: &str) -> Option<String> {
    // The change can make a text many times larger, so do not do it for a text that is too long.
    if name.len() > MAX_TEXT {
        return None;
    }
    if name.is_ascii() {
        return Some(name.to_ascii_lowercase());
    }
    Uts46::new()
        .to_ascii(name.as_bytes(), AsciiDenyList::EMPTY, Hyphens::Allow, DnsLength::Ignore)
        .ok()
        .map(|n| n.into_owned())
}

/// Check a lower case ASCII name with the same rules as Pi-hole.
///
/// Pi-hole rejects a hyphen only at the start of the last label and at the end of the name.
pub(crate) fn is_valid(name: &str, need_dot: bool) -> bool {
    if name.is_empty() || name.len() > MAX_NAME || name.ends_with('-') {
        return false;
    }
    let valid_char = |b: u8| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_');
    let mut labels = 0;
    let mut last = "";
    for label in name.split('.') {
        if label.is_empty() || label.len() > MAX_LABEL || !label.bytes().all(valid_char) {
            return false;
        }
        labels += 1;
        last = label;
    }
    !last.starts_with('-') && (labels > 1 || !need_dot)
}

/// If the dot at byte `at` is part of a label. The text shows it as `\.`, with an odd number of
/// backslashes before the dot.
fn is_escaped_dot(text: &str, at: usize) -> bool {
    let slashes = text.as_bytes()[..at].iter().rev().take_while(|b| **b == b'\\').count();
    slashes % 2 == 1
}

/// If `name` is `zone` or a name below it. A dot inside a label does not separate two labels.
///
/// Use this function for each check of a name against a domain. A text check sees the name
/// `x\.cdn.example` below `cdn.example`, but it is below `example`.
pub fn is_within(name: &str, zone: &str) -> bool {
    name.strip_suffix(zone)
        .is_some_and(|rest| rest.is_empty() || rest.ends_with('.') && !is_escaped_dot(name, rest.len() - 1))
}

/// The name without its first label, or `None` for a name of one label.
pub fn parent(name: &str) -> Option<&str> {
    let mut from = 0;
    while let Some(at) = name[from..].find('.') {
        let at = from + at;
        if !is_escaped_dot(name, at) {
            return Some(&name[at + 1..]);
        }
        from = at + 1;
    }
    None
}

/// Reverse zones of addresses that are not on the internet (RFC 6303 and RFC 7793).
///
/// They have no signatures, and an upstream answers them from its own data.
pub fn is_private_reverse(name: &str) -> bool {
    const ZONES: [&str; 22] = [
        "0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa",
        "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa",
        "0.in-addr.arpa",
        "10.in-addr.arpa",
        "127.in-addr.arpa",
        "255.255.255.255.in-addr.arpa",
        "168.192.in-addr.arpa",
        "254.169.in-addr.arpa",
        "2.0.192.in-addr.arpa",
        "100.51.198.in-addr.arpa",
        "113.0.203.in-addr.arpa",
        "c.f.ip6.arpa",
        "d.f.ip6.arpa",
        "8.e.f.ip6.arpa",
        "9.e.f.ip6.arpa",
        "a.e.f.ip6.arpa",
        "b.e.f.ip6.arpa",
        "c.e.f.ip6.arpa",
        "d.e.f.ip6.arpa",
        "e.e.f.ip6.arpa",
        "f.e.f.ip6.arpa",
        "8.b.d.0.1.0.0.2.ip6.arpa",
    ];
    let within = |zone: &str| is_within(name, zone);
    let range = |second: std::ops::RangeInclusive<u8>, first: &str| {
        second.into_iter().any(|n| within(&format!("{n}.{first}.in-addr.arpa")))
    };
    ZONES.iter().any(|zone| within(zone)) || range(16..=31, "172") || range(64..=127, "100")
}

/// If an IPv4 address is not on the internet, or it cannot be the address of a host.
fn is_private_v4(ip: Ipv4Addr) -> bool {
    let [first, second, third, last] = ip.octets();
    let shared = first == 100 && (64..=127).contains(&second);
    // `192.0.0.0/24` is for the IETF. Four addresses of it must work: 9 and 10 are reachable (RFC 7723, RFC 8155), and 170 and 171
    // are `ipv4only.arpa` (RFC 7050, RFC 8880), which DNS64 and 464XLAT clients need.
    let ietf = (first, second, third) == (192, 0, 0) && !matches!(last, 9 | 10 | 170 | 171);
    // Benchmark, multicast, reserved and broadcast (`240.0.0.0/4`).
    let other = first == 198 && matches!(second, 18 | 19) || first >= 224;
    first == 0 || ip.is_loopback() || ip.is_private() || ip.is_link_local() || shared || ietf || other
}

/// The IPv4 addresses that an IPv6 address contains: a mapped, compatible, translated (SIIT),
/// NAT64 (`64:ff9b::/96`), 6to4 (`2002::/16`), ISATAP or Teredo (`2001::/32`) address.
/// The forms can be nested, for example ISATAP in a 6to4 prefix. Each form counts.
fn embedded_v4(ip: Ipv6Addr) -> Vec<Ipv4Addr> {
    let low = Ipv4Addr::from_bits(ip.to_bits() as u32);
    let segments = ip.segments();
    let mut found = Vec::new();
    // The forms can be nested, so check all of them.
    if matches!(segments, [0x64, 0xff9b, 0, 0, 0, 0, ..] | [0, 0, 0, 0, 0xffff, 0, ..]) {
        found.push(low);
    }
    if segments[0] == 0x2002 {
        found.push(Ipv4Addr::from_bits((ip.to_bits() >> 80) as u32));
    }
    // The prefix is free. The interface identifier has the IPv4 address (RFC 5214).
    if matches!(segments, [_, _, _, _, 0 | 0x200, 0x5efe, ..]) {
        found.push(low);
    }
    // The server and the client (obfuscated with xor) of RFC 4380.
    if let [0x2001, 0, s1, s2, _, _, c1, c2] = segments {
        found.push(Ipv4Addr::from_bits(u32::from(s1) << 16 | u32::from(s2)));
        found.push(Ipv4Addr::from_bits(!(u32::from(c1) << 16 | u32::from(c2))));
    }
    found.extend(ip.to_ipv4());
    found
}

/// If an address is not on the internet: this host, the home, a link, or a range that no host
/// can have (multicast, reserved).
///
/// An IPv6 address that contains an IPv4 address counts as private if one of the IPv4 addresses
/// is private. See `embedded_v4` for the forms.
pub fn is_private_address(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => is_private_v4(ip),
        IpAddr::V6(ip) => {
            let segments = ip.segments();
            // The NAT64 of a local network (RFC 8215), the benchmark range `2001:2::/48`
            // (RFC 5180), multicast, unique local, link-local (`fe80::/10`) and the old
            // site-local range (`fec0::/10`).
            let own = matches!(segments, [0x64, 0xff9b, 1, ..] | [0x2001, 2, 0, ..])
                || ip.is_multicast()
                || ip.is_unique_local()
                || segments[0] & 0xffc0 == 0xfe80
                || segments[0] & 0xffc0 == 0xfec0;
            own || embedded_v4(ip).into_iter().any(is_private_v4)
        }
    }
}

/// The name of the PTR record of an address.
pub fn reverse_name(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, c, d] = ip.octets();
            format!("{d}.{c}.{b}.{a}.in-addr.arpa")
        }
        IpAddr::V6(ip) => {
            let nibbles = ip.octets().into_iter().rev().map(|o| format!("{:x}.{:x}.", o & 15, o >> 4));
            nibbles.collect::<String>() + "ip6.arpa"
        }
    }
}

/// The address of a reverse name, if the name is complete. `name` is normalized.
pub fn reverse_address(name: &str) -> Option<IpAddr> {
    if let Some(rest) = name.strip_suffix(".in-addr.arpa") {
        let labels: Vec<&str> = rest.split('.').collect();
        let octets: Vec<u8> = labels.iter().rev().map(|l| l.parse().ok()).collect::<Option<_>>()?;
        let octets: [u8; 4] = octets.try_into().ok()?;
        // One text for each address.
        return Some(IpAddr::from(octets)).filter(|ip| reverse_name(*ip) == name);
    }
    let digits = name.strip_suffix(".ip6.arpa")?;
    let mut bits = 0u128;
    let mut count = 0;
    for label in digits.split('.').rev() {
        let [digit] = label.as_bytes() else { return None };
        bits = bits << 4 | u128::from(char::from(*digit).to_digit(16)?);
        count += 1;
    }
    (count == 32).then(|| IpAddr::from(bits.to_be_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reverse_names_have_their_address() {
        for ip in ["192.0.2.7", "198.51.100.70", "2001:db8::1", "fd00::abcd"] {
            let ip: IpAddr = ip.parse().unwrap();
            assert_eq!(reverse_address(&reverse_name(ip)), Some(ip));
        }
        for name in [
            "7.2.0.192.in-addr.arpa",
            "2.0.192.in-addr.arpa",
            "07.2.0.192.in-addr.arpa",
            "1.ip6.arpa",
            "a.example",
        ] {
            let found = reverse_address(name);
            assert_eq!(found.is_some(), name == "7.2.0.192.in-addr.arpa", "{name}");
        }
    }

    #[test]
    fn more_forms_of_private_addresses() {
        let private = |ip: &str| is_private_address(ip.parse().unwrap());
        for ip in [
            // SIIT, ISATAP (with and without the local flag, any prefix), Teredo (client and server).
            "::ffff:0:192.168.1.1",
            "::5efe:192.168.1.1",
            "::200:5efe:10.0.0.1",
            "2001:db8:1:2:0:5efe:10.0.0.1",
            "2001:0:4136:e378:8000:63bf:3f57:fefe",
            "2001:0:c0a8:101:8000:63bf:34ff:8efa",
            "192.0.0.1",
            "192.0.0.255",
            "198.18.0.1",
            "198.19.255.255",
            "224.0.0.1",
            "239.255.255.250",
            "240.0.0.1",
            "255.255.255.255",
            "ff02::1",
            "ff00::",
            "::ffff:198.18.0.1",
            "2002:808:808::5efe:192.168.1.1",
            "2001:0:4136:e378:0:5efe:3f57:fefe",
            "2001:2::1",
            "2001:2:0:ffff::1",
        ] {
            assert!(private(ip), "{ip}");
        }
        for ip in [
            "::ffff:0:8.8.8.8",
            "::5efe:8.8.8.8",
            "2001:db8:1:2:0:5efe:8.8.8.8",
            "2001:0:4136:e378:8000:63bf:34ff:8efa",
            "192.0.0.9",
            "192.0.0.10",
            "192.0.0.170",
            "192.0.0.171",
            "64:ff9b::192.0.0.170",
            "64:ff9b::192.0.0.171",
            "2001:3::1",
            "2001:2:1::1",
            "192.0.1.1",
            "198.17.255.255",
            "198.20.0.0",
            "223.255.255.255",
            "8.8.8.8",
            "2001:4860:4860::8888",
            "2001:1::1",
            "fe00::1",
        ] {
            assert!(!private(ip), "{ip}");
        }
    }

    #[test]
    fn private_addresses() {
        let private = |ip: &str| is_private_address(ip.parse().unwrap());
        for ip in
            ["0.0.0.0", "10.0.0.1", "100.64.0.1", "100.127.255.255", "127.0.0.2", "169.254.0.1", "172.31.0.1"]
        {
            assert!(private(ip) && private(&format!("::ffff:{ip}")), "{ip}");
        }
        for ip in [
            "192.168.0.1",
            "::",
            "::1",
            "::192.168.0.1",
            "fc00::1",
            "fd12::1",
            "fe80::1",
            "febf::1",
            "fec0::1",
            "64:ff9b::192.168.1.1",
            "64:ff9b:1::1",
            "2002:c0a8:101::1",
        ] {
            assert!(private(ip), "{ip}");
        }
        for ip in [
            "100.63.0.1",
            "100.128.0.1",
            "172.32.0.1",
            "192.0.2.1",
            "::ffff:192.0.2.1",
            "64:ff9b::192.0.2.1",
            "2002:c000:201::1",
            "2001:db8::1",
        ] {
            assert!(!private(ip), "{ip}");
        }
    }

    #[test]
    fn makes_reverse_names() {
        let name = |ip: &str| reverse_name(ip.parse().unwrap());
        assert_eq!(name("192.0.2.10"), "10.2.0.192.in-addr.arpa");
        let zeros = "0.".repeat(22);
        assert_eq!(name("2001:db8::a1"), format!("1.a.{zeros}8.b.d.0.1.0.0.2.ip6.arpa"));
    }

    #[test]
    fn normalizes_names() {
        assert_eq!(normalize("ADS.Example.COM.").unwrap(), "ads.example.com");
        assert_eq!(normalize("bücher.example").unwrap(), "xn--bcher-kva.example");
        assert_eq!(normalize("_dmarc.example.com").unwrap(), "_dmarc.example.com");
    }

    #[test]
    fn rejects_invalid_names() {
        for n in
            ["", ".", "a..example", "exa mple.com", "a.-example", "a.example-", "a.example..", "x/y.example"]
        {
            assert!(normalize(n).is_err(), "{n}");
        }
    }

    #[test]
    fn limits_label_and_name_length() {
        assert!(normalize(&format!("{}.example", "a".repeat(64))).is_err());
        assert!(normalize(&format!("{}.example", "a".repeat(63))).is_ok());
        let long = format!("{}example", "a.".repeat(124));
        assert_eq!(long.len(), 255);
        assert!(normalize(&long).is_ok());
        assert!(normalize(&format!("a{long}")).is_err());
    }

    #[test]
    fn a_long_name_does_not_expand() {
        // The change can make a text 18 times larger, so the limit is for the text before it.
        assert_eq!(to_ascii(&"\u{FF41}".repeat(400)), None);
        assert_eq!(to_ascii(&"\u{FF41}".repeat(300)), Some("a".repeat(300)));
    }

    #[test]
    fn dot_is_optional_only_when_requested() {
        assert!(is_valid("zip", false));
        assert!(!is_valid("zip", true));
    }

    #[test]
    fn permits_the_same_hyphens_as_pihole() {
        assert!(is_valid("-a.b-.example", true));
        assert!(!is_valid("a.-example", true));
    }

    #[test]
    fn a_dot_inside_a_label_is_not_a_label_border() {
        assert!(is_within("a.cdn.example", "cdn.example") && is_within("cdn.example", "cdn.example"));
        assert!(!is_within("x\\.cdn.example", "cdn.example"));
        assert!(is_within("x\\.cdn.example", "example"));
        // Two backslashes are one backslash, and the dot is a border.
        assert!(is_within("x\\\\.cdn.example", "cdn.example"));
        assert!(!is_within("xcdn.example", "cdn.example"));
        assert_eq!(parent("x\\.cdn.example"), Some("example"));
        assert_eq!(parent("a.cdn.example"), Some("cdn.example"));
        assert_eq!(parent("example"), None);
        assert_eq!(parent("x\\.example"), None);
    }

    #[test]
    fn an_escaped_dot_does_not_make_a_private_reverse_name() {
        assert!(!is_private_reverse("v2\\.10.in-addr.arpa"));
        assert!(is_private_reverse("v2.10.in-addr.arpa"));
    }

    #[test]
    fn private_reverse_zones() {
        for name in [
            "1.1.168.192.in-addr.arpa",
            "10.in-addr.arpa",
            "1.0.16.172.in-addr.arpa",
            "1.0.31.172.in-addr.arpa",
            "1.0.100.100.in-addr.arpa",
            "1.0.0.127.in-addr.arpa",
            "1.0.c.e.f.ip6.arpa",
            "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa",
            "0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa",
            "7.254.169.in-addr.arpa",
            "10.2.0.192.in-addr.arpa",
            "1.0.d.f.ip6.arpa",
            "1.0.8.e.f.ip6.arpa",
            "1.8.b.d.0.1.0.0.2.ip6.arpa",
        ] {
            assert!(is_private_reverse(name), "{name}");
        }
        for name in [
            "8.8.8.8.in-addr.arpa",
            "1.0.32.172.in-addr.arpa",
            "1.0.63.100.in-addr.arpa",
            "110.in-addr.arpa",
            "1.0.0.2.ip6.arpa",
            "host.example",
        ] {
            assert!(!is_private_reverse(name), "{name}");
        }
    }
}
