//! Parser for block and allow lists, compatible with Pi-hole.
//!
//! The reference is `gravity-parseList.c` in Pi-hole FTL v6.9.1.

use crate::domain;
use std::net::{Ipv4Addr, Ipv6Addr};

/// Names that standard hosts files contain for the local host. They are ignored and not counted.
/// The source is the hosts(5) files of Debian and Ubuntu (`localhost` and the `ip6-*` names), and of
/// macOS (`broadcasthost`), with `localhost.localdomain` and `local`. The names are in alphabetical order.
const LOCAL_NAMES: [&str; 11] = [
    "broadcasthost",
    "ip6-allhosts",
    "ip6-allnodes",
    "ip6-allrouters",
    "ip6-localhost",
    "ip6-localnet",
    "ip6-loopback",
    "ip6-mcastprefix",
    "local",
    "localhost",
    "localhost.localdomain",
];

/// What a match in a list does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListAction {
    /// Block the name.
    Block,
    /// Allow the name.
    Allow,
}

/// One usable entry of a list. The name is normalized.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Entry {
    /// Matches only this name.
    Exact(String),
    /// Matches this name and all its subdomains.
    Subtree(String),
}

/// Counts for one list.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ParseStats {
    /// Number of exact entries.
    pub exact: usize,
    /// Number of subtree entries.
    pub subtree: usize,
    /// Number of entries that were ignored because they are not valid.
    pub invalid: usize,
    /// The data is a web page, for example an error page. It has no entries.
    pub web_page: bool,
}

/// Parse a list and give each usable entry to `sink`.
pub fn parse_list(data: &[u8], action: ListAction, mut sink: impl FnMut(Entry)) -> ParseStats {
    let mut stats = ParseStats::default();
    let data = data.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(data);
    // A web page has words that look like names. No list format starts with `<`.
    if data.trim_ascii_start().starts_with(b"<") {
        stats.web_page = true;
        return stats;
    }
    for line in data.split(|&b| b == b'\n') {
        let Some(content) = line_content(line) else { continue };
        for token in content.split(|b| matches!(b, b' ' | b'\t')).filter(|t| !t.is_empty()) {
            match parse_token(token, content[0], action) {
                Token::Entry(entry) => {
                    match entry {
                        Entry::Exact(_) => stats.exact += 1,
                        Entry::Subtree(_) => stats.subtree += 1,
                    }
                    sink(entry);
                }
                Token::Ignored => {}
                Token::Invalid => stats.invalid += 1,
            }
        }
    }
    stats
}

enum Token {
    Entry(Entry),
    Ignored,
    Invalid,
}

/// Remove comments and space at the end. Return `None` if nothing stays.
fn line_content(line: &[u8]) -> Option<&[u8]> {
    let line = line.trim_ascii_end();
    if matches!(line.first()?, b'!' | b'#' | b';' | b'[') {
        return None;
    }
    let Some(hash) = line.iter().position(|&b| b == b'#') else { return Some(line) };
    // A cosmetic rule, for example `example.com##.ad`, is not for DNS.
    if matches!(line.get(hash + 1), Some(b'#' | b'$' | b'@' | b'?' | b'%')) {
        return None;
    }
    Some(&line[..hash])
}

fn parse_token(token: &[u8], line_start: u8, action: ListAction) -> Token {
    let Ok(token) = std::str::from_utf8(token) else { return Token::Invalid };
    if token.parse::<Ipv4Addr>().is_ok() || token.parse::<Ipv6Addr>().is_ok() {
        return Token::Ignored;
    }
    let token = token.strip_suffix('.').unwrap_or(token);
    if token.is_empty() {
        return Token::Ignored;
    }
    let prefix = match action {
        ListAction::Block => "||",
        ListAction::Allow => "@@||",
    };
    // Pi-hole accepts plain names only on lines that do not start as an ABP rule.
    if line_start != prefix.as_bytes()[0]
        && let Some(name) = valid_name(token, true)
    {
        return Token::Entry(Entry::Exact(name));
    }
    if let Some(name) = token.strip_prefix(prefix).and_then(|t| t.strip_suffix('^'))
        && let Some(name) = valid_name(name.strip_suffix('.').unwrap_or(name), false)
    {
        return Token::Entry(Entry::Subtree(name));
    }
    if LOCAL_NAMES.contains(&token.to_ascii_lowercase().as_str()) { Token::Ignored } else { Token::Invalid }
}

fn valid_name(name: &str, need_dot: bool) -> Option<String> {
    domain::to_ascii(name).filter(|n| domain::is_valid(n, need_dot))
}

#[cfg(test)]
mod tests {
    use super::ListAction::{Allow, Block};
    use super::*;
    use crate::domain::normalize;
    use proptest::prelude::*;

    #[allow(non_snake_case)]
    fn E(name: &str) -> Entry {
        Entry::Exact(name.into())
    }

    #[allow(non_snake_case)]
    fn S(name: &str) -> Entry {
        Entry::Subtree(name.into())
    }

    fn parse(data: &[u8], action: ListAction) -> (Vec<Entry>, ParseStats) {
        let mut entries = Vec::new();
        let stats = parse_list(data, action, |e| entries.push(e));
        (entries, stats)
    }

    /// Check the entries, the invalid count, and that the other counts agree.
    fn check(text: &str, action: ListAction, expected: &[Entry], invalid: usize) {
        let (entries, stats) = parse(text.as_bytes(), action);
        assert_eq!(entries, expected, "{text}");
        assert_eq!(stats.invalid, invalid, "{text}");
        let exact = expected.iter().filter(|e| matches!(e, Entry::Exact(_))).count();
        assert_eq!((stats.exact, stats.subtree), (exact, expected.len() - exact), "{text}");
    }

    #[test]
    fn hosts_line() {
        check("0.0.0.0 ads.example.com # note", Block, &[E("ads.example.com")], 0);
    }

    #[test]
    fn hosts_line_many_names() {
        check("127.0.0.1\ta.example  b.example", Block, &[E("a.example"), E("b.example")], 0);
    }

    #[test]
    fn ipv6_hosts_line() {
        check("::1 ads.example.com", Block, &[E("ads.example.com")], 0);
    }

    #[test]
    fn plain_line() {
        check("ADS.example.com.", Block, &[E("ads.example.com")], 0);
    }

    #[test]
    fn abp_line() {
        check("||ads.example.com^", Block, &[S("ads.example.com")], 0);
    }

    #[test]
    fn abp_tld() {
        check("||zip^", Block, &[S("zip")], 0);
    }

    #[test]
    fn abp_with_final_dot() {
        check("||ads.example.com.^", Block, &[S("ads.example.com")], 0);
    }

    #[test]
    fn abp_with_option() {
        check("||ads.example.com^$third-party", Block, &[], 1);
    }

    #[test]
    fn abp_exception_in_block_list() {
        check("@@||ok.example^", Block, &[], 1);
    }

    #[test]
    fn abp_exception_in_allow_list() {
        check("@@||ok.example^", Allow, &[S("ok.example")], 0);
    }

    #[test]
    fn plain_line_in_allow_list() {
        check("ok.example", Allow, &[E("ok.example")], 0);
    }

    #[test]
    fn comments() {
        check("! a.example\n# a.example\n; a.example\n[Adblock Plus]", Block, &[], 0);
    }

    #[test]
    fn cosmetic_rules() {
        check("example.com##.ad\nexample.com#@#.ad\nexample.com#?#.ad", Block, &[], 0);
    }

    #[test]
    fn false_positives() {
        check("127.0.0.1 localhost\n::1 ip6-localhost\n255.255.255.255 broadcasthost", Block, &[], 0);
    }

    #[test]
    fn single_label() {
        check("intranet", Block, &[], 1);
    }

    #[test]
    fn url_line() {
        check("https://ads.example.com/x", Block, &[], 1);
    }

    #[test]
    fn idn_line() {
        check("bücher.example", Block, &[E("xn--bcher-kva.example")], 0);
    }

    #[test]
    fn keeps_good_lines_in_dirty_input() {
        let data = b"\xEF\xBB\xBFa.example\r\n\xFF\xFE\r\nb.example\r\n";
        let (entries, _) = parse(data, Block);
        assert_eq!(entries, [E("a.example"), E("b.example")]);
    }

    #[test]
    fn web_page_has_no_entries() {
        for page in [
            "<!DOCTYPE html>\n<p>See e.g. www.example.org</p>\nServer at lists.example Port 443\n",
            "\u{feff}\r\n  <html>\nlists.example\n",
        ] {
            let (entries, stats) = parse(page.as_bytes(), Block);
            assert_eq!(entries, [], "{page}");
            assert!(stats.web_page, "{page}");
        }
        assert!(!parse(b"# <html>\nlists.example\n", Block).1.web_page);
    }

    fn assert_valid_entries(data: &[u8]) -> Result<(), TestCaseError> {
        for action in [Block, Allow] {
            for entry in parse(data, action).0 {
                let (Entry::Exact(name) | Entry::Subtree(name)) = entry;
                prop_assert_eq!(normalize(&name).unwrap(), name);
            }
        }
        Ok(())
    }

    proptest! {
        #[test]
        fn never_panics_on_bytes(data: Vec<u8>) {
            assert_valid_entries(&data)?;
        }

        #[test]
        fn emits_only_valid_names(text in "([|@^#.a-zß0-9: \\-\n]|\\|\\||@@){0,80}") {
            assert_valid_entries(text.as_bytes())?;
        }
    }
}
