//! The decision order for a query.
//!
//! The first match decides: allow rule, special domain, exact deny rule, allow list,
//! block list, deny regex rule.

use crate::config::{Config, GroupSet, Matcher, RuleConfig, SpecialDomains};
use crate::index::{ListIndex, ListMatch};
use crate::list::ListAction;
use std::sync::Arc;

/// Number of a rule: its index in `Config::rules`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuleId(pub u16);

/// The record type of a query, as far as a decision needs it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueryType {
    /// IPv4 address.
    A,
    /// IPv6 address.
    Aaaa,
    /// All other types.
    Other,
}

/// The reply to a blocked query.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockReply {
    /// `0.0.0.0` or `::`
    NullAddress,
    /// The name does not exist.
    NxDomain,
    /// The name exists, but has no records of this type.
    NoData,
}

/// What to do with a query.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Forward the query. Do not check CNAME targets.
    Allow,
    /// Forward the query. Check CNAME targets.
    Pass,
    /// Reply without a forward.
    Block(BlockReply),
}

/// What caused a verdict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reason {
    /// An allow rule.
    AllowRule(RuleId),
    /// A domain with a fixed reply.
    SpecialDomain,
    /// An exact deny rule.
    DenyExact(RuleId),
    /// Entries of allow lists.
    AllowList(Vec<ListMatch>),
    /// Entries of block lists.
    BlockList(Vec<ListMatch>),
    /// A deny regex rule.
    DenyRegex(RuleId),
    /// Nothing matches.
    NoMatch,
    /// Lights out, and nothing allows the name.
    LightsOut,
}

/// A verdict and its cause.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    /// What to do.
    pub verdict: Verdict,
    /// Why.
    pub reason: Reason,
}

/// Makes decisions from a config and its lists.
#[derive(Debug)]
pub struct Engine {
    config: Arc<Config>,
    index: ListIndex,
}

impl Decision {
    /// The decision for a client in lights out: only an allow match permits a name.
    pub fn lights_out(self) -> Decision {
        match self.verdict {
            Verdict::Pass => {
                Decision { verdict: Verdict::Block(BlockReply::NullAddress), reason: Reason::LightsOut }
            }
            _ => self,
        }
    }
}

impl Engine {
    /// `index` has the lists of `config`: a `ListId` is an index in `Config::lists`.
    pub fn new(config: Arc<Config>, index: ListIndex) -> Engine {
        Engine { config, index }
    }

    /// Decide for a client with `groups`. `name` is normalized.
    pub fn decide(&self, name: &str, qtype: QueryType, groups: &GroupSet) -> Decision {
        let block = |reason| Decision { verdict: Verdict::Block(BlockReply::NullAddress), reason };
        let allow = |reason| Decision { verdict: Verdict::Allow, reason };

        if let Some(id) = self.rule(name, groups, |r| r.action == ListAction::Allow) {
            return allow(Reason::AllowRule(id));
        }
        if let Some(reply) = special_reply(self.config.special_domains(), name, qtype) {
            return Decision { verdict: Verdict::Block(reply), reason: Reason::SpecialDomain };
        }
        let exact_deny =
            |r: &RuleConfig| r.action == ListAction::Block && matches!(r.matcher, Matcher::Exact(_));
        if let Some(id) = self.rule(name, groups, exact_deny) {
            return block(Reason::DenyExact(id));
        }

        let lists = self.config.lists();
        let mut allowed = Vec::new();
        let mut blocked = Vec::new();
        for found in self.index.lookup(name) {
            let Some(list) = lists.get(usize::from(found.list.0)) else { continue };
            if list.groups.intersects(groups) {
                match list.action {
                    ListAction::Allow => allowed.push(found),
                    ListAction::Block => blocked.push(found),
                }
            }
        }
        if !allowed.is_empty() {
            return allow(Reason::AllowList(allowed));
        }
        if !blocked.is_empty() {
            return block(Reason::BlockList(blocked));
        }

        // The exact deny rules did not match, so only a regex can match here.
        if let Some(id) = self.rule(name, groups, |r| r.action == ListAction::Block) {
            return block(Reason::DenyRegex(id));
        }
        Decision { verdict: Verdict::Pass, reason: Reason::NoMatch }
    }

    /// The verdict for the CNAME targets of an answer to a `Verdict::Pass` query.
    ///
    /// The first target with a match decides. An allowed target permits the rest of the chain.
    pub fn decide_targets<'a>(
        &self,
        targets: impl IntoIterator<Item = &'a str>,
        qtype: QueryType,
        groups: &GroupSet,
    ) -> Verdict {
        let mut verdicts = targets.into_iter().map(|target| self.decide(target, qtype, groups).verdict);
        verdicts.find(|verdict| *verdict != Verdict::Pass).unwrap_or(Verdict::Pass)
    }

    /// The first rule of the groups that is `wanted` and matches the name.
    fn rule(&self, name: &str, groups: &GroupSet, wanted: impl Fn(&RuleConfig) -> bool) -> Option<RuleId> {
        let matches = |rule: &RuleConfig| match &rule.matcher {
            Matcher::Exact(exact) => exact == name,
            // A dot inside a label must not match `\.` of an allow regex (no cost without `\`).
            Matcher::Regex(regex) => {
                (rule.action != ListAction::Allow || !name.contains('\\')) && regex.is_match(name)
            }
        };
        let mut rules = self.config.rules().iter();
        let found = rules.position(|r| wanted(r) && r.groups.intersects(groups) && matches(r));
        found.map(|index| RuleId(index as u16))
    }
}

/// The fixed reply for a special domain, if its switch is on.
fn special_reply(switches: SpecialDomains, name: &str, qtype: QueryType) -> Option<BlockReply> {
    let in_resolver_arpa = crate::domain::is_within(name, "resolver.arpa");
    match name {
        "use-application-dns.net" if switches.mozilla_canary && qtype != QueryType::Other => {
            Some(BlockReply::NxDomain)
        }
        "mask.icloud.com" | "mask-h2.icloud.com" if switches.icloud_private_relay => {
            Some(BlockReply::NxDomain)
        }
        _ if in_resolver_arpa && switches.designated_resolver => Some(BlockReply::NoData),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::Verdict::{Allow, Block, Pass};
    use super::*;
    use crate::client::ClientId;
    use crate::index::IndexBuilder;
    use crate::index::ListId;
    use crate::list::Entry;

    const NAME: &str = "a.example";

    fn rule(action: &str, key: &str, value: &str, group: &str) -> String {
        format!("[[rules]]\naction = \"{action}\"\n{key} = '{value}'\ngroups = [\"{group}\"]\n")
    }

    /// An engine with the rules and one list for each `(action, name, groups)`.
    fn engine(extra: &str, lists: &[(&str, &str, &str)]) -> Engine {
        let mut text = format!("[groups.default]\n[groups.kids]\n[groups.adults]\n{extra}");
        for (action, _, groups) in lists {
            text += &format!("[[lists]]\npath = \"x\"\naction = \"{action}\"\ngroups = [{groups}]\n");
        }
        let mut index = IndexBuilder::default();
        for (number, (_, name, _)) in lists.iter().enumerate() {
            index.add_entry(ListId(number as u16), &Entry::Exact((*name).into()));
        }
        Engine::new(Arc::new(Config::parse(&text).unwrap()), index.build())
    }

    fn decide(engine: &Engine, group: &str, name: &str, qtype: QueryType) -> Decision {
        let text = format!("[[clients]]\nmatch = \"192.0.2.1\"\ngroups = [\"{group}\"]");
        let config =
            Config::parse(&format!("[groups.default]\n[groups.kids]\n[groups.adults]\n{text}")).unwrap();
        let client = ClientId { ip: Some("192.0.2.1".parse().unwrap()), mac: None };
        engine.decide(name, qtype, config.clients().groups(&client))
    }

    fn default_group(engine: &Engine, name: &str) -> Decision {
        decide(engine, "default", name, QueryType::A)
    }

    fn assert_decision(engine: &Engine, name: &str, verdict: Verdict, reason: Reason) {
        assert_eq!(default_group(engine, name), Decision { verdict, reason });
    }

    fn matches(list: u16) -> Vec<ListMatch> {
        vec![ListMatch { list: ListId(list), entry: Entry::Exact(NAME.into()) }]
    }

    const DEFAULT: &str = "\"default\"";

    #[test]
    fn allow_rule_beats_special_domain() {
        let e = engine(&rule("allow", "exact", "mask.icloud.com", "default"), &[]);
        assert_decision(&e, "mask.icloud.com", Allow, Reason::AllowRule(RuleId(0)));
    }

    #[test]
    fn an_allow_regex_does_not_match_an_escaped_dot() {
        let allow = rule("allow", "regex", "(\\.|^)cdn\\.example$", "default");
        let e = engine(&allow, &[]);
        assert_decision(&e, "a.cdn.example", Allow, Reason::AllowRule(RuleId(0)));
        assert_decision(&e, "x\\.cdn.example", Pass, Reason::NoMatch);
        // A deny regex keeps its text match.
        let deny = rule("deny", "regex", "(\\.|^)cdn\\.example$", "default");
        let e = engine(&deny, &[]);
        assert_decision(&e, "x\\.cdn.example", Block(BlockReply::NullAddress), Reason::DenyRegex(RuleId(0)));
    }

    #[test]
    fn an_escaped_dot_is_not_in_resolver_arpa() {
        let e = engine("", &[]);
        assert_decision(&e, "x.resolver.arpa", Block(BlockReply::NoData), Reason::SpecialDomain);
        assert_decision(&e, "x\\.resolver.arpa", Pass, Reason::NoMatch);
    }

    #[test]
    fn allow_regex_beats_exact_deny() {
        let rules = rule("deny", "exact", NAME, "default") + &rule("allow", "regex", "^a\\.", "default");
        let e = engine(&rules, &[]);
        assert_decision(&e, NAME, Allow, Reason::AllowRule(RuleId(1)));
    }

    #[test]
    fn exact_deny_beats_allow_list() {
        let e = engine(&rule("deny", "exact", NAME, "default"), &[("allow", NAME, DEFAULT)]);
        assert_decision(&e, NAME, Block(BlockReply::NullAddress), Reason::DenyExact(RuleId(0)));
    }

    #[test]
    fn allow_list_beats_block_list() {
        let e = engine("", &[("block", NAME, DEFAULT), ("allow", NAME, DEFAULT)]);
        assert_decision(&e, NAME, Allow, Reason::AllowList(matches(1)));
    }

    #[test]
    fn allow_list_beats_deny_regex() {
        let e = engine(&rule("deny", "regex", "example", "default"), &[("allow", NAME, DEFAULT)]);
        assert_decision(&e, NAME, Allow, Reason::AllowList(matches(0)));
    }

    #[test]
    fn block_list_beats_deny_regex() {
        let e = engine(&rule("deny", "regex", "example", "default"), &[("block", NAME, DEFAULT)]);
        assert_decision(&e, NAME, Block(BlockReply::NullAddress), Reason::BlockList(matches(0)));
    }

    #[test]
    fn deny_regex_blocks() {
        let e = engine(&rule("deny", "regex", "example", "default"), &[]);
        assert_decision(&e, NAME, Block(BlockReply::NullAddress), Reason::DenyRegex(RuleId(0)));
    }

    #[test]
    fn special_domain_beats_allow_list() {
        let e = engine("", &[("allow", "mask.icloud.com", DEFAULT)]);
        assert_decision(&e, "mask.icloud.com", Block(BlockReply::NxDomain), Reason::SpecialDomain);
    }

    #[test]
    fn no_match() {
        assert_decision(&engine("", &[]), NAME, Pass, Reason::NoMatch);
    }

    #[test]
    fn special_domains() {
        let e = engine("", &[]);
        let verdict = |name, qtype| decide(&e, "default", name, qtype).verdict;
        let nxdomain = Block(BlockReply::NxDomain);
        assert_eq!(verdict("use-application-dns.net", QueryType::A), nxdomain);
        assert_eq!(verdict("use-application-dns.net", QueryType::Aaaa), nxdomain);
        assert_eq!(verdict("use-application-dns.net", QueryType::Other), Pass);
        assert_eq!(verdict("mask.icloud.com", QueryType::A), nxdomain);
        assert_eq!(verdict("mask-h2.icloud.com", QueryType::Other), nxdomain);
        assert_eq!(verdict("_dns.resolver.arpa", QueryType::Other), Block(BlockReply::NoData));
        assert_eq!(verdict("resolver.arpa", QueryType::A), Block(BlockReply::NoData));
        assert_eq!(verdict("notresolver.arpa", QueryType::A), Pass);
    }

    #[test]
    fn switch_disables_special_domain() {
        let off = "[special_domains]\nmozilla_canary = false\nicloud_private_relay = false\n\
                   designated_resolver = false\n";
        let e = engine(off, &[]);
        for name in ["use-application-dns.net", "mask.icloud.com", "resolver.arpa"] {
            assert_eq!(default_group(&e, name).verdict, Pass, "{name}");
        }
    }

    #[test]
    fn rules_and_lists_apply_only_to_their_groups() {
        let e = engine(
            &rule("deny", "regex", "(\\.|^)video\\.example$", "kids"),
            &[("block", "ads.example", "\"kids\", \"adults\"")],
        );
        let verdict = |group, name| decide(&e, group, name, QueryType::A).verdict;
        let blocked = Block(BlockReply::NullAddress);
        assert_eq!(verdict("kids", "www.video.example"), blocked);
        assert_eq!(verdict("adults", "www.video.example"), Pass);
        assert_eq!(verdict("adults", "ads.example"), blocked);
        assert_eq!(verdict("default", "ads.example"), Pass);
    }

    #[test]
    fn reason_has_only_the_lists_of_the_client() {
        let e = engine("", &[("block", NAME, "\"kids\""), ("block", NAME, DEFAULT)]);
        assert_eq!(default_group(&e, NAME).reason, Reason::BlockList(matches(1)));
    }

    #[test]
    fn the_first_target_with_a_match_decides_a_chain() {
        let rules = rule("allow", "exact", "ok.example", "default");
        let e = engine(&rules, &[("block", NAME, DEFAULT)]);
        let client = ClientId { ip: None, mac: None };
        let config = Config::parse("[groups.default]\n[groups.kids]\n[groups.adults]").unwrap();
        let check = |targets: &[&str]| {
            let groups = config.clients().groups(&client);
            e.decide_targets(targets.iter().copied(), QueryType::A, groups)
        };
        assert_eq!(check(&["x.example", NAME]), Verdict::Block(BlockReply::NullAddress));
        assert_eq!(check(&["ok.example", NAME]), Verdict::Allow);
        assert_eq!(check(&[NAME, "ok.example"]), Verdict::Block(BlockReply::NullAddress));
        assert_eq!(check(&["x.example"]), Verdict::Pass);
    }
}
