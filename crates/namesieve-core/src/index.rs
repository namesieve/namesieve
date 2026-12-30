//! Lookup of names in all lists.
//!
//! All names are in one string. A table of small records points into it, so two million entries
//! stay small. The hash of a name selects a bucket of one or two records on average, so the time
//! of a lookup does not depend on the number of entries.

use crate::list::{Entry, ListAction, ParseStats, parse_list};
use std::hash::{BuildHasher, RandomState};
use std::ops::Range;

/// Most entries of one list, and most bytes of its names.
const MAX_LIST: (usize, usize) = (2_000_000, 48 << 20);
/// The same for all lists together. One list that is too large leaves space for the others.
const MAX_ALL: (usize, usize) = (4_000_000, 96 << 20);

/// A list does not fit in the limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum TooLarge {
    /// The list is above the limits of one list.
    #[error("the list is too large")]
    List,
    /// The list fits, but not together with the lists before it.
    #[error("all lists together are too large")]
    All,
}

/// Parse a list without an index, and check its limits.
pub fn measure(data: &[u8], action: ListAction) -> Result<ParseStats, TooLarge> {
    let (stats, bytes) = size(data, action);
    let fits = stats.exact + stats.subtree <= MAX_LIST.0 && bytes <= MAX_LIST.1;
    if fits { Ok(stats) } else { Err(TooLarge::List) }
}

/// How much of the limits a list uses. Compare it only with the weight of another list.
pub fn weight(data: &[u8], action: ListAction) -> usize {
    let (stats, bytes) = size(data, action);
    // One entry has the weight of its part of the bytes.
    bytes.max((stats.exact + stats.subtree) * (MAX_LIST.1 / MAX_LIST.0))
}

/// The entries of a list, and the bytes of their names.
fn size(data: &[u8], action: ListAction) -> (ParseStats, usize) {
    let mut bytes = 0;
    let stats = parse_list(data, action, |entry| bytes += name_and_kind(&entry).0.len());
    (stats, bytes)
}

/// The name of an entry, and if it matches all subdomains.
fn name_and_kind(entry: &Entry) -> (&str, bool) {
    match entry {
        Entry::Exact(name) => (name, false),
        Entry::Subtree(name) => (name, true),
    }
}

/// Number of a list: its index in the config.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub struct ListId(pub u16);

/// One entry that matches a name, and the list that has it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListMatch {
    /// The list that has the entry.
    pub list: ListId,
    /// The entry.
    pub entry: Entry,
}

#[derive(Debug, Clone, Copy)]
struct Record {
    start: u32,
    len: u16,
    list: ListId,
    /// A part of the hash. Most records with a different name are out without a look at the name.
    tag: u16,
    subtree: bool,
}

fn name_of<'a>(names: &'a str, record: &Record) -> &'a str {
    &names[record.start as usize..][..record.len as usize]
}

/// Collects the entries of all lists.
#[derive(Debug, Default)]
pub struct IndexBuilder {
    names: String,
    records: Vec<Record>,
}

impl IndexBuilder {
    /// Add all entries of a list, or none if it does not fit.
    pub fn add_list(
        &mut self,
        list: ListId,
        data: &[u8],
        action: ListAction,
    ) -> Result<ParseStats, TooLarge> {
        let before = (self.records.len(), self.names.len());
        let mut added = Ok(());
        let stats = parse_list(data, action, |entry| {
            if added.is_ok() {
                added = self.add(list, &entry, before);
            }
        });
        if added.is_err() {
            self.records.truncate(before.0);
            self.names.truncate(before.1);
        }
        added.map(|()| stats)
    }

    /// Add one entry of a list. The name is normalized.
    ///
    /// `before` is the number of entries and of name bytes before this list.
    fn add(&mut self, list: ListId, entry: &Entry, before: (usize, usize)) -> Result<(), TooLarge> {
        let (name, subtree) = name_and_kind(entry);
        let (records, names) = (self.records.len() + 1, self.names.len() + name.len());
        if records - before.0 > MAX_LIST.0 || names - before.1 > MAX_LIST.1 {
            return Err(TooLarge::List);
        }
        if records > MAX_ALL.0 || names > MAX_ALL.1 {
            return Err(TooLarge::All);
        }
        let start = u32::try_from(self.names.len()).map_err(|_| TooLarge::All)?;
        let len = u16::try_from(name.len()).map_err(|_| TooLarge::List)?;
        self.names.push_str(name);
        self.records.push(Record { start, len, list, tag: 0, subtree });
        Ok(())
    }

    /// Add one entry for a test.
    #[cfg(test)]
    pub(crate) fn add_entry(&mut self, list: ListId, entry: &Entry) {
        self.add(list, entry, (self.records.len(), self.names.len())).unwrap();
    }

    /// Put the entries into buckets for lookups.
    pub fn build(self) -> ListIndex {
        let IndexBuilder { mut names, records } = self;
        names.shrink_to_fit();
        let count = (records.len() / 2).next_power_of_two();
        let mut index = ListIndex { names, records, buckets: vec![0; count + 1], hasher: RandomState::new() };
        // A sort by bucket. First, `buckets` has the size of each bucket, then its start.
        for number in 0..index.records.len() {
            let (bucket, tag) = index.place(name_of(&index.names, &index.records[number]));
            index.records[number].tag = tag;
            index.buckets[bucket] += 1;
        }
        let mut end = 0;
        for size in &mut index.buckets {
            end += std::mem::replace(size, end);
        }
        // Swap each record into its bucket. A copy of all records would use much more memory.
        let mut free = index.buckets.clone();
        for bucket in 0..count {
            while free[bucket] < index.buckets[bucket + 1] {
                let number = free[bucket] as usize;
                let (target, _) = index.place(name_of(&index.names, &index.records[number]));
                index.records.swap(number, free[target] as usize);
                free[target] += 1;
            }
        }
        drop(free);
        index.sort_buckets();
        index
    }
}

/// The entries of all lists.
#[derive(Debug)]
pub struct ListIndex {
    names: String,
    /// Bucket after bucket.
    records: Vec<Record>,
    /// The start of each bucket in `records`, and the end of the last one.
    buckets: Vec<u32>,
    /// It has a random key, so that a list cannot put all its names into one bucket.
    hasher: RandomState,
}

impl ListIndex {
    /// The bucket and the tag of a name.
    fn place(&self, name: &str) -> (usize, u16) {
        let hash = self.hasher.hash_one(name);
        // The number of buckets is a power of two.
        ((hash >> 32) as usize & (self.buckets.len() - 2), hash as u16)
    }

    fn bucket(&self, bucket: usize) -> Range<usize> {
        self.buckets[bucket] as usize..self.buckets[bucket + 1] as usize
    }

    /// Sort each bucket by name and list, and remove the entries that a list has two times.
    fn sort_buckets(&mut self) {
        let mut kept = 0;
        for bucket in 0..self.buckets.len() - 1 {
            let range = self.bucket(bucket);
            let names = &self.names;
            self.records[range.clone()].sort_unstable_by(|a, b| {
                (name_of(names, a), a.list, a.subtree).cmp(&(name_of(names, b), b.list, b.subtree))
            });
            let start = kept;
            for number in range {
                let record = self.records[number];
                let same = |last: &Record| {
                    (last.list, last.subtree) == (record.list, record.subtree)
                        && name_of(names, last) == name_of(names, &record)
                };
                if !self.records[start..kept].last().is_some_and(same) {
                    self.records[kept] = record;
                    kept += 1;
                }
            }
            self.buckets[bucket] = start as u32;
        }
        if let Some(end) = self.buckets.last_mut() {
            *end = kept as u32;
        }
        self.records.truncate(kept);
        self.records.shrink_to_fit();
    }

    /// All records of a name.
    fn records_of<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Record> {
        let (bucket, tag) = self.place(name);
        let records = &self.records[self.bucket(bucket)];
        records.iter().filter(move |r| r.tag == tag && name_of(&self.names, r) == name)
    }

    /// Find all entries that match `name`, sorted by list. `name` is normalized.
    pub fn lookup(&self, name: &str) -> Vec<ListMatch> {
        let mut matches = Vec::new();
        let mut suffix = name;
        loop {
            let is_full_name = suffix.len() == name.len();
            for record in self.records_of(suffix) {
                // An exact entry matches the full name only.
                if record.subtree {
                    matches.push(ListMatch { list: record.list, entry: Entry::Subtree(suffix.to_owned()) });
                } else if is_full_name {
                    matches.push(ListMatch { list: record.list, entry: Entry::Exact(suffix.to_owned()) });
                }
            }
            let Some(parent) = crate::domain::parent(suffix) else { break };
            suffix = parent;
        }
        matches.sort_by_key(|m| m.list);
        matches
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    #[allow(non_snake_case)]
    fn E(name: &str) -> Entry {
        Entry::Exact(name.into())
    }

    #[allow(non_snake_case)]
    fn S(name: &str) -> Entry {
        Entry::Subtree(name.into())
    }

    fn index(entries: &[(u16, Entry)]) -> ListIndex {
        let mut builder = IndexBuilder::default();
        for (list, entry) in entries {
            builder.add_entry(ListId(*list), entry);
        }
        builder.build()
    }

    fn lists(index: &ListIndex, name: &str) -> Vec<u16> {
        index.lookup(name).iter().map(|m| m.list.0).collect()
    }

    #[test]
    fn exact_does_not_match_subdomains() {
        let i = index(&[(0, E("example.com"))]);
        assert_eq!(lists(&i, "example.com"), [0]);
        assert!(lists(&i, "a.example.com").is_empty());
    }

    #[test]
    fn subtree_matches_on_label_boundaries() {
        let i = index(&[(0, S("example.com")), (1, S("zip"))]);
        assert_eq!(lists(&i, "example.com"), [0]);
        assert_eq!(lists(&i, "a.b.example.com"), [0]);
        assert!(lists(&i, "badexample.com").is_empty());
        assert_eq!(lists(&i, "file.zip"), [1]);
        assert_eq!(lists(&i, "zip"), [1]);
    }

    #[test]
    fn a_dot_inside_a_label_is_not_a_border() {
        let i = index(&[(0, S("cdn.example")), (1, S("example"))]);
        assert_eq!(lists(&i, "a.cdn.example"), [0, 1]);
        assert_eq!(lists(&i, "x\\.cdn.example"), [1]);
    }

    #[test]
    fn reports_each_list_once_per_entry() {
        let i = index(&[(2, E("a.example")), (0, E("a.example")), (0, E("a.example")), (1, S("example"))]);
        assert_eq!(lists(&i, "a.example"), [0, 1, 2]);
    }

    #[test]
    fn match_shows_the_entry_of_the_list() {
        let i = index(&[(0, E("a.example")), (0, S("a.example")), (1, S("example"))]);
        let found: Vec<(u16, Entry)> =
            i.lookup("a.example").into_iter().map(|m| (m.list.0, m.entry)).collect();
        assert_eq!(found, [(0, E("a.example")), (0, S("a.example")), (1, S("example"))]);
    }

    /// A list with `count` different names.
    fn data(count: usize) -> Vec<u8> {
        (0..count).flat_map(|n| format!("n{n}.example\n").into_bytes()).collect()
    }

    #[test]
    fn a_list_above_its_limit_adds_nothing() {
        let mut builder = IndexBuilder::default();
        let (good, large) = (b"a.example\n", data(MAX_LIST.0 + 1));
        builder.add_list(ListId(0), good, ListAction::Block).unwrap();
        assert_eq!(builder.add_list(ListId(1), &large, ListAction::Block), Err(TooLarge::List));
        assert_eq!(measure(&large, ListAction::Block), Err(TooLarge::List));
        assert_eq!((builder.records.len(), builder.names.len()), (1, 9));
        builder.add_list(ListId(2), good, ListAction::Block).unwrap();
        assert_eq!(lists(&builder.build(), "a.example"), [0, 2]);
    }

    #[test]
    fn long_names_have_a_limit_in_bytes() {
        let name = format!("{0}.{0}.{0}.example\n", "x".repeat(63));
        let data = name.repeat(MAX_LIST.1 / (name.len() - 1) + 1);
        assert_eq!(measure(data.as_bytes(), ListAction::Block), Err(TooLarge::List));
        let mut builder = IndexBuilder::default();
        assert_eq!(builder.add_list(ListId(0), data.as_bytes(), ListAction::Block), Err(TooLarge::List));
    }

    #[test]
    fn all_lists_together_have_a_limit() {
        let (mut builder, full) = (IndexBuilder::default(), data(MAX_LIST.0));
        for list in 0..2 {
            builder.add_list(ListId(list), &full, ListAction::Block).unwrap();
        }
        assert_eq!(builder.add_list(ListId(2), b"a.example\n", ListAction::Block), Err(TooLarge::All));
        assert_eq!(builder.records.len(), MAX_ALL.0);
    }

    #[test]
    fn weight_compares_entries_and_bytes() {
        let weight = |data: &[u8]| weight(data, ListAction::Block);
        let long = format!("{0}.{0}.{0}.example\n", "x".repeat(63));
        let short = "a.example\n".repeat(8);
        // Eight short entries use more of the limits than one long entry.
        assert!(weight(short.as_bytes()) > weight(long.as_bytes()));
        assert!(weight(long.as_bytes()) > weight(b"a.example\nb.example\n"));
    }

    #[test]
    fn finds_each_of_many_names() {
        let mut builder = IndexBuilder::default();
        // Each list has each name two times.
        for list in 0..3 {
            for name in data(5000).split(|&b| b == b'\n').chain(data(5000).split(|&b| b == b'\n')) {
                if !name.is_empty() {
                    builder.add_entry(ListId(list), &E(std::str::from_utf8(name).unwrap()));
                }
            }
        }
        let index = builder.build();
        assert_eq!(index.records.len(), 15_000);
        for n in 0..5000 {
            assert_eq!(lists(&index, &format!("n{n}.example")), [0, 1, 2]);
        }
        assert!(lists(&index, "n5000.example").is_empty() && lists(&index, "example").is_empty());
    }

    #[test]
    fn an_empty_index_has_no_match() {
        assert!(lists(&index(&[]), "a.example").is_empty());
    }

    /// Peak resident memory of this process.
    fn peak_memory() -> String {
        let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
        status.lines().find(|l| l.starts_with("VmHWM")).unwrap_or("VmHWM: unknown").to_owned()
    }

    #[test]
    #[ignore = "benchmark, run with `make bench`"]
    fn two_million_entries() {
        const COUNT: u32 = 2_000_000;
        let name = |n: u32| format!("host-{n}.zone{}.example", n % 997);
        let start = Instant::now();
        let mut builder = IndexBuilder::default();
        for n in 0..COUNT {
            let entry = if n % 4 == 0 { Entry::Subtree(name(n)) } else { Entry::Exact(name(n)) };
            builder.add_entry(ListId((n % 12) as u16), &entry);
        }
        let index = builder.build();
        println!("build: {:?}", start.elapsed());

        // Half of the names are listed. The step spreads them over the index.
        let queries: Vec<String> =
            (0..200_000u32).map(|n| format!("a.{}", name(n.wrapping_mul(7919) % (2 * COUNT)))).collect();
        let start = Instant::now();
        let found: usize = queries.iter().map(|q| index.lookup(q).len()).sum();
        println!("lookup: {:?} mean, {found} matches", start.elapsed() / queries.len() as u32);
        println!("{}", peak_memory());
    }
}
