//! Negative trust anchors (RFC 7646) with an optional end time.
//!
//! RFC 7646 asks that an anchor ends by itself. A plain domain has no end, and it stays valid.

use crate::domain;
use serde::Deserialize;

/// An entry of `dns.negative_trust_anchors`: a domain, or a table with a domain and an end time.
#[derive(Deserialize)]
#[serde(untagged, expecting = "expected a domain, or a table with `domain` and `until = \"YYYY-MM-DD\"`")]
pub(crate) enum RawAnchor {
    Domain(String),
    Timed(Timed),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Timed {
    domain: String,
    /// `YYYY-MM-DD` (the start of this day, UTC) or `YYYY-MM-DDTHH:MM:SSZ`.
    until: Until,
}

/// The same text with or without quotes: TOML has its own type for a date.
#[derive(Deserialize)]
#[serde(untagged)]
enum Until {
    Text(String),
    Date(toml::value::Datetime),
}

/// Check the entries, and return the domains with their end time (seconds since 1970). An entry whose end
/// is before `now` gives a warning, if no other entry keeps its domain.
pub(crate) fn check(
    list: &[RawAnchor],
    now: u64,
    errors: &mut Vec<String>,
    warnings: &mut Vec<String>,
) -> Vec<(String, Option<u64>)> {
    let mut found = Vec::new();
    let mut ended = Vec::new();
    for entry in list {
        let (text, until) = match entry {
            RawAnchor::Domain(domain) => (domain, None),
            RawAnchor::Timed(Timed { domain, until: Until::Text(text) }) => (domain, Some(text.clone())),
            RawAnchor::Timed(Timed { domain, until: Until::Date(date) }) => (domain, Some(date.to_string())),
        };
        let name = match domain::normalize(text) {
            Ok(name) => name,
            Err(e) => {
                errors.push(format!("dns.negative_trust_anchors: {e}"));
                continue;
            }
        };
        let end = until.as_deref().and_then(parse_time);
        match until {
            Some(until) if end.is_none() => errors.push(format!(
                "dns.negative_trust_anchors: {name}: until is {until}, but it must be YYYY-MM-DD or YYYY-MM-DDTHH:MM:SSZ"
            )),
            Some(until) if end.is_some_and(|end| end <= now) => ended.push((name.clone(), until)),
            _ => {}
        }
        found.push((name, end));
    }
    ended.retain(|(name, _)| !found.iter().any(|(n, end)| n == name && end.is_none_or(|end| now < end)));
    warnings.extend(ended.into_iter().map(|(name, until)| {
        format!("dns.negative_trust_anchors: {name} ended at {until}, so its names are validated again")
    }));
    found
}

/// Seconds since 1970 for `YYYY-MM-DD` or `YYYY-MM-DDTHH:MM:SSZ` (UTC).
pub(crate) fn parse_time(text: &str) -> Option<u64> {
    let (date, time) = match text.split_once('T') {
        Some((date, time)) => (date, Some(time.strip_suffix('Z')?)),
        None => (text, None),
    };
    let number = |part: &str, digits: usize| -> Option<u64> {
        (part.len() == digits && part.bytes().all(|b| b.is_ascii_digit())).then(|| part.parse().ok())?
    };
    let mut parts = date.split('-');
    let (year, month, day) =
        (number(parts.next()?, 4)?, number(parts.next()?, 2)?, number(parts.next()?, 2)?);
    if parts.next().is_some() || !(1..=12).contains(&month) || day == 0 || day > days_in_month(year, month) {
        return None;
    }
    let mut seconds = 0;
    if let Some(time) = time {
        let mut parts = time.split(':');
        let (hour, minute, second) =
            (number(parts.next()?, 2)?, number(parts.next()?, 2)?, number(parts.next()?, 2)?);
        if parts.next().is_some() || hour > 23 || minute > 59 || second > 59 {
            return None;
        }
        seconds = hour * 3600 + minute * 60 + second;
    }
    // Days from 1970-01-01 to the date (the civil calendar of Howard Hinnant).
    let (y, m) = if month <= 2 { (year - 1, month + 9) } else { (year, month - 3) };
    let era_day = 365 * y + y / 4 - y / 100 + y / 400 + (153 * m + 2) / 5 + day - 1;
    let days = era_day.checked_sub(719_468)?;
    Some(days * 86_400 + seconds)
}

fn days_in_month(year: u64, month: u64) -> u64 {
    let leap = year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
    match month {
        2 if leap => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_time_has_two_forms() {
        assert_eq!(parse_time("1970-01-02"), Some(86_400));
        assert_eq!(parse_time("2000-03-01"), Some(951_868_800));
        assert_eq!(parse_time("2027-01-31T12:30:15Z"), parse_time("2027-01-31").map(|day| day + 45_015));
        for wrong in
            ["", "2027-13-01", "2027-02-29", "2027-1-1", "2027-01-31T12:30:15", "2027-01-31T25:00:00Z", "x"]
        {
            assert_eq!(parse_time(wrong), None, "{wrong}");
        }
        assert!(parse_time("2028-02-29").is_some());
    }

    #[test]
    fn a_time_past_its_limit_is_wrong() {
        for month in ["04", "06", "09", "11"] {
            assert!(parse_time(&format!("2027-{month}-30")).is_some(), "{month}");
            assert_eq!(parse_time(&format!("2027-{month}-31")), None, "{month}");
        }
        assert!(parse_time("2027-01-31T23:59:59Z").is_some());
        for time in ["24:00:00", "12:60:00", "12:00:60"] {
            assert_eq!(parse_time(&format!("2027-01-31T{time}Z")), None, "{time}");
        }
    }

    type Checked = (Vec<(String, Option<u64>)>, Vec<String>, Vec<String>);

    /// The anchors, the errors and the warnings for the entries at the time `now`.
    fn run(entries: &[&str], now: u64) -> Checked {
        let holder = parse(entries).unwrap();
        let (mut errors, mut warnings) = (Vec::new(), Vec::new());
        let found = check(&holder.list, now, &mut errors, &mut warnings);
        (found, errors, warnings)
    }

    #[derive(Deserialize)]
    struct Holder {
        list: Vec<RawAnchor>,
    }

    fn parse(entries: &[&str]) -> Result<Holder, toml::de::Error> {
        toml::from_str(&format!("list = [{}]", entries.join(", ")))
    }

    const TIMED: &str = "{ domain = \"a.example\", until = \"2027-01-31\" }";

    #[test]
    fn a_plain_domain_has_no_end() {
        let (found, errors, warnings) = run(&["\"Private.Example.\""], u64::MAX);
        assert_eq!(found, [("private.example".to_owned(), None)]);
        assert!(errors.is_empty() && warnings.is_empty());
    }

    #[test]
    fn an_end_time_gives_a_warning_when_it_is_past() {
        let end = parse_time("2027-01-31").unwrap();
        let (found, errors, warnings) = run(&[TIMED, "\"b.example\""], end - 1);
        assert_eq!(found, [("a.example".to_owned(), Some(end)), ("b.example".to_owned(), None)]);
        assert!(errors.is_empty() && warnings.is_empty());
        let (_, _, warnings) = run(&[TIMED], end);
        assert!(warnings[0].contains("a.example ended"), "{warnings:?}");
        // An entry without an end keeps the domain.
        assert!(run(&[TIMED, "\"a.example\""], end).2.is_empty());
        // The same is true for an entry with a later end.
        assert!(run(&[TIMED, "{ domain = \"a.example\", until = \"2027-02-01\" }"], end).2.is_empty());
    }

    #[test]
    fn a_date_can_have_no_quotes() {
        for (date, text) in [("2027-02-01", "2027-02-01"), ("2027-02-01T12:30:00Z", "2027-02-01T12:30:00Z")] {
            let (found, errors, _) = run(&[&format!("{{ domain = \"a.example\", until = {date} }}")], 0);
            assert_eq!((found[0].1, errors), (parse_time(text), vec![]));
        }
        let (_, errors, _) = run(&["{ domain = \"a.example\", until = 12:30:00 }"], 0);
        assert!(errors[0].contains("until is 12:30:00"), "{errors:?}");
    }

    #[test]
    fn a_wrong_end_time_is_an_error() {
        let (_, errors, _) = run(&["{ domain = \"a.example\", until = \"soon\" }"], 0);
        assert!(errors[0].contains("until is soon"), "{errors:?}");
        let error = parse(&["{ domain = \"a.example\", until = 5 }"]).err().unwrap().to_string();
        assert!(error.contains("YYYY-MM-DD"), "{error}");
    }
}
