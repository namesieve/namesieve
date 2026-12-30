//! One JSON line on standard output for each query.

use crate::log::{Item, Queue};
use crate::metrics;
use std::io::Write;
use std::net::IpAddr;
use std::sync::LazyLock;
use std::sync::mpsc;
use std::time::Duration;

/// Lines that can wait for a slow reader of standard output.
const WAITING: usize = 4096;
/// Time from the first line to the write, which has all lines of that time.
///
/// The log comes before the reply. On a host with one core, a write at once delays the reply: this
/// thread and the reader of the log can get the core first. One write for many lines also costs less.
const COLLECT: Duration = Duration::from_millis(50);
/// The queue gets empty in each step, so that it does not become full at a high rate.
const STEPS: u32 = 5;

/// A thread writes the lines, so that a slow reader does not delay a query.
static WRITER: LazyLock<Queue> = LazyLock::new(|| {
    let (sender, items) = mpsc::sync_channel(WAITING);
    std::thread::spawn(move || {
        while let Ok(first) = items.recv() {
            let mut waiting = vec![first];
            for _ in 0..STEPS {
                std::thread::sleep(COLLECT / STEPS);
                // The count is a limit, so that this ends also when new lines come fast.
                waiting.extend(items.try_iter().take(WAITING));
            }
            write_all(waiting);
        }
    });
    sender
});

fn write_all(items: Vec<Item>) {
    let (mut text, mut flushes) = (String::new(), Vec::new());
    for item in items {
        match item {
            Item::Line(line) => {
                text.push_str(&line);
                text.push('\n');
            }
            Item::Flush(done) => flushes.push(done),
        }
    }
    // The log is not more important than DNS.
    let _ = std::io::stdout().write_all(text.as_bytes());
    for done in flushes {
        let _ = done.try_send(());
    }
}

/// The queue, if a query was written.
pub fn queue() -> Option<&'static Queue> {
    LazyLock::get(&WRITER)
}

/// What the log says about one query.
pub struct Query<'a> {
    pub client: IpAddr,
    pub name: &'a str,
    pub kind: &'a str,
    pub result: &'a str,
    pub reason: &'a str,
}

pub fn write(query: &Query) {
    let line = serde_json::json!({
        "time": utc(metrics::now()),
        "client": query.client,
        "name": query.name,
        "type": query.kind,
        "result": query.result,
        "reason": query.reason,
    });
    if WRITER.try_send(Item::Line(line.to_string())).is_err() {
        metrics::log_dropped();
    }
}

/// RFC 3339 time in UTC.
fn utc(seconds: u64) -> String {
    let (days, second) = (seconds / 86_400, seconds % 86_400);
    // Howard Hinnant, "chrono-compatible low-level date algorithms". Years start in March.
    let days = days + 719_468;
    let era = days / 146_097;
    let day = days % 146_097;
    let year = (day - day / 1460 + day / 36_524 - day / 146_096) / 365;
    let day = day - (365 * year + year / 4 - year / 100);
    let month = (5 * day + 2) / 153;
    let day = day - (153 * month + 2) / 5 + 1;
    let month = if month < 10 { month + 3 } else { month - 9 };
    let year = year + era * 400 + u64::from(month <= 2);
    let (hour, minute, second) = (second / 3600, second / 60 % 60, second % 60);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_utc_time() {
        assert_eq!(utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(utc(951_827_696), "2000-02-29T12:34:56Z");
        assert_eq!(utc(1_798_761_599), "2026-12-31T23:59:59Z");
    }
}
