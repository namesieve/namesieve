//! The lines on standard error.
//!
//! After `start`, a thread writes them, so that a slow or closed reader cannot stop DNS.

use crate::metrics;
use crate::querylog;
use crate::rate;
use std::collections::BTreeMap;
use std::io::Write;
use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::sync::{LazyLock, Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

/// Lines that can wait for a slow reader.
const WAITING: usize = 1024;
/// Time between two repeated warnings of one kind.
const REPEAT: Duration = Duration::from_secs(6);
/// The repeated warnings of this time can come at once.
const BURST: Duration = Duration::from_secs(60);
/// Longest wait for the reader at the end of the process.
const FLUSH: Duration = Duration::from_secs(1);

/// What a thread that writes a log gets.
pub enum Item {
    Line(String),
    /// Answer when all lines before this are written.
    Flush(SyncSender<()>),
}

/// The queue of a log.
pub type Queue = SyncSender<Item>;

static QUEUE: OnceLock<Queue> = OnceLock::new();
static REPEATED: LazyLock<(Instant, Mutex<Repeated>)> = LazyLock::new(|| (Instant::now(), Mutex::default()));

/// Write the lines from a thread, also the text of a panic.
pub fn start() {
    let (sender, items) = mpsc::sync_channel(WAITING);
    if QUEUE.set(sender).is_err() {
        return;
    }
    std::thread::spawn(move || {
        for item in items {
            match item {
                Item::Line(line) => print(line),
                Item::Flush(done) => _ = done.try_send(()),
            }
        }
    });
    std::panic::set_hook(Box::new(|panic| write(panic.to_string())));
}

/// Write one line. When the queue is full, count the line and drop it.
pub fn write(line: String) {
    match QUEUE.get() {
        None => print(line),
        Some(queue) => {
            if queue.try_send(Item::Line(line)).is_err() {
                metrics::log_dropped();
            }
        }
    }
}

/// Write a warning that a client or an upstream can cause again and again.
///
/// Only some lines of each `kind` are written. The next one says how many are not.
pub fn repeated(kind: &'static str, line: String) {
    let (start, repeated) = &*REPEATED;
    let mut repeated = repeated.lock().unwrap_or_else(PoisonError::into_inner);
    let line = repeated.line(kind, line, start.elapsed());
    drop(repeated);
    if let Some(line) = line {
        write(line);
    }
}

/// Text from another program, safe for a terminal. A line break also gets replaced.
pub fn printable(text: &str) -> String {
    text.replace(char::is_control, "?")
}

/// Writes the waiting lines when `main` ends, also after a panic.
pub struct FlushAtEnd;

impl Drop for FlushAtEnd {
    fn drop(&mut self) {
        QUEUE.get().into_iter().for_each(flush);
        querylog::queue().into_iter().for_each(flush);
    }
}

/// Wait until the lines are written, but not for a reader that has stopped.
fn flush(queue: &Queue) {
    let (done, written) = mpsc::sync_channel(1);
    let (start, mut flush) = (Instant::now(), Item::Flush(done));
    // A full queue can get a free place while the reader reads.
    while let Err(TrySendError::Full(item)) = queue.try_send(flush) {
        if start.elapsed() > FLUSH {
            return;
        }
        flush = item;
        std::thread::sleep(Duration::from_millis(1));
    }
    let _ = written.recv_timeout(FLUSH.saturating_sub(start.elapsed()));
}

fn print(mut line: String) {
    line.push('\n');
    // The log is not more important than DNS.
    let _ = std::io::stderr().write_all(line.as_bytes());
}

/// For each kind, the used budget (see `rate::pay`) and the lines that were not written.
#[derive(Default)]
struct Repeated(BTreeMap<&'static str, (Duration, u64)>);

impl Repeated {
    fn line(&mut self, kind: &'static str, mut line: String, now: Duration) -> Option<String> {
        let (paid, missed) = self.0.entry(kind).or_default();
        if !rate::pay(paid, REPEAT, BURST, now) {
            *missed += 1;
            return None;
        }
        if *missed > 0 {
            line += &format!(" ({missed} similar warnings before this one are not in the log)");
            *missed = 0;
        }
        Some(line)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repeated_warnings_have_a_limit_and_a_count() {
        let mut repeated = Repeated::default();
        let mut lines = |kind, seconds| {
            let one = |_| repeated.line(kind, "text".into(), Duration::from_secs(seconds));
            (0..100).filter_map(one).collect::<Vec<_>>()
        };
        assert_eq!(lines("a", 0), vec!["text"; 10]);
        assert_eq!(lines("b", 0).len(), 10);
        let later = lines("a", 6);
        assert_eq!(later, ["text (90 similar warnings before this one are not in the log)"]);
        assert_eq!(lines("a", 600)[1], "text");
    }
}
