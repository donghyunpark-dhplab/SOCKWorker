//! Diagnostic log (ARCHITECTURE §14.3): `<dir>/sockworker.YYYY-MM-DD.log`, one line per message.
//!
//! Files older than `DIAG_LOG_KEEP_DAYS` days are deleted when the log starts. A panic hook writes the
//! panic message and a backtrace. Before `init` (and when the file cannot be opened) lines go to stderr.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, OnceLock};
use std::time::SystemTime;

use super::localtime;
use crate::consts::DIAG_LOG_KEEP_DAYS;

const FILE_PREFIX: &str = "sockworker.";
const FILE_SUFFIX: &str = ".log";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Level {
    Info,
    Warn,
    Error,
}

impl Level {
    fn label(self) -> &'static str {
        match self {
            Level::Info => "INFO ",
            Level::Warn => "WARN ",
            Level::Error => "ERROR",
        }
    }
}

/// An open log directory; writes to the file of the current local date.
struct Logger {
    dir: PathBuf,
    /// "YYYY-MM-DD" of `file`.
    date: String,
    file: Option<File>,
}

impl Logger {
    fn new(dir: &Path, now: SystemTime) -> Logger {
        if let Err(e) = fs::create_dir_all(dir) {
            eprintln!("diaglog: cannot create {}: {e}", dir.display());
        }
        remove_old_files(dir, localtime::local_days(now), DIAG_LOG_KEEP_DAYS);
        Logger {
            dir: dir.to_path_buf(),
            date: String::new(),
            file: None,
        }
    }

    fn write(&mut self, level: Level, msg: &str, now: SystemTime) {
        let date = localtime::format_date(now);
        if self.file.is_none() || self.date != date {
            self.file = open_log(&self.dir, &date);
            self.date = date;
        }
        let line = format_line(&localtime::format_iso(now), level, msg);
        match self.file.as_mut() {
            Some(f) => {
                if let Err(e) = f.write_all(line.as_bytes()) {
                    eprint!("diaglog: write failed: {e}: {line}");
                }
            }
            None => eprint!("{line}"),
        }
    }
}

fn open_log(dir: &Path, date: &str) -> Option<File> {
    let path = dir.join(file_name(date));
    match OpenOptions::new().create(true).append(true).open(&path) {
        Ok(f) => Some(f),
        Err(e) => {
            eprintln!("diaglog: cannot open {}: {e}", path.display());
            None
        }
    }
}

fn file_name(date: &str) -> String {
    format!("{FILE_PREFIX}{date}{FILE_SUFFIX}")
}

/// A message may span lines (backtrace); continuation lines are indented so every record starts with a time.
fn format_line(time: &str, level: Level, msg: &str) -> String {
    let mut out = String::with_capacity(msg.len() + 40);
    for (i, part) in msg.trim_end_matches(['\r', '\n']).lines().enumerate() {
        if i == 0 {
            out.push_str(&format!("{time} {} {part}\n", level.label()));
        } else {
            out.push_str(&format!("    {part}\n"));
        }
    }
    if out.is_empty() {
        out.push_str(&format!("{time} {}\n", level.label()));
    }
    out
}

/// "sockworker.2026-12-03.log" → days since the epoch of that date; `None` for any other name.
fn date_of_file_name(name: &str) -> Option<i64> {
    let date = name.strip_prefix(FILE_PREFIX)?.strip_suffix(FILE_SUFFIX)?;
    let b = date.as_bytes();
    let digits = |r: std::ops::Range<usize>| b[r].iter().all(u8::is_ascii_digit);
    if b.len() != 10
        || b[4] != b'-'
        || b[7] != b'-'
        || !digits(0..4)
        || !digits(5..7)
        || !digits(8..10)
    {
        return None;
    }
    let year: i32 = date[0..4].parse().ok()?;
    let month: u32 = date[5..7].parse().ok()?;
    let day: u32 = date[8..10].parse().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    Some(localtime::days_from_civil(year, month, day))
}

/// A file is kept while it is at most `keep_days` days older than today.
fn is_expired(file_days: i64, today_days: i64, keep_days: u32) -> bool {
    today_days - file_days > i64::from(keep_days)
}

fn remove_old_files(dir: &Path, today_days: i64, keep_days: u32) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(days) = name.to_str().and_then(date_of_file_name) else {
            continue;
        };
        if is_expired(days, today_days, keep_days)
            && let Err(e) = fs::remove_file(entry.path())
        {
            eprintln!("diaglog: cannot delete {}: {e}", entry.path().display());
        }
    }
}

fn global() -> &'static Mutex<Option<Logger>> {
    static LOGGER: OnceLock<Mutex<Option<Logger>>> = OnceLock::new();
    LOGGER.get_or_init(|| Mutex::new(None))
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    // A poisoned lock only means another thread panicked while logging; the logger is still usable.
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn log(level: Level, msg: &str) {
    let now = SystemTime::now();
    match lock(global()).as_mut() {
        Some(logger) => logger.write(level, msg, now),
        None => eprint!("{}", format_line(&localtime::format_iso(now), level, msg)),
    }
}

/// Starts logging into `dir` (created if missing) and deletes files older than `DIAG_LOG_KEEP_DAYS`.
pub fn init(dir: &Path) {
    let logger = Logger::new(dir, SystemTime::now());
    *lock(global()) = Some(logger);
}

pub fn info(msg: &str) {
    log(Level::Info, msg);
}

pub fn warn(msg: &str) {
    log(Level::Warn, msg);
}

pub fn error(msg: &str) {
    log(Level::Error, msg);
}

/// Writes every panic (message, location, thread, backtrace) to the log, then runs the previous hook.
pub fn install_panic_hook() {
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let thread = std::thread::current();
        let backtrace = std::backtrace::Backtrace::force_capture();
        error(&format!(
            "panic in thread '{}': {info}\nbacktrace:\n{backtrace}",
            thread.name().unwrap_or("<unnamed>")
        ));
        previous(info);
    }));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("sockworker-diaglog-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn line_has_time_level_and_indented_continuations() {
        let s = format_line("T", Level::Warn, "first\nsecond\r\n");
        assert_eq!(s, "T WARN  first\n    second\n");
        assert_eq!(format_line("T", Level::Info, ""), "T INFO \n");
    }

    #[test]
    fn file_names_parse_to_dates() {
        assert_eq!(date_of_file_name("sockworker.1970-01-02.log"), Some(1));
        assert_eq!(
            date_of_file_name("sockworker.2026-12-03.log"),
            Some(localtime::days_from_civil(2026, 12, 3))
        );
        for bad in [
            "sockworker.log",
            "sockworker.2026-13-03.log",
            "sockworker.2026-12-3.log",
            "other.2026-12-03.log",
            "sockworker.2026-12-03.txt",
            "sockworker.20a6-12-03.log",
        ] {
            assert_eq!(date_of_file_name(bad), None, "{bad}");
        }
    }

    #[test]
    fn expiry_boundary() {
        assert!(!is_expired(100, 100, 7));
        assert!(!is_expired(93, 100, 7));
        assert!(is_expired(92, 100, 7));
        assert!(!is_expired(101, 100, 7));
    }

    #[test]
    fn old_files_are_deleted_and_others_kept() {
        let dir = temp_dir("old");
        fs::create_dir_all(&dir).unwrap();
        let now = SystemTime::now();
        let today = localtime::local_days(now);
        let name = |ago: i64| {
            let (y, m, d) = localtime::civil_from_days(today - ago);
            format!("sockworker.{y:04}-{m:02}-{d:02}.log")
        };
        for n in [
            name(0),
            name(7),
            name(8),
            name(40),
            "notes.txt".to_string(),
            "sockworker.log".to_string(),
        ] {
            fs::write(dir.join(n), "x").unwrap();
        }
        let _logger = Logger::new(&dir, now);
        let mut left: Vec<String> = fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        left.sort();
        let mut want = vec![
            name(0),
            name(7),
            "notes.txt".to_string(),
            "sockworker.log".to_string(),
        ];
        want.sort();
        assert_eq!(left, want);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn writes_append_to_the_file_of_the_day() {
        let dir = temp_dir("write");
        let now = SystemTime::now();
        let mut logger = Logger::new(&dir, now);
        logger.write(Level::Info, "hello", now);
        logger.write(
            Level::Error,
            "bad\nline two",
            now + Duration::from_millis(5),
        );
        let path = dir.join(file_name(&localtime::format_date(now)));
        let text = fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 3, "{text}");
        assert!(lines[0].ends_with(" INFO  hello"), "{}", lines[0]);
        assert!(lines[1].ends_with(" ERROR bad"), "{}", lines[1]);
        assert_eq!(lines[2], "    line two");
        // A second logger on the same directory appends instead of truncating.
        let mut again = Logger::new(&dir, now);
        again.write(Level::Warn, "again", now);
        assert_eq!(fs::read_to_string(&path).unwrap().lines().count(), 4);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn panic_hook_writes_message_and_backtrace() {
        let dir = temp_dir("panic");
        init(&dir);
        install_panic_hook();
        let joined = std::thread::Builder::new()
            .name("boom-thread".into())
            .spawn(|| {
                panic!("boom-message-4711");
            })
            .unwrap()
            .join();
        // Back to the default hook and no global logger for the other tests.
        let _ = std::panic::take_hook();
        *lock(global()) = None;
        assert!(joined.is_err());
        let path = dir.join(file_name(&localtime::format_date(SystemTime::now())));
        let text = fs::read_to_string(&path).unwrap();
        assert!(
            text.contains(" ERROR panic in thread 'boom-thread'"),
            "{text}"
        );
        assert!(text.contains("boom-message-4711"), "{text}");
        assert!(text.contains("backtrace:"), "{text}");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn switches_file_when_the_date_changes() {
        let dir = temp_dir("rollover");
        let now = SystemTime::now();
        let mut logger = Logger::new(&dir, now);
        logger.write(Level::Info, "today", now);
        let tomorrow = now + Duration::from_secs(2 * 86_400);
        logger.write(Level::Info, "later", tomorrow);
        assert!(dir.join(file_name(&localtime::format_date(now))).exists());
        assert!(
            dir.join(file_name(&localtime::format_date(tomorrow)))
                .exists()
        );
        fs::remove_dir_all(&dir).unwrap();
    }
}
