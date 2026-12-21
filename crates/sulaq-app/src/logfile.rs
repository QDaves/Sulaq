use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Level, Metadata, Subscriber};

const MAX_LOG_BYTES: u64 = 512 * 1024;

static TARGET: OnceLock<PathBuf> = OnceLock::new();
static GATE: Mutex<()> = Mutex::new(());

struct LogSink;

#[derive(Default)]
struct EventLine {
    message: String,
    fields: String,
}

impl Visit for EventLine {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            let _ = write!(self.message, "{value:?}");
        } else {
            if !self.fields.is_empty() {
                self.fields.push(' ');
            }
            let _ = write!(self.fields, "{}={value:?}", field.name());
        }
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            self.message.push_str(value);
        } else {
            if !self.fields.is_empty() {
                self.fields.push(' ');
            }
            let _ = write!(self.fields, "{}={value}", field.name());
        }
    }
}

impl Subscriber for LogSink {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        *metadata.level() <= Level::WARN
    }

    fn new_span(&self, _span: &Attributes<'_>) -> Id {
        Id::from_u64(1)
    }

    fn record(&self, _span: &Id, _values: &Record<'_>) {}

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        if !self.enabled(event.metadata()) {
            return;
        }
        let mut line = EventLine::default();
        event.record(&mut line);
        let text = match (line.message.is_empty(), line.fields.is_empty()) {
            (false, false) => format!("{} ({})", line.message, line.fields),
            (false, true) => line.message,
            (true, false) => line.fields,
            (true, true) => return,
        };
        let level = event.metadata().level().as_str().to_ascii_lowercase();
        let target = event.metadata().target();
        write(&format!("{level}:{target}"), &text);
    }

    fn enter(&self, _span: &Id) {}

    fn exit(&self, _span: &Id) {}
}

pub fn init(data_dir: &Path) {
    let _ = fs::create_dir_all(data_dir);
    let path = data_dir.join("sulaq.log");
    let _ = TARGET.set(path);
    let _ = tracing::subscriber::set_global_default(LogSink);
    write(
        "boot",
        &format!(
            "start v{} {}/{} pid={}",
            env!("CARGO_PKG_VERSION"),
            std::env::consts::OS,
            std::env::consts::ARCH,
            std::process::id()
        ),
    );
}

fn append_line(path: &Path, tag: &str, message: &str) {
    if fs::metadata(path).is_ok_and(|meta| meta.len() >= MAX_LOG_BYTES) {
        let prev = path.with_extension("log.prev");
        let _ = fs::rename(path, prev);
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |span| span.as_secs());
    let cleaned = message.replace(['\r', '\n'], " ");
    if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(path) {
        let _ = writeln!(file, "[{now}] [{tag}] {cleaned}");
    }
}

pub fn write(tag: &str, message: &str) {
    let Some(path) = TARGET.get() else {
        return;
    };
    let Ok(_guard) = GATE.lock() else {
        return;
    };
    append_line(path, tag, message);
}

#[cfg(test)]
mod tests {
    use super::append_line;
    use std::fs;
    use std::path::PathBuf;

    #[test]
    fn writes_single_line_entries_to_log_file() {
        let dir: PathBuf = std::env::temp_dir().join(format!("sulaq-log-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("sulaq.log");
        append_line(&path, "boot", "line1\nline2");
        let saved = fs::read_to_string(&path).unwrap();
        assert!(saved.contains("[boot] line1 line2"));
        assert_eq!(saved.lines().count(), 1);
        let _ = fs::remove_dir_all(&dir);
    }
}
