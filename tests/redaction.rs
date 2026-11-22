//! Refused values never reach the logs (security review B-m8).
//!
//! A refused value can be a secret the user typed into the wrong key. The store logs the
//! layer, the file and the key of a refusal, never the value or a message that quotes it.
//! (`ConfigWarning::Broken.reason` still carries the message for the user's own UI; redaction
//! of `sensitive` keys there and in `explain` is CORE-003 acceptance 9, a later slice.)
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test code"
)]

mod common;

use std::fmt::Write as _;
use std::sync::{Arc, Mutex};

use common::{tmp, write};
use ouro_config::{ConfigDirs, ConfigWarning, OpenOptions, Registry, Store};

ouro_config::section! {
    /// Redaction stand-in.
    pub struct Demo in "demo" (version = 1) {
        /// A bounded number.
        n: u16 = 5, range = 1..=10, reload = hot;
    }
}

/// A `tracing` subscriber that writes every event's fields into one string.
struct Capture(Arc<Mutex<String>>);

struct Fields<'a>(&'a mut String);

impl tracing::field::Visit for Fields<'_> {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        let _ = write!(self.0, "{}={value:?} ", field.name());
    }
}

impl tracing::Subscriber for Capture {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        let mut line = String::new();
        event.record(&mut Fields(&mut line));
        let mut all = self.0.lock().unwrap();
        all.push_str(&line);
        all.push('\n');
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

/// Open a User-trust store over `config.toml` = `content` and return the captured log.
fn logs_of(content: &str) -> String {
    let t = tmp();
    write(&t.path().join("config/ouro/config.toml"), content);
    let registry = Registry::builder().with::<Demo>().build().unwrap();
    let opts = OpenOptions::user(ouro_config::app_name!("demo"), ConfigDirs::under(t.path()));
    let captured = Arc::new(Mutex::new(String::new()));
    let warnings = tracing::subscriber::with_default(Capture(Arc::clone(&captured)), || {
        Store::open(&opts, &registry).unwrap().1
    });
    assert!(
        warnings
            .iter()
            .any(|w| matches!(w, ConfigWarning::Broken { .. })),
        "{warnings:?}"
    );
    let text = captured.lock().unwrap().clone();
    text
}

#[test]
fn a_value_of_the_wrong_type_is_not_logged() {
    let logs = logs_of("[demo]\nn = \"hunter2-secret\"\n");
    assert!(logs.contains("config.value_refused"), "{logs}");
    assert!(logs.contains("demo.n"), "{logs}");
    assert!(!logs.contains("hunter2"), "{logs}");
}

#[test]
fn a_value_out_of_range_is_not_logged() {
    let logs = logs_of("[demo]\nn = 4242\n");
    assert!(logs.contains("config.value_refused"), "{logs}");
    assert!(!logs.contains("4242"), "{logs}");
}

#[test]
fn a_syntax_error_message_is_not_logged() {
    let logs = logs_of("[demo]\nn = \"hunter2-secret\n");
    assert!(logs.contains("config.file_broken"), "{logs}");
    assert!(!logs.contains("hunter2"), "{logs}");
}
