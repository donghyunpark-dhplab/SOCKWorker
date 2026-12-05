use std::collections::VecDeque;

use sock_core::ConnId;
use sock_core::addr::AddrError;
use sock_core::codec::{CodecError, LineEnding};
use sock_core::limits::{REPEAT_COUNT_DEFAULT, REPEAT_INTERVAL_MS_DEFAULT};

use crate::consts::{DEFAULT_RAW_REMOTE, DEFAULT_UDP_REMOTE, HISTORY_MAX};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SendMode {
    Text,
    Hex,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ComposeTarget {
    AllConns,
    Conn(ConnId),
}

pub struct Composer {
    pub mode: SendMode,
    pub line_ending: LineEnding,
    pub input: String,
    /// TCP server only.
    pub target: ComposeTarget,
    /// UDP only.
    pub udp_remote: String,
    /// Raw IP only: the destination address (ARCHITECTURE §12.7).
    pub raw_remote: String,
    pub repeat_on: bool,
    pub repeat_interval_ms: u32,
    pub repeat_count: u32,
    /// Newest first, at most HISTORY_MAX.
    pub history: VecDeque<String>,
    pub history_pos: Option<usize>,
    /// The input as it was before the first Up; given back by Down from `history[0]`.
    saved_input: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ComposeError {
    NotOpen,
    Empty,
    Codec(CodecError),
    Addr(AddrError),
    RepeatRange,
    /// Raw IP: the destination is not an IP address (ARCHITECTURE §12.7).
    Host(AddrError),
    /// Ping and capture sessions send nothing (ARCHITECTURE §12.7).
    NotSendable,
}

impl Composer {
    /// Defaults of a new session (ARCHITECTURE §11.2).
    pub(super) fn new() -> Self {
        Self {
            mode: SendMode::Text,
            line_ending: LineEnding::None,
            input: String::new(),
            target: ComposeTarget::AllConns,
            udp_remote: DEFAULT_UDP_REMOTE.to_string(),
            raw_remote: DEFAULT_RAW_REMOTE.to_string(),
            repeat_on: false,
            repeat_interval_ms: REPEAT_INTERVAL_MS_DEFAULT,
            repeat_count: REPEAT_COUNT_DEFAULT,
            history: VecDeque::new(),
            history_pos: None,
            saved_input: String::new(),
        }
    }

    /// Up key: one step to an older entry; stops at the oldest.
    pub(super) fn history_prev(&mut self) {
        let next = match self.history_pos {
            None => 0,
            Some(p) => p + 1,
        };
        let Some(entry) = self.history.get(next) else {
            return; // empty history, or already at the oldest
        };
        let entry = entry.clone();
        if self.history_pos.is_none() {
            self.saved_input = std::mem::take(&mut self.input);
        }
        self.input = entry;
        self.history_pos = Some(next);
    }

    /// Down key: one step to a newer entry; from `history[0]` gives back the saved input.
    pub(super) fn history_next(&mut self) {
        match self.history_pos {
            None => {}
            Some(0) => {
                self.history_pos = None;
                self.input = std::mem::take(&mut self.saved_input);
            }
            Some(p) => {
                if let Some(entry) = self.history.get(p - 1) {
                    self.input = entry.clone();
                    self.history_pos = Some(p - 1);
                }
            }
        }
    }

    /// After a successful send: the input goes to the front of the history
    /// (unless it is empty or equals the front) and the history position is reset.
    pub(super) fn record_sent(&mut self) {
        if !self.input.is_empty() && self.history.front() != Some(&self.input) {
            self.history.push_front(self.input.clone());
            self.history.truncate(HISTORY_MAX);
        }
        self.history_pos = None;
        self.saved_input.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with_history(items: &[&str]) -> Composer {
        let mut c = Composer::new();
        c.history = items.iter().map(|s| s.to_string()).collect();
        c
    }

    #[test]
    fn new_has_design_defaults() {
        let c = Composer::new();
        assert_eq!(c.mode, SendMode::Text);
        assert_eq!(c.line_ending, LineEnding::None);
        assert_eq!(c.input, "");
        assert_eq!(c.target, ComposeTarget::AllConns);
        assert_eq!(c.udp_remote, DEFAULT_UDP_REMOTE);
        assert!(!c.repeat_on);
        assert_eq!(c.repeat_interval_ms, REPEAT_INTERVAL_MS_DEFAULT);
        assert_eq!(c.repeat_count, REPEAT_COUNT_DEFAULT);
        assert!(c.history.is_empty());
        assert_eq!(c.history_pos, None);
    }

    #[test]
    fn history_prev_walks_to_oldest_and_stops() {
        let mut c = with_history(&["new", "mid", "old"]);
        c.input = "typing".to_string();
        c.history_prev();
        assert_eq!((c.history_pos, c.input.as_str()), (Some(0), "new"));
        c.history_prev();
        assert_eq!((c.history_pos, c.input.as_str()), (Some(1), "mid"));
        c.history_prev();
        assert_eq!((c.history_pos, c.input.as_str()), (Some(2), "old"));
        c.history_prev();
        assert_eq!((c.history_pos, c.input.as_str()), (Some(2), "old"));
    }

    #[test]
    fn history_next_walks_back_and_restores_saved_input() {
        let mut c = with_history(&["new", "old"]);
        c.input = "typing".to_string();
        c.history_prev();
        c.history_prev();
        c.history_next();
        assert_eq!((c.history_pos, c.input.as_str()), (Some(0), "new"));
        c.history_next();
        assert_eq!((c.history_pos, c.input.as_str()), (None, "typing"));
        // Down with no position does nothing.
        c.history_next();
        assert_eq!((c.history_pos, c.input.as_str()), (None, "typing"));
    }

    #[test]
    fn history_keys_do_nothing_on_empty_history() {
        let mut c = Composer::new();
        c.input = "typing".to_string();
        c.history_prev();
        assert_eq!((c.history_pos, c.input.as_str()), (None, "typing"));
        c.history_next();
        assert_eq!((c.history_pos, c.input.as_str()), (None, "typing"));
    }

    #[test]
    fn record_sent_puts_input_in_front_once() {
        let mut c = Composer::new();
        c.input = "a".to_string();
        c.record_sent();
        c.record_sent();
        assert_eq!(c.history, ["a"]);
        c.input = "b".to_string();
        c.record_sent();
        assert_eq!(c.history, ["b", "a"]);
        // Not the front: inserted again.
        c.input = "a".to_string();
        c.record_sent();
        assert_eq!(c.history, ["a", "b", "a"]);
        assert_eq!(c.input, "a");
    }

    #[test]
    fn record_sent_skips_empty_input() {
        let mut c = with_history(&["x"]);
        c.history_prev();
        c.input.clear();
        c.record_sent();
        assert_eq!(c.history, ["x"]);
        assert_eq!(c.history_pos, None);
        assert_eq!(c.input, "");
    }

    #[test]
    fn record_sent_keeps_at_most_history_max() {
        let mut c = Composer::new();
        for i in 0..HISTORY_MAX + 5 {
            c.input = i.to_string();
            c.record_sent();
        }
        assert_eq!(c.history.len(), HISTORY_MAX);
        assert_eq!(c.history[0], (HISTORY_MAX + 4).to_string());
    }

    #[test]
    fn record_sent_resets_position() {
        let mut c = with_history(&["x"]);
        c.input = "typing".to_string();
        c.history_prev();
        c.record_sent();
        assert_eq!(c.history_pos, None);
        assert_eq!(c.input, "x");
        assert_eq!(c.history, ["x"]);
    }
}
