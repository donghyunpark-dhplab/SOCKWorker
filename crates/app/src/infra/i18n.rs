//! Text lookup (ARCHITECTURE §13.3). The dictionaries live in `crate::i18n`; this merges every
//! area.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Mutex, OnceLock};

use super::{diaglog, ffi};
use crate::i18n::AREAS;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lang {
    Ko,
    En,
}

static LANG: AtomicU8 = AtomicU8::new(LANG_EN);
const LANG_KO: u8 = 0;
const LANG_EN: u8 = 1;

type Map = HashMap<&'static str, &'static str>;

struct Dict {
    ko: Map,
    en: Map,
}

/// Every area merged. A key that appears twice keeps its first text (the tests forbid duplicates).
fn dict() -> &'static Dict {
    static DICT: OnceLock<Dict> = OnceLock::new();
    DICT.get_or_init(|| {
        let mut d = Dict {
            ko: Map::new(),
            en: Map::new(),
        };
        for area in AREAS {
            for (k, v) in area.ko {
                d.ko.entry(k).or_insert(v);
            }
            for (k, v) in area.en {
                d.en.entry(k).or_insert(v);
            }
        }
        d
    })
}

/// `key` in `lang`, else in English.
fn lookup(lang: Lang, key: &str) -> Option<&'static str> {
    let d = dict();
    let primary = match lang {
        Lang::Ko => &d.ko,
        Lang::En => &d.en,
    };
    primary.get(key).or_else(|| d.en.get(key)).copied()
}

/// Missing keys: the key itself as a `'static` string (leaked once per distinct key), warned once.
fn missing(key: &str) -> &'static str {
    static MISSING: OnceLock<Mutex<HashMap<String, &'static str>>> = OnceLock::new();
    let map = MISSING.get_or_init(|| Mutex::new(HashMap::new()));
    let mut map = map.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(s) = map.get(key) {
        return s;
    }
    let leaked: &'static str = Box::leak(key.to_owned().into_boxed_str());
    map.insert(key.to_owned(), leaked);
    drop(map);
    diaglog::warn(&format!("i18n: missing text for key {key:?}"));
    leaked
}

/// Current → En → key itself (warn once per missing key).
pub fn t(key: &str) -> &'static str {
    lookup(current(), key).unwrap_or_else(|| missing(key))
}

/// "{name}" placeholders. A placeholder without an argument stays as written.
pub fn tf(key: &str, args: &[(&str, &str)]) -> String {
    substitute(t(key), args)
}

pub fn set_lang(lang: Lang) {
    LANG.store(
        if lang == Lang::Ko { LANG_KO } else { LANG_EN },
        Ordering::Relaxed,
    );
}

pub fn current() -> Lang {
    if LANG.load(Ordering::Relaxed) == LANG_KO {
        Lang::Ko
    } else {
        Lang::En
    }
}

/// Held for its whole run by every test that calls `set_lang`, so no other test switches the
/// process-wide language in the middle of it (tests run in parallel). Without it a switch could
/// land inside one frame: the log bar drawn in one language and the column headings below it in
/// the other. A test that failed while holding it does not block the others (poison ignored).
///
/// Every holder starts in English, whatever the test before it left: a test may end in Korean,
/// or fail before it switches back, and a holder that expects English text without setting it
/// then saw Korean (seen: an export named with the Korean word for "client" instead of
/// "TCP_client_…").
#[cfg(test)]
pub(crate) fn set_lang_test_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: Mutex<()> = Mutex::new(());
    let guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    set_lang(Lang::En);
    guard
}

/// Korean OS → Ko, otherwise En.
pub fn os_lang() -> Lang {
    match ffi::ui_language_is_korean() {
        Some(true) => Lang::Ko,
        Some(false) => Lang::En,
        None => lang_from_env(|name| std::env::var(name).ok()),
    }
}

/// Linux: the first non-empty of `LC_ALL`, `LC_MESSAGES`, `LANG` decides ("ko", "ko_KR.UTF-8", ...).
fn lang_from_env(get: impl Fn(&str) -> Option<String>) -> Lang {
    let value = ["LC_ALL", "LC_MESSAGES", "LANG"]
        .into_iter()
        .find_map(|n| get(n).filter(|v| !v.is_empty()));
    match value {
        Some(v) if is_korean_locale(&v) => Lang::Ko,
        _ => Lang::En,
    }
}

fn is_korean_locale(v: &str) -> bool {
    let lower = v.to_ascii_lowercase();
    match lower.strip_prefix("ko") {
        Some(rest) => rest.is_empty() || rest.starts_with(['_', '.', '@', '-']),
        None => false,
    }
}

/// The `{name}` placeholders of a text, in order.
#[cfg(test)]
fn placeholders(text: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(open) = rest.find('{') {
        let after = &rest[open + 1..];
        let Some(close) = after.find('}') else {
            break;
        };
        out.push(&after[..close]);
        rest = &after[close + 1..];
    }
    out
}

/// One pass over `template`, so a substituted value is never scanned for placeholders again.
fn substitute(template: &str, args: &[(&str, &str)]) -> String {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(open) = rest.find('{') {
        out.push_str(&rest[..open]);
        let after = &rest[open + 1..];
        match after.find('}') {
            Some(close) => {
                let name = &after[..close];
                match args.iter().find(|(k, _)| *k == name) {
                    Some((_, v)) => out.push_str(v),
                    None => {
                        out.push('{');
                        out.push_str(name);
                        out.push('}');
                    }
                }
                rest = &after[close + 1..];
            }
            None => {
                out.push_str(&rest[open..]);
                rest = "";
            }
        }
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use sock_core::ErrorCode;

    use super::*;
    use crate::i18n::Area;

    fn keys(list: &[(&'static str, &'static str)]) -> BTreeSet<&'static str> {
        list.iter().map(|(k, _)| *k).collect()
    }

    fn text<'a>(list: &'a [(&'static str, &'static str)], key: &str) -> &'a str {
        list.iter()
            .find(|(k, _)| *k == key)
            .map(|(_, v)| *v)
            .unwrap()
    }

    fn placeholder_set(s: &str) -> BTreeSet<&str> {
        placeholders(s).into_iter().collect()
    }

    fn all_error_codes() -> [ErrorCode; 24] {
        use ErrorCode::*;
        [
            ResolveFailed,
            ConnectRefused,
            ConnectTimeout,
            AddrInUse,
            AddrNotAvailable,
            PermissionDenied,
            ConnectionReset,
            ConnectionAborted,
            PeerUnreachable,
            NotConnected,
            NoSuchConn,
            QueueFull,
            DataTooLarge,
            MaxClients,
            SessionExists,
            SessionNotFound,
            BadTarget,
            Io,
            TlsHandshake,
            TlsCertificate,
            TlsNoCloseNotify,
            BadCertFile,
            NeedsElevation,
            Unsupported,
        ]
    }

    // ---- dictionary rules (ARCHITECTURE §13.3) ----

    /// The words of the Worker series glossary: Korean says "connection" one way only; English says
    /// "timeout", never "time limit"; a packet's destination is not called the target; what writes a
    /// file is "Export" (in Korean too), and "Save" stays for what the app keeps.
    #[test]
    fn screen_words_follow_the_glossary() {
        for a in AREAS {
            for (k, v) in a.ko {
                assert!(!v.contains("접속"), "{k}: {v}");
                assert!(!v.contains("대상 주소"), "{k}: {v}");
            }
            for (k, v) in a.en {
                assert!(!v.to_lowercase().contains("time limit"), "{k}: {v}");
            }
        }
        // The texts of writing a log or a pcap to a file.
        let export = [
            "common.save",
            "common.save_title_log",
            "common.save_title_pcap",
            "common.save_file",
            "common.save_overwrite",
            "common.save_blocked",
            "toast.save_dialog_open",
            "toast.save_dialog_failed",
            "log.save",
            "log.save_text",
            "log.save_hex",
            "log.save_pcap",
            "log.save_pcap_tip",
            "log.save_evicted",
            "log.save_evicted_one",
            "session.log_saved",
            "session.log_save_failed",
            "session.pcap_nothing",
        ];
        for key in export {
            let a = AREAS
                .iter()
                .find(|a| a.ko.iter().any(|(k, _)| *k == key))
                .unwrap_or_else(|| panic!("{key}"));
            let (ko, en) = (text(a.ko, key), text(a.en, key));
            assert!(ko.contains("내보") && !ko.contains("저장"), "{key}: {ko}");
            let en = en.to_lowercase();
            assert!(en.contains("export") && !en.contains("save"), "{key}: {en}");
        }
    }

    /// Glossary decisions of 0.2.0 (GM-28, GM-29, GM-44 to GM-46): an address typed in is the
    /// destination, not the "remote" one; nothing "listens" outside the state name; the bind field
    /// is named by what it does with the word in brackets; a connection's age has units (never
    /// "01:42", which reads as a time of day); the ALPN result is a sentence, never a dash.
    #[test]
    fn glossary_words_of_0_2_0() {
        for a in AREAS {
            for (k, v) in a.ko {
                assert!(!v.contains("원격 주소"), "{k}: {v}");
                assert!(!v.contains("바인드 주소"), "{k}: {v}");
                assert!(!v.contains("듣는"), "{k}: {v}");
            }
            for (k, v) in a.en {
                assert!(!v.to_lowercase().contains("remote address"), "{k}: {v}");
            }
        }
        let session = AREAS
            .iter()
            .find(|a| a.ko.iter().any(|(k, _)| *k == "session.conn_detail"))
            .expect("session area");
        let ko = |key| text(session.ko, key);
        let en = |key| text(session.en, key);
        assert!(ko("session.conn_detail").starts_with("연결된 지 {time}"));
        assert!(en("session.conn_detail").starts_with("Connected for {time}"));
        for key in [
            "session.elapsed_s",
            "session.elapsed_m_s",
            "session.elapsed_h_m",
        ] {
            assert!(!ko(key).contains(':') && !en(key).contains(':'), "{key}");
        }
        for key in [
            "session.tls_alpn_not_offered",
            "session.tls_alpn_not_selected",
        ] {
            for v in [ko(key), en(key)] {
                assert!(v.chars().any(char::is_alphabetic), "{key}: {v}");
                assert!(!v.contains('–') && !v.contains('-'), "{key}: {v}");
            }
        }
        assert_eq!(ko("session.bind"), "받을 주소(바인드)");
    }

    #[test]
    fn ko_and_en_have_the_same_keys_in_every_area() {
        for a in AREAS {
            assert_eq!(keys(a.ko), keys(a.en), "area {}", a.name);
            assert_eq!(
                a.ko.len(),
                keys(a.ko).len(),
                "area {} (ko) repeats a key",
                a.name
            );
            assert_eq!(
                a.en.len(),
                keys(a.en).len(),
                "area {} (en) repeats a key",
                a.name
            );
        }
    }

    #[test]
    fn placeholders_match_between_ko_and_en() {
        for a in AREAS {
            for (k, ko) in a.ko {
                assert_eq!(
                    placeholder_set(ko),
                    placeholder_set(text(a.en, k)),
                    "area {} key {k}",
                    a.name
                );
            }
        }
    }

    #[test]
    fn values_are_not_empty() {
        for a in AREAS {
            for (k, v) in a.ko.iter().chain(a.en) {
                assert!(!v.trim().is_empty(), "area {} key {k}", a.name);
            }
        }
    }

    #[test]
    fn keys_do_not_overlap_between_areas() {
        let mut owner: HashMap<&str, &str> = HashMap::new();
        for a in AREAS {
            for k in keys(a.ko).into_iter().chain(keys(a.en)) {
                if let Some(prev) = owner.insert(k, a.name) {
                    assert_eq!(prev, a.name, "key {k} is in areas {prev} and {}", a.name);
                }
            }
        }
    }

    #[test]
    fn keys_start_with_the_prefix_of_their_area() {
        for a in AREAS {
            for k in keys(a.ko).into_iter().chain(keys(a.en)) {
                assert!(
                    a.prefixes.iter().any(|p| k.starts_with(p)),
                    "area {} key {k}",
                    a.name
                );
            }
        }
    }

    #[test]
    fn area_prefixes_do_not_overlap() {
        for (i, a) in AREAS.iter().enumerate() {
            for b in &AREAS[i + 1..] {
                for p in a.prefixes {
                    for q in b.prefixes {
                        assert!(
                            !p.starts_with(q) && !q.starts_with(p),
                            "{p} ({}) vs {q} ({})",
                            a.name,
                            b.name
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn every_error_code_has_a_text_in_both_languages() {
        let common: &Area = &AREAS[0];
        assert_eq!(common.name, "common");
        let codes = all_error_codes();
        assert_eq!(
            codes.iter().map(|c| c.key()).collect::<BTreeSet<_>>().len(),
            24
        );
        for code in codes {
            assert!(code.key().starts_with("error."));
            assert!(
                common.ko.iter().any(|(k, _)| *k == code.key()),
                "ko {}",
                code.key()
            );
            assert!(
                common.en.iter().any(|(k, _)| *k == code.key()),
                "en {}",
                code.key()
            );
        }
        let error_keys = keys(common.en)
            .into_iter()
            .filter(|k| k.starts_with("error."))
            .count();
        assert_eq!(error_keys, 24, "no stray error.* keys");
    }

    // ---- lookup ----

    #[test]
    fn lookup_prefers_the_language_then_english() {
        assert_eq!(lookup(Lang::En, "error.io"), Some("An I/O error occurred."));
        assert_eq!(
            lookup(Lang::Ko, "error.io"),
            Some("입출력 오류가 났습니다.")
        );
        assert_eq!(lookup(Lang::Ko, "no.such.key"), None);
        assert_eq!(lookup(Lang::En, "no.such.key"), None);
    }

    #[test]
    fn missing_keys_return_the_key_and_stay_the_same_string() {
        let a = missing("test.missing.key");
        let b = missing("test.missing.key");
        assert_eq!(a, "test.missing.key");
        assert!(std::ptr::eq(a, b), "leaked once per key");
        assert_eq!(t("test.another.missing"), "test.another.missing");
    }

    /// Changes the process-wide language, so it holds `set_lang_test_lock`.
    #[test]
    fn set_lang_switches_t_and_tf() {
        let _lang = set_lang_test_lock();
        set_lang(Lang::Ko);
        assert_eq!(current(), Lang::Ko);
        assert_eq!(t("common.close"), "닫기");
        assert_eq!(tf("about.version", &[("version", "0.1.0")]), "버전 0.1.0");
        set_lang(Lang::En);
        assert_eq!(current(), Lang::En);
        assert_eq!(t("common.close"), "Close");
        assert_eq!(
            tf("about.version", &[("version", "0.1.0")]),
            "Version 0.1.0"
        );
        set_lang(Lang::En);
    }

    #[test]
    fn substitute_rules() {
        assert_eq!(
            substitute("a {x} b {y}", &[("x", "1"), ("y", "2")]),
            "a 1 b 2"
        );
        assert_eq!(
            substitute("{x}{x}", &[("x", "{y}")]),
            "{y}{y}",
            "values are not rescanned"
        );
        assert_eq!(substitute("a {z} b", &[("x", "1")]), "a {z} b");
        assert_eq!(substitute("open { brace", &[]), "open { brace");
        assert_eq!(substitute("한글 {이름}", &[("이름", "값")]), "한글 값");
        assert_eq!(substitute("", &[("x", "1")]), "");
    }

    #[test]
    fn placeholder_scan() {
        assert_eq!(placeholders("a {x} {y} {x}"), ["x", "y", "x"]);
        assert!(placeholders("none").is_empty());
        assert!(placeholders("{open").is_empty());
    }

    // ---- OS language ----

    #[test]
    fn env_language_rules() {
        let env = |pairs: &'static [(&'static str, &'static str)]| {
            move |n: &str| {
                pairs
                    .iter()
                    .find(|(k, _)| *k == n)
                    .map(|(_, v)| v.to_string())
            }
        };
        assert_eq!(lang_from_env(env(&[("LANG", "ko_KR.UTF-8")])), Lang::Ko);
        assert_eq!(lang_from_env(env(&[("LANG", "en_US.UTF-8")])), Lang::En);
        assert_eq!(lang_from_env(env(&[])), Lang::En);
        // LC_ALL beats LC_MESSAGES beats LANG; empty values are skipped.
        assert_eq!(
            lang_from_env(env(&[("LC_ALL", "en_US"), ("LANG", "ko_KR")])),
            Lang::En
        );
        assert_eq!(
            lang_from_env(env(&[
                ("LC_ALL", ""),
                ("LC_MESSAGES", "ko_KR"),
                ("LANG", "en_US")
            ])),
            Lang::Ko
        );
        assert_eq!(
            lang_from_env(env(&[("LC_ALL", ""), ("LANG", "ko")])),
            Lang::Ko
        );
        assert_eq!(lang_from_env(env(&[("LANG", "C")])), Lang::En);
        assert!(!is_korean_locale("kok_IN"), "Konkani is not Korean");
        assert!(is_korean_locale("KO_kr"));
        assert!(is_korean_locale("ko@euro"));
    }

    #[test]
    fn os_lang_returns_something() {
        let l = os_lang();
        assert!(l == Lang::Ko || l == Lang::En);
    }
}
