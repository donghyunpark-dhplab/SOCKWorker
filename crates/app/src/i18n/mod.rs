//! Dictionaries per area (ARCHITECTURE §13.3). `infra::i18n` merges `AREAS`.

pub mod common;
pub mod log;
pub mod session;

pub struct Area {
    // Read only by the tests that check each area's keys.
    #[cfg_attr(not(test), allow(dead_code))]
    pub name: &'static str,
    #[cfg_attr(not(test), allow(dead_code))]
    pub prefixes: &'static [&'static str],
    pub ko: &'static [(&'static str, &'static str)],
    pub en: &'static [(&'static str, &'static str)],
}

pub const AREAS: &[Area] = &[common::AREA, session::AREA, log::AREA];
