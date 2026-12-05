//! Byte and chunk counters (ARCHITECTURE §6.4).

use crate::types::Direction;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counters {
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_chunks: u64,
    pub tx_chunks: u64,
}

impl Counters {
    /// Counts one chunk of `len` bytes in direction `dir`.
    pub fn add(&mut self, dir: Direction, len: usize) {
        let len = u64::try_from(len).unwrap_or(u64::MAX);
        match dir {
            Direction::Rx => {
                self.rx_bytes = self.rx_bytes.saturating_add(len);
                self.rx_chunks = self.rx_chunks.saturating_add(1);
            }
            Direction::Tx => {
                self.tx_bytes = self.tx_bytes.saturating_add(len);
                self.tx_chunks = self.tx_chunks.saturating_add(1);
            }
        }
    }
}

/// `N B` below 1024, otherwise one decimal with KB, MB, GB or TB (1024 steps).
pub fn format_bytes(n: u64) -> String {
    const UNITS: [&str; 4] = ["KB", "MB", "GB", "TB"];
    if n < 1024 {
        return format!("{n} B");
    }
    let mut value = n as f64 / 1024.0;
    let mut unit = 0;
    // A value that would print as "1024.0" moves up to the next unit.
    while unit + 1 < UNITS.len() && (value * 10.0).round() / 10.0 >= 1024.0 {
        value /= 1024.0;
        unit += 1;
    }
    format!("{value:.1} {}", UNITS[unit])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_bytes_small() {
        assert_eq!(format_bytes(0), "0 B");
        assert_eq!(format_bytes(1023), "1023 B");
    }

    #[test]
    fn format_bytes_kb() {
        assert_eq!(format_bytes(1024), "1.0 KB");
        assert_eq!(format_bytes(1536), "1.5 KB");
    }

    #[test]
    fn format_bytes_mb_gb() {
        assert_eq!(format_bytes(1_048_576), "1.0 MB");
        assert_eq!(format_bytes(1_073_741_824), "1.0 GB");
    }

    #[test]
    fn format_bytes_extra() {
        assert_eq!(format_bytes(1_099_511_627_776), "1.0 TB");
        assert_eq!(format_bytes(1_048_575), "1.0 MB");
        assert_eq!(format_bytes(u64::MAX), "16777216.0 TB");
    }

    #[test]
    fn counters_default_is_zero() {
        assert_eq!(
            Counters::default(),
            Counters {
                rx_bytes: 0,
                tx_bytes: 0,
                rx_chunks: 0,
                tx_chunks: 0
            }
        );
    }

    #[test]
    fn counters_add_by_direction() {
        let mut c = Counters::default();
        c.add(Direction::Rx, 10);
        c.add(Direction::Rx, 5);
        c.add(Direction::Tx, 7);
        assert_eq!(
            c,
            Counters {
                rx_bytes: 15,
                tx_bytes: 7,
                rx_chunks: 2,
                tx_chunks: 1
            }
        );
    }
}
