//! Window icon (ARCHITECTURE §13.4): `sockworker-icon-256.png`, embedded and decoded with eframe's
//! PNG reader.

use eframe::egui;

use super::diaglog;

const ICON_256_PNG: &[u8] = include_bytes!("../../assets/app-icon/sockworker-icon-256.png");

/// The window icon, or `None` (with a warning in the diagnostic log) when the PNG cannot be read.
pub fn window_icon() -> Option<egui::IconData> {
    match eframe::icon_data::from_png_bytes(ICON_256_PNG) {
        Ok(icon) => Some(icon),
        Err(e) => {
            diaglog::warn(&format!(
                "window icon: cannot read sockworker-icon-256.png: {e}"
            ));
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ---- SHA-256 (FIPS 180-4), std only, test use only ----

    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    fn sha256_hex(data: &[u8]) -> String {
        let mut h: [u32; 8] = [
            0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
            0x5be0cd19,
        ];
        let mut msg = data.to_vec();
        msg.push(0x80);
        while msg.len() % 64 != 56 {
            msg.push(0);
        }
        msg.extend_from_slice(&((data.len() as u64) * 8).to_be_bytes());
        for block in msg.as_chunks::<64>().0 {
            let mut w = [0u32; 64];
            for (i, word) in block.as_chunks::<4>().0.iter().enumerate() {
                w[i] = u32::from_be_bytes(*word);
            }
            for i in 16..64 {
                let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
                let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
                w[i] = w[i - 16]
                    .wrapping_add(s0)
                    .wrapping_add(w[i - 7])
                    .wrapping_add(s1);
            }
            let mut v = h;
            for i in 0..64 {
                let s1 = v[4].rotate_right(6) ^ v[4].rotate_right(11) ^ v[4].rotate_right(25);
                let ch = (v[4] & v[5]) ^ (!v[4] & v[6]);
                let t1 = v[7]
                    .wrapping_add(s1)
                    .wrapping_add(ch)
                    .wrapping_add(K[i])
                    .wrapping_add(w[i]);
                let s0 = v[0].rotate_right(2) ^ v[0].rotate_right(13) ^ v[0].rotate_right(22);
                let maj = (v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]);
                let t2 = s0.wrapping_add(maj);
                v = [
                    t1.wrapping_add(t2),
                    v[0],
                    v[1],
                    v[2],
                    v[3].wrapping_add(t1),
                    v[4],
                    v[5],
                    v[6],
                ];
            }
            for (a, b) in h.iter_mut().zip(v) {
                *a = a.wrapping_add(b);
            }
        }
        h.iter().map(|x| format!("{x:08x}")).collect()
    }

    #[test]
    fn sha256_known_answers() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
            "two-block message"
        );
        // 55, 56 and 64 bytes straddle the padding boundaries.
        for n in [55usize, 56, 63, 64, 65] {
            assert_eq!(sha256_hex(&vec![b'a'; n]).len(), 64);
        }
        assert_eq!(
            sha256_hex(&vec![b'a'; 1_000_000]),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
    }

    /// (file name, bytes) of the 12 files of `assets/app-icon/` that the README lists.
    fn icon_files() -> [(&'static str, &'static [u8]); 12] {
        macro_rules! f {
            ($n:literal) => {
                (
                    $n,
                    include_bytes!(concat!("../../assets/app-icon/", $n)) as &[u8],
                )
            };
        }
        [
            f!("icon.ico"),
            f!("sockworker-icon.svg"),
            f!("sockworker-icon-small.svg"),
            f!("sockworker-icon-16.png"),
            f!("sockworker-icon-24.png"),
            f!("sockworker-icon-32.png"),
            f!("sockworker-icon-48.png"),
            f!("sockworker-icon-64.png"),
            f!("sockworker-icon-128.png"),
            f!("sockworker-icon-256.png"),
            f!("sockworker-icon-512.png"),
            f!("SOURCE.md"),
        ]
    }

    /// "<64 hex>  <name>" lines of the README's hash block.
    fn readme_hashes() -> Vec<(String, String)> {
        let readme = include_str!("../../assets/app-icon/README.md");
        readme
            .lines()
            .filter_map(|l| {
                let (hash, name) = l.trim_end().split_once("  ")?;
                (hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()))
                    .then(|| (hash.to_string(), name.to_string()))
            })
            .collect()
    }

    #[test]
    fn app_icon_files_match_the_readme_hashes() {
        let listed = readme_hashes();
        assert_eq!(listed.len(), 12, "README lists 12 files: {listed:?}");
        for (name, bytes) in icon_files() {
            let (hash, _) = listed
                .iter()
                .find(|(_, n)| n == name)
                .unwrap_or_else(|| panic!("{name} not in README"));
            assert_eq!(&sha256_hex(bytes), hash, "{name}");
        }
    }

    #[test]
    fn window_icon_is_the_256_png() {
        let icon = window_icon().expect("the embedded PNG decodes");
        assert_eq!((icon.width, icon.height), (256, 256));
        assert_eq!(icon.rgba.len(), 256 * 256 * 4);
        assert!(
            icon.rgba.as_chunks::<4>().0.iter().any(|p| p[3] != 0),
            "not fully transparent"
        );
    }
}
