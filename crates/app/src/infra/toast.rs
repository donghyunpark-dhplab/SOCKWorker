//! Toasts (ARCHITECTURE §12.9): short messages stacked in the lower right corner of the window,
//! drawn by `worker_ui::toast::Toasts`. SockWorker gives them their wording ([`texts`]), the hint
//! line of an engine notice ([`hint_key`]), and opens the folder of an "open folder" click itself
//! (`App`).

use sock_core::ErrorCode;
use worker_ui::toast::ToastTexts;

use super::i18n;

/// The texts of the toasts' buttons, in the current language.
pub fn texts() -> ToastTexts<'static> {
    ToastTexts {
        open_folder: i18n::t("toast.open_folder"),
        dismiss: i18n::t("toast.dismiss"),
    }
}

/// The line under an engine notice's summary (ARCHITECTURE §12.9): what to do for a few error
/// codes, and what a TLS close without close_notify means. `None`: no such line.
pub fn hint_key(code: ErrorCode) -> Option<&'static str> {
    match code {
        ErrorCode::ConnectRefused => Some("toast.hint_connect_refused"),
        ErrorCode::ConnectTimeout => Some("toast.hint_connect_timeout"),
        ErrorCode::AddrInUse => Some("toast.hint_addr_in_use"),
        ErrorCode::PermissionDenied => Some("toast.hint_permission_denied"),
        ErrorCode::NeedsElevation => Some("toast.hint_needs_elevation"),
        ErrorCode::TlsNoCloseNotify => Some("toast.hint_tls_no_close_notify"),
        ErrorCode::TlsHandshake => Some("toast.hint_tls_handshake"),
        ErrorCode::TlsCertificate => Some("toast.hint_tls_certificate"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A hint for refused, timed out, address in use, permission and administrator errors, an
    /// "it means" line for a TLS close without close_notify; every key is in the dictionary (both
    /// languages) (ARCHITECTURE §12.9).
    #[test]
    fn hint_keys() {
        use ErrorCode::*;
        let with = [
            ConnectRefused,
            ConnectTimeout,
            AddrInUse,
            PermissionDenied,
            NeedsElevation,
            TlsNoCloseNotify,
            TlsHandshake,
            TlsCertificate,
        ];
        for code in with {
            let key = hint_key(code).unwrap();
            for table in [crate::i18n::common::KO, crate::i18n::common::EN] {
                assert!(table.iter().any(|(k, _)| *k == key), "{key}");
            }
        }
        for code in [ResolveFailed, Io, ConnectionReset, Unsupported] {
            assert_eq!(hint_key(code), None, "{code:?}");
        }
    }
}
