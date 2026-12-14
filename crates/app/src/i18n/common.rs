//! Dictionary of the foundation: `common.*`, `error.*` (ARCHITECTURE §3.5), `about.*`, `toast.*`.
//!
//! Wording follows ARCHITECTURE §1.4 and the series glossary: 세션, 연결, 상대, 대상, N회, 보내기,
//! 로그, 내보내기 (Session, Connection, Peer, Target, N chunks, Send, Log, Export).

use super::Area;

pub const AREA: Area = Area {
    name: "common",
    prefixes: &["common.", "error.", "about.", "toast."],
    ko: KO,
    en: EN,
};

pub const KO: &[(&str, &str)] = &[
    // common
    ("common.app_name", "SockWorker"),
    ("common.ok", "확인"),
    ("common.cancel", "취소"),
    ("common.close", "닫기"),
    ("common.copy", "복사"),
    // save dialog (ARCHITECTURE §12.10)
    ("common.save", "내보내기"),
    ("common.save_title_log", "로그 내보내기"),
    ("common.save_title_pcap", "pcap 내보내기"),
    ("common.save_filter_text", "텍스트 파일 (*.txt)"),
    ("common.save_filter_pcap", "pcap 파일 (*.pcap)"),
    ("common.save_filter_all", "모든 파일 (*.*)"),
    ("common.save_file", "내보낼 파일"),
    (
        "common.save_overwrite",
        "이미 있는 파일입니다. 내보내면 덮어씁니다.",
    ),
    (
        "common.save_no_folder",
        "폴더가 없습니다. 있는 폴더 안의 파일 이름을 적으세요.",
    ),
    (
        "common.save_blocked",
        "있는 폴더 안의 파일 이름을 적어야 내보낼 수 있습니다.",
    ),
    // error (one per ErrorCode, ARCHITECTURE §3.5)
    ("error.resolve_failed", "호스트 이름을 찾지 못했습니다."),
    ("error.connect_refused", "상대가 연결을 거부했습니다."),
    ("error.connect_timeout", "연결 시간이 초과되었습니다."),
    ("error.addr_in_use", "이 주소와 포트는 이미 사용 중입니다."),
    (
        "error.addr_not_available",
        "이 컴퓨터에서 쓸 수 없는 주소입니다.",
    ),
    (
        "error.permission_denied",
        "권한이 없습니다. 예약된 포트이거나 브로드캐스트가 꺼져 있을 수 있습니다.",
    ),
    ("error.connection_reset", "상대가 연결을 강제로 끊었습니다."),
    ("error.connection_aborted", "연결이 중단되었습니다."),
    ("error.peer_unreachable", "상대에게 닿지 않습니다."),
    (
        "error.not_connected",
        "세션이 열려 있지 않거나 보낼 연결이 없습니다.",
    ),
    ("error.no_such_conn", "없는 연결입니다."),
    ("error.queue_full", "보내기 대기열이 가득 찼습니다."),
    ("error.data_too_large", "데이터가 너무 큽니다."),
    (
        "error.max_clients",
        "최대 연결 수에 이르러 새 연결을 거절했습니다.",
    ),
    ("error.session_exists", "이미 열려 있는 세션입니다."),
    ("error.session_not_found", "세션을 찾지 못했습니다."),
    ("error.bad_target", "이 세션 종류에는 맞지 않는 대상입니다."),
    ("error.io", "입출력 오류가 났습니다."),
    (
        "error.tls_handshake",
        "TLS 연결 설정(handshake)에 실패했습니다.",
    ),
    ("error.tls_certificate", "인증서를 확인하지 못했습니다."),
    (
        "error.tls_no_close_notify",
        "상대가 TLS close_notify 없이 연결을 닫았습니다.",
    ),
    ("error.bad_cert_file", "인증서나 키 파일을 읽지 못했습니다."),
    (
        "error.needs_elevation",
        "관리자 권한(Windows)이나 CAP_NET_RAW(Linux)가 필요합니다.",
    ),
    ("error.unsupported", "이 시스템에서는 지원하지 않습니다."),
    // about
    ("about.open", "정보"),
    ("about.title", "SockWorker 정보"),
    (
        "about.description",
        "TCP·UDP·TLS 서버와 클라이언트, Ping, Raw IP, 패킷 캡처로 네트워크 통신을 시험하고 디버깅하는 도구입니다.",
    ),
    ("about.version", "버전 {version}"),
    ("about.license", "라이선스"),
    ("about.copyright", "저작권"),
    ("about.data_folder", "데이터 폴더"),
    ("about.open_data_folder", "데이터 폴더 열기"),
    ("about.icons", "아이콘"),
    ("about.lucide_notice", "lucide 아이콘 라이선스 고지 (ISC)"),
    ("about.third_party", "서드파티 라이선스"),
    ("about.open_file", "열기"),
    (
        "about.third_party_missing",
        "실행 파일 옆에 THIRD-PARTY-NOTICES.txt가 없습니다.",
    ),
    // toast
    ("toast.open_folder", "폴더 열기"),
    (
        "toast.open_folder_failed",
        "폴더를 열지 못했습니다: {error}",
    ),
    ("toast.dismiss", "알림 닫기"),
    (
        "toast.other_user",
        "다른 관리자 계정으로 실행되었습니다. 설정과 로그는 그 계정의 데이터 폴더를 씁니다.",
    ),
    (
        "toast.restart_cancelled",
        "관리자로 다시 시작하지 않았습니다. 그대로 계속합니다.",
    ),
    ("toast.restart_failed", "관리자로 다시 시작하지 못했습니다."),
    // lines under an engine notice (ARCHITECTURE §12.9)
    (
        "toast.hint_connect_refused",
        "상대 주소와 포트가 맞는지, 그 포트에서 연결을 기다리는 프로그램이 있는지 확인하세요.",
    ),
    (
        "toast.hint_connect_timeout",
        "주소가 맞는지, 방화벽이 막지 않는지 확인하거나 연결 시간 제한을 늘려 보세요.",
    ),
    (
        "toast.hint_addr_in_use",
        "다른 포트를 고르거나, 그 포트를 쓰는 세션이나 프로그램을 닫으세요.",
    ),
    (
        "toast.hint_permission_denied",
        "1024보다 큰 포트를 쓰거나, 브로드캐스트 주소라면 브로드캐스트 허용을 켜세요.",
    ),
    (
        "toast.hint_needs_elevation",
        "Windows는 관리자로 다시 시작하고, Linux는 새 세션 창의 setcap 안내를 따르세요.",
    ),
    (
        "toast.hint_tls_no_close_notify",
        "많은 서버가 이렇게 닫습니다. 받은 데이터는 그대로입니다.",
    ),
    (
        "toast.hint_tls_handshake",
        "TLS 버전·ALPN·암호 스위트가 상대와 맞는지, 상대가 TLS를 쓰는 포트인지 확인하세요.",
    ),
    (
        "toast.hint_tls_certificate",
        "인증서 유효 기간·이름(SNI)·신뢰 목록을 확인하세요. 시험이면 새 세션 창에서 인증서 확인을 끌 수 있습니다.",
    ),
    // save dialog (ARCHITECTURE §12.10)
    (
        "toast.save_dialog_open",
        "내보내기 창이 이미 열려 있습니다.",
    ),
    ("toast.save_dialog_failed", "내보내기 창을 열지 못했습니다."),
];

pub const EN: &[(&str, &str)] = &[
    // common
    ("common.app_name", "SockWorker"),
    ("common.ok", "OK"),
    ("common.cancel", "Cancel"),
    ("common.close", "Close"),
    ("common.copy", "Copy"),
    // save dialog (ARCHITECTURE §12.10)
    ("common.save", "Export"),
    ("common.save_title_log", "Export log"),
    ("common.save_title_pcap", "Export pcap"),
    ("common.save_filter_text", "Text files (*.txt)"),
    ("common.save_filter_pcap", "pcap files (*.pcap)"),
    ("common.save_filter_all", "All files (*.*)"),
    ("common.save_file", "File to export"),
    (
        "common.save_overwrite",
        "This file already exists. Exporting replaces it.",
    ),
    (
        "common.save_no_folder",
        "The folder does not exist. Type a file name in an existing folder.",
    ),
    (
        "common.save_blocked",
        "Type a file name in an existing folder to export.",
    ),
    // error (one per ErrorCode, ARCHITECTURE §3.5)
    ("error.resolve_failed", "Could not resolve the host name."),
    ("error.connect_refused", "The peer refused the connection."),
    ("error.connect_timeout", "The connection attempt timed out."),
    (
        "error.addr_in_use",
        "This address and port are already in use.",
    ),
    (
        "error.addr_not_available",
        "This address is not available on this computer.",
    ),
    (
        "error.permission_denied",
        "Permission denied. The port may be reserved, or broadcast is turned off.",
    ),
    ("error.connection_reset", "The peer reset the connection."),
    ("error.connection_aborted", "The connection was aborted."),
    ("error.peer_unreachable", "The peer is unreachable."),
    (
        "error.not_connected",
        "The session is not open, or there is no connection to send to.",
    ),
    ("error.no_such_conn", "No such connection."),
    ("error.queue_full", "The send queue is full."),
    ("error.data_too_large", "The data is too large."),
    (
        "error.max_clients",
        "The maximum number of clients was reached; a new connection was refused.",
    ),
    ("error.session_exists", "This session is already open."),
    ("error.session_not_found", "Session not found."),
    (
        "error.bad_target",
        "This target does not fit the session type.",
    ),
    ("error.io", "An I/O error occurred."),
    ("error.tls_handshake", "TLS handshake failed."),
    (
        "error.tls_certificate",
        "The certificate could not be verified.",
    ),
    (
        "error.tls_no_close_notify",
        "The peer closed the connection without a TLS close_notify.",
    ),
    (
        "error.bad_cert_file",
        "The certificate or key file could not be read.",
    ),
    (
        "error.needs_elevation",
        "This needs administrator rights (Windows) or CAP_NET_RAW (Linux).",
    ),
    ("error.unsupported", "Not supported on this system."),
    // about
    ("about.open", "About"),
    ("about.title", "About SockWorker"),
    (
        "about.description",
        "A tool for testing and debugging network communication: TCP, UDP and TLS servers and clients, ping, raw IP and packet capture.",
    ),
    ("about.version", "Version {version}"),
    ("about.license", "License"),
    ("about.copyright", "Copyright"),
    ("about.data_folder", "Data folder"),
    ("about.open_data_folder", "Open data folder"),
    ("about.icons", "Icons"),
    ("about.lucide_notice", "lucide icon license notice (ISC)"),
    ("about.third_party", "Third-party licenses"),
    ("about.open_file", "Open"),
    (
        "about.third_party_missing",
        "THIRD-PARTY-NOTICES.txt is not next to the program.",
    ),
    // toast
    ("toast.open_folder", "Open folder"),
    (
        "toast.open_folder_failed",
        "Could not open the folder: {error}",
    ),
    ("toast.dismiss", "Dismiss"),
    (
        "toast.other_user",
        "Running as another administrator account. Settings and logs use that account's data folder.",
    ),
    (
        "toast.restart_cancelled",
        "Not restarted as administrator. SockWorker keeps running.",
    ),
    (
        "toast.restart_failed",
        "Could not restart as administrator.",
    ),
    // lines under an engine notice (ARCHITECTURE §12.9)
    (
        "toast.hint_connect_refused",
        "Check the peer's address and port, and that a program is waiting for connections on that port.",
    ),
    (
        "toast.hint_connect_timeout",
        "Check the address and the firewall, or raise the connect timeout.",
    ),
    (
        "toast.hint_addr_in_use",
        "Choose another port, or close the session or program that uses it.",
    ),
    (
        "toast.hint_permission_denied",
        "Use a port above 1024, or turn on Allow broadcast for a broadcast address.",
    ),
    (
        "toast.hint_needs_elevation",
        "On Windows, restart as administrator; on Linux, follow the setcap note in the new-session window.",
    ),
    (
        "toast.hint_tls_no_close_notify",
        "Many servers close this way. The data received is not affected.",
    ),
    (
        "toast.hint_tls_handshake",
        "Check that the TLS version, ALPN and cipher suite match the peer's, and that the port speaks TLS.",
    ),
    (
        "toast.hint_tls_certificate",
        "Check the certificate's validity period, name (SNI) and trust list. For a test, turn off the certificate check in the new-session window.",
    ),
    // save dialog (ARCHITECTURE §12.10)
    (
        "toast.save_dialog_open",
        "An export dialog is already open.",
    ),
    (
        "toast.save_dialog_failed",
        "Could not open the export dialog.",
    ),
];
