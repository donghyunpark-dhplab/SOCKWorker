//! Dictionary of the log screen: `log.*` (ARCHITECTURE §13.3, §12.5).
//!
//! Wording follows ARCHITECTURE §1.4: 세션, 연결, 상대, 로그 (Session, Connection, Peer, Log).
//! A text with a count `X` has `X_one` for a count of 1 (ARCHITECTURE §13.3).

use super::Area;

pub const AREA: Area = Area {
    name: "log",
    prefixes: &["log."],
    ko: KO,
    en: EN,
};

pub const KO: &[(&str, &str)] = &[
    // view mode
    ("log.view_text", "텍스트"),
    ("log.view_hex", "16진"),
    ("log.view_both", "둘 다"),
    ("log.view_tip", "보기 방식"),
    // filters
    ("log.filter", "필터"),
    ("log.dir", "방향"),
    ("log.dir_all", "모두"),
    ("log.dir_rx", "받음 (RX)"),
    ("log.dir_tx", "보냄 (TX)"),
    ("log.conn", "연결"),
    ("log.conn_all", "모두"),
    ("log.conn_closed", "#{id} (닫힘)"),
    // actions
    ("log.pause", "일시정지"),
    (
        "log.pause_tip",
        "새 항목은 계속 기록하지만 다시 진행할 때까지 보이지 않습니다.",
    ),
    ("log.nothing_logged", "아직 기록된 항목이 없습니다."),
    ("log.resume", "다시 진행"),
    (
        "log.resume_tip",
        "숨긴 항목을 보이고 최신 항목으로 이동합니다.",
    ),
    ("log.paused_new", "일시정지됨 · 새 항목 {count}개"),
    ("log.paused_new_one", "일시정지됨 · 새 항목 {count}개"),
    ("log.autoscroll", "자동 스크롤"),
    (
        "log.autoscroll_tip",
        "켜 두면 맨 아래의 최신 항목에 붙어 있습니다. 위로 스크롤하면 꺼집니다.",
    ),
    ("log.clear", "지우기"),
    (
        "log.clear_tip",
        "이 세션의 로그를 지웁니다. 통계는 그대로 남습니다.",
    ),
    ("log.save", "내보내기"),
    ("log.save_tip", "로그를 파일로 내보냅니다 (텍스트·16진)"),
    ("log.save_text", "텍스트로 내보내기"),
    ("log.save_hex", "16진으로 내보내기"),
    // columns
    ("log.col_time", "시간"),
    ("log.col_dir", "방향"),
    ("log.col_peer", "상대"),
    ("log.col_len", "길이"),
    ("log.col_content", "내용"),
    ("log.col_content_ping", "내용 (ping)"),
    ("log.rx", "RX"),
    ("log.tx", "TX"),
    // row menu
    ("log.copy_text", "텍스트로 복사"),
    ("log.copy_hex", "16진으로 복사"),
    // empty states
    ("log.empty", "아직 받거나 보낸 데이터가 없습니다."),
    ("log.empty_filtered", "필터에 맞는 항목이 없습니다."),
    // dump
    ("log.dump", "16진 덤프"),
    ("log.dump_entry", "{time} · {dir} · {peer} · {len} B"),
    ("log.dump_entry_one", "{time} · {dir} · {peer} · {len} B"),
    (
        "log.dump_none",
        "로그 행을 누르면 여기에 16진 덤프가 나옵니다.",
    ),
    ("log.dump_zero", "빈 데이터입니다 (0바이트)."),
    // Extended kinds (ARCHITECTURE §12.6)
    ("log.save_pcap", "pcap으로 내보내기"),
    (
        "log.save_pcap_tip",
        "캡처한 패킷을 Wireshark에서 열 수 있는 pcap 파일로 내보냅니다.",
    ),
    (
        "log.save_evicted",
        "로그 상한으로 지워진 항목 {count}개는 내보내지 않습니다.",
    ),
    (
        "log.save_evicted_one",
        "로그 상한으로 지워진 항목 {count}개는 내보내지 않습니다.",
    ),
    (
        "log.raw_v6_no_header",
        "IPv6 raw 받기: IPv6 헤더 없이 페이로드부터입니다. 출발 주소는 상대 칸에 있습니다.",
    ),
    (
        "log.packet_cut",
        "원래 길이 {orig}바이트 중 {len}바이트만 저장",
    ),
    (
        "log.dir_unknown",
        "방향을 알 수 없습니다 (RX·TX 필터에 나오지 않음).",
    ),
    // Session screen (ARCHITECTURE §12): ping rows, the status bar, the left panel
    ("log.dump_entry_ping", "{time} · {dir} · {peer}"),
    (
        "log.ping_stats",
        "ping 통계: 보냄 {sent}, 응답 {received}, 손실 {loss}%",
    ),
    (
        "log.ping_stats_rtt",
        "ping 통계: 보냄 {sent}, 응답 {received}, 손실 {loss}%, 왕복 최소/평균/최대 {min}/{avg}/{max} ms",
    ),
    ("log.status_ping_done", "Ping 끝남"),
    ("log.status_ping", "{replies}/{sent} 응답 · 손실 {loss}%"),
    ("log.panel_collapse", "패널 접기"),
    ("log.panel_expand", "패널 펼치기"),
    ("log.panel_target", "대상"),
    ("log.panel_ping_replies", "응답"),
    ("log.panel_ping_loss", "손실"),
    ("log.panel_rtt_min", "왕복 최소"),
    ("log.panel_rtt_avg", "왕복 평균"),
    ("log.panel_rtt_max", "왕복 최대"),
    ("log.tls_no_client_cert", "클라이언트 인증서 없음"),
    // Connection rows (ARCHITECTURE §12.6)
    ("log.event_opened", "연결됨"),
    ("log.event_opened_client", "연결됨 · 로컬 {local}"),
    ("log.event_closed_by_peer", "연결 끊김 · 상대가 닫음"),
    ("log.event_closed_by_user", "연결 끊김 · 이쪽에서 닫음"),
    ("log.event_closed_failed", "연결 끊김 · {error}"),
    ("log.event_connect_failed", "연결 실패 · {error}"),
    ("log.dump_entry_event", "{time} · {peer}"),
    ("log.tls_handshake", "TLS 연결 설정 완료: {info}"),
];

pub const EN: &[(&str, &str)] = &[
    // view mode
    ("log.view_text", "Text"),
    ("log.view_hex", "Hex"),
    ("log.view_both", "Both"),
    ("log.view_tip", "View"),
    // filters
    ("log.filter", "Filter"),
    ("log.dir", "Direction"),
    ("log.dir_all", "All"),
    ("log.dir_rx", "Received (RX)"),
    ("log.dir_tx", "Sent (TX)"),
    ("log.conn", "Connection"),
    ("log.conn_all", "All"),
    ("log.conn_closed", "#{id} (closed)"),
    // actions
    ("log.pause", "Pause"),
    (
        "log.pause_tip",
        "New entries are still logged but stay hidden until you resume.",
    ),
    ("log.nothing_logged", "Nothing has been logged yet."),
    ("log.resume", "Resume"),
    (
        "log.resume_tip",
        "Shows the hidden entries and moves to the newest one.",
    ),
    ("log.paused_new", "Paused · {count} new entries"),
    ("log.paused_new_one", "Paused · {count} new entry"),
    ("log.autoscroll", "Auto-scroll"),
    (
        "log.autoscroll_tip",
        "When on, the view stays at the newest entry. Scrolling up turns it off.",
    ),
    ("log.clear", "Clear"),
    (
        "log.clear_tip",
        "Clears the log of this session. Statistics are kept.",
    ),
    ("log.save", "Export"),
    ("log.save_tip", "Export the log to a file (text or hex)."),
    ("log.save_text", "Export as text"),
    ("log.save_hex", "Export as hex"),
    // columns
    ("log.col_time", "Time"),
    ("log.col_dir", "Dir"),
    ("log.col_peer", "Peer"),
    ("log.col_len", "Length"),
    ("log.col_content", "Content"),
    ("log.col_content_ping", "Content (ping)"),
    ("log.rx", "RX"),
    ("log.tx", "TX"),
    // row menu
    ("log.copy_text", "Copy as text"),
    ("log.copy_hex", "Copy as hex"),
    // empty states
    ("log.empty", "No data received or sent yet."),
    ("log.empty_filtered", "No entries match the filter."),
    // dump
    ("log.dump", "Hex dump"),
    ("log.dump_entry", "{time} · {dir} · {peer} · {len} B"),
    ("log.dump_entry_one", "{time} · {dir} · {peer} · {len} B"),
    ("log.dump_none", "Click a log row to see its hex dump here."),
    ("log.dump_zero", "Empty data (0 bytes)."),
    // Extended kinds (ARCHITECTURE §12.6)
    ("log.save_pcap", "Export as pcap"),
    (
        "log.save_pcap_tip",
        "Exports the captured packets as a pcap file that Wireshark opens.",
    ),
    (
        "log.save_evicted",
        "{count} entries dropped by the log cap are not exported.",
    ),
    (
        "log.save_evicted_one",
        "{count} entry dropped by the log cap is not exported.",
    ),
    (
        "log.raw_v6_no_header",
        "IPv6 raw receive: the payload without the IPv6 header. The source address is in the peer column.",
    ),
    ("log.packet_cut", "{len} of {orig} bytes kept"),
    (
        "log.dir_unknown",
        "Direction unknown (not shown under the RX or TX filter).",
    ),
    // Session screen (ARCHITECTURE §12): ping rows, the status bar, the left panel
    ("log.dump_entry_ping", "{time} · {dir} · {peer}"),
    (
        "log.ping_stats",
        "ping statistics: sent {sent}, replies {received}, loss {loss}%",
    ),
    (
        "log.ping_stats_rtt",
        "ping statistics: sent {sent}, replies {received}, loss {loss}%, round trip min/avg/max {min}/{avg}/{max} ms",
    ),
    ("log.status_ping_done", "Ping finished"),
    ("log.status_ping", "Replies {replies}/{sent} · Loss {loss}%"),
    ("log.panel_collapse", "Hide the panel"),
    ("log.panel_expand", "Show the panel"),
    ("log.panel_target", "Target"),
    ("log.panel_ping_replies", "Replies"),
    ("log.panel_ping_loss", "Loss"),
    ("log.panel_rtt_min", "Round trip min"),
    ("log.panel_rtt_avg", "Round trip avg"),
    ("log.panel_rtt_max", "Round trip max"),
    ("log.tls_no_client_cert", "No client certificate"),
    // Connection rows (ARCHITECTURE §12.6)
    ("log.event_opened", "Connected"),
    ("log.event_opened_client", "Connected · local {local}"),
    ("log.event_closed_by_peer", "Disconnected · closed by peer"),
    ("log.event_closed_by_user", "Disconnected · closed here"),
    ("log.event_closed_failed", "Disconnected · {error}"),
    ("log.event_connect_failed", "Connection failed · {error}"),
    ("log.dump_entry_event", "{time} · {peer}"),
    ("log.tls_handshake", "TLS handshake complete: {info}"),
];
