use crate::processes::{is_kvaddr, KernelFdRecord};
use anyhow::Result;
use kkrow_core::linux::LinuxKernel;
use kkrow_core::tls_crypto::{TlsAeadMode, TlsHalfConnState};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, Ipv6Addr};

pub mod interfaces;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct KernelSocketRecord {
    pub sock_address: String,
    pub file_address: Option<String>,
    pub inode_number: Option<String>,
    pub netns_inum: Option<i64>,
    pub family: String,
    pub protocol: String,
    pub state: String,
    pub src_ip: Option<String>,
    pub src_port: Option<i64>,
    pub dst_ip: Option<String>,
    pub dst_port: Option<i64>,
    pub unix_path: Option<String>,
    pub peer_sk_address: Option<String>,
    pub owner_pids: Vec<i64>,
    #[serde(default)]
    pub bytes_sent: Option<u64>,
    #[serde(default)]
    pub bytes_received: Option<u64>,
    #[serde(default)]
    pub segs_in: Option<u32>,
    #[serde(default)]
    pub segs_out: Option<u32>,
    #[serde(default)]
    pub lsndtime: Option<u32>,
    #[serde(default)]
    pub rcv_tstamp: Option<u32>,
    #[serde(default)]
    pub sk_err: Option<i32>,
    #[serde(default)]
    pub sk_err_soft: Option<i32>,
    #[serde(default)]
    pub sk_shutdown: Option<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KernelSocketStateRecord {
    pub sock_address: String,
    pub file_address: Option<String>,
    pub protocol: String,
    pub state: String,
    pub netns_inum: Option<i64>,
    pub src_ip: Option<String>,
    pub src_port: Option<i64>,
    pub dst_ip: Option<String>,
    pub dst_port: Option<i64>,
    pub receive_unread_bytes: i64,
    pub send_not_sent_bytes: i64,
    pub send_unacknowledged_bytes: i64,
    pub copied_seq: i64,
    pub rcv_nxt: i64,
    pub write_seq: i64,
    pub snd_nxt: i64,
    pub snd_una: i64,
    pub snd_wnd: i64,
    pub packets_out: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KernelTimewaitRecord {
    pub sk_address: String,
    pub family: String,
    pub state: String,
    pub src_ip: Option<String>,
    pub src_port: Option<i64>,
    pub dst_ip: Option<String>,
    pub dst_port: Option<i64>,
    pub netns_address: Option<String>,
    pub netns_inum: Option<i64>,
    pub tw_substate: i64,
    pub tw_rcv_nxt: i64,
    pub tw_snd_nxt: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConntrackRecord {
    pub ct_address: String,
    pub protocol: String,
    pub orig_src_ip: String,
    pub orig_src_port: i64,
    pub orig_dst_ip: String,
    pub orig_dst_port: i64,
    pub reply_src_ip: String,
    pub reply_src_port: i64,
    pub reply_dst_ip: String,
    pub reply_dst_port: i64,
    pub netns_address: String,
    pub netns_inum: Option<i64>,
    pub zone_id: i64,
    pub status_bits: u64,
    pub translated: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SocketQueuePayloadRecord {
    pub sock_address: String,
    #[serde(default)]
    pub peer_sk_address: Option<String>,
    pub direction: String,
    pub skb_address: String,
    #[serde(default)]
    pub seq: Option<u32>,
    #[serde(default)]
    pub consumed_bytes: Option<u32>,
    pub bytes_len: i64,
    pub text_preview: Option<String>,
    pub sha256: String,
    pub http_start_line: Option<String>,
    pub cri_pod_uid: Option<String>,
    pub cri_pod_name: Option<String>,
    pub cri_pod_namespace: Option<String>,
    pub cri_container_id: Option<String>,
    pub cri_service_hint: Option<String>,
    pub cri_messages: Vec<crate::cri_wire::CriWireMessage>,
    /// Preserved raw queue bytes (up to 64 KiB) for cross-layer cryptographic inspection; omitted from JSON summary.
    #[serde(skip)]
    pub raw_bytes: Vec<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload_hex: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KernelArpRecord {
    pub neighbour_address: String,
    pub ip_address: String,
    pub mac_address: String,
    pub nud_state: String,
    pub interface: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KernelTlsSocketState {
    pub sock_address: String,
    pub tls_version: u16,
    pub cipher_type: u16,
    pub rx_state: Option<TlsHalfConnState>,
    pub tx_state: Option<TlsHalfConnState>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NetworkScanResult {
    pub sockets: Vec<KernelSocketRecord>,
    pub socket_states: Vec<KernelSocketStateRecord>,
    pub timewait_sockets: Vec<KernelTimewaitRecord>,
    pub conntrack: Vec<ConntrackRecord>,
    pub socket_payloads: Vec<SocketQueuePayloadRecord>,
    pub arp_neighbors: Vec<KernelArpRecord>,
    pub ktls_sessions: Vec<KernelTlsSocketState>,
    pub residual_tls_skbs: Vec<crate::slab::ResidualTlsSkbRecord>,
}

fn tcp_state_name(st: u8) -> &'static str {
    match st {
        1 => "ESTABLISHED",
        2 => "SYN_SENT",
        3 => "SYN_RECV",
        4 => "FIN_WAIT1",
        5 => "FIN_WAIT2",
        6 => "TIME_WAIT",
        7 => "CLOSE",
        8 => "CLOSE_WAIT",
        9 => "LAST_ACK",
        10 => "LISTEN",
        11 => "CLOSING",
        12 => "NEW_SYN_RECV",
        _ => "UNKNOWN",
    }
}

fn normalize_ipv4_be(raw_bytes: &[u8]) -> Option<String> {
    if raw_bytes.len() < 4 {
        return None;
    }
    let ip = Ipv4Addr::new(raw_bytes[0], raw_bytes[1], raw_bytes[2], raw_bytes[3]);
    Some(ip.to_string())
}

fn normalize_ipv6(raw_bytes: &[u8]) -> Option<String> {
    if raw_bytes.len() < 16 {
        return None;
    }
    let ip = Ipv6Addr::from(<[u8; 16]>::try_from(&raw_bytes[..16]).ok()?);
    if let Some(v4) = ip.to_ipv4_mapped() {
        Some(v4.to_string())
    } else {
        Some(ip.to_string())
    }
}

type SockOwner = (Vec<i64>, Option<String>, Option<String>);

fn add_socket_owners(sock_owners: &mut HashMap<u64, SockOwner>, fds: &[KernelFdRecord]) {
    for fd in fds {
        if let Some(ref sk_str) = fd.sk_address {
            if let Ok(sk_va) = u64::from_str_radix(sk_str.trim_start_matches("0x"), 16) {
                let entry = sock_owners.entry(sk_va).or_insert_with(|| {
                    (
                        Vec::new(),
                        Some(fd.file_address.clone()),
                        fd.inode_number.clone(),
                    )
                });
                if !entry.0.contains(&fd.host_pid) {
                    entry.0.push(fd.host_pid);
                }
            }
        }
    }
}

pub fn scan_network(kernel: &LinuxKernel, fds: &[KernelFdRecord]) -> Result<NetworkScanResult> {
    scan_network_with_workload_sockets(kernel, fds, &[])
}

pub(crate) fn scan_network_with_workload_sockets(
    kernel: &LinuxKernel,
    fds: &[KernelFdRecord],
    workload_socket_fds: &[KernelFdRecord],
) -> Result<NetworkScanResult> {
    let mut sock_owners = HashMap::new();
    add_socket_owners(&mut sock_owners, fds);
    let skc_family_off = kernel
        .isf
        .nested_offset("sock", "__sk_common.skc_family")
        .unwrap_or(16);
    let skc_state_off = kernel
        .isf
        .nested_offset("sock", "__sk_common.skc_state")
        .unwrap_or(18);
    let skc_num_off = kernel
        .isf
        .nested_offset("sock", "__sk_common.skc_num")
        .unwrap_or(14);
    let skc_dport_off = kernel
        .isf
        .nested_offset("sock", "__sk_common.skc_dport")
        .unwrap_or(12);
    let skc_daddr_off = kernel
        .isf
        .nested_offset("sock", "__sk_common.skc_daddr")
        .unwrap_or(0);
    let skc_rcv_saddr_off = kernel
        .isf
        .nested_offset("sock", "__sk_common.skc_rcv_saddr")
        .unwrap_or(4);
    let skc_v6_daddr_off = kernel.isf.nested_offset("sock", "__sk_common.skc_v6_daddr");
    let skc_v6_rcv_saddr_off = kernel
        .isf
        .nested_offset("sock", "__sk_common.skc_v6_rcv_saddr");
    let skc_net_off = kernel.isf.nested_offset("sock", "__sk_common.skc_net.net");
    let net_inum_off = kernel.isf.nested_offset("net", "ns.inum");
    let sk_protocol_off = kernel.isf.field_offset("sock", "sk_protocol");
    let rx_head_off = kernel.isf.field_offset("sock", "sk_receive_queue");
    let tx_head_off = kernel.isf.field_offset("sock", "sk_write_queue");
    let ofo_root_off = kernel.isf.field_offset("tcp_sock", "out_of_order_queue");
    let tsorted_off = kernel.isf.field_offset("tcp_sock", "tsorted_sent_queue");
    let tsorted_anchor_off = kernel.isf.field_offset("sk_buff", "tcp_tsorted_anchor");
    let skb_rbnode_off = kernel.isf.field_offset("sk_buff", "rbnode");
    let rtx_root_off = kernel.isf.field_offset("sock", "tcp_rtx_queue");
    let backlog_head_off = kernel.isf.nested_offset("sock", "sk_backlog.head");
    let rb_left_off = kernel.isf.field_offset("rb_node", "rb_left").unwrap_or(16);
    let rb_right_off = kernel.isf.field_offset("rb_node", "rb_right").unwrap_or(8);
    let unix_peer_off = kernel.isf.field_offset("unix_sock", "peer");
    let unix_addr_off = kernel.isf.field_offset("unix_sock", "addr");
    let uaddr_name_off = kernel.isf.field_offset("unix_address", "name");
    let icsk_ulp_off = kernel
        .isf
        .field_offset("inet_connection_sock", "icsk_ulp_data");
    let ktls_offsets = KtlsOffsets::from_kernel(kernel);
    let skb_offsets = SkbLayoutOffsets::from_kernel(kernel);

    let copied_seq_off = kernel.isf.field_offset("tcp_sock", "copied_seq");
    let rcv_nxt_off = kernel.isf.field_offset("tcp_sock", "rcv_nxt");
    let write_seq_off = kernel.isf.field_offset("tcp_sock", "write_seq");
    let snd_nxt_off = kernel.isf.field_offset("tcp_sock", "snd_nxt");
    let snd_una_off = kernel.isf.field_offset("tcp_sock", "snd_una");
    let snd_wnd_off = kernel.isf.field_offset("tcp_sock", "snd_wnd");
    let packets_out_off = kernel.isf.field_offset("tcp_sock", "packets_out");
    let bytes_sent_off = kernel.isf.field_offset("tcp_sock", "bytes_sent");
    let bytes_received_off = kernel.isf.field_offset("tcp_sock", "bytes_received");
    let segs_in_off = kernel.isf.field_offset("tcp_sock", "segs_in");
    let segs_out_off = kernel.isf.field_offset("tcp_sock", "segs_out");
    let lsndtime_off = kernel.isf.field_offset("tcp_sock", "lsndtime");
    let rcv_tstamp_off = kernel.isf.field_offset("tcp_sock", "rcv_tstamp");
    let sk_err_off = kernel.isf.field_offset("sock", "sk_err");
    let sk_err_soft_off = kernel.isf.field_offset("sock", "sk_err_soft");
    let sk_shutdown_off = kernel.isf.field_offset("sock", "sk_shutdown");

    // First discover global TCP sockets (non-TIME_WAIT in ehash, plus LISTEN in lhash2) not in FDs
    let (ehash_sockets, mut timewait_sockets) = scan_tcp_hashinfo(kernel).unwrap_or_default();
    let listen_sockets = scan_tcp_listening(kernel).unwrap_or_default();

    let mut all_sk_addrs: Vec<u64> = sock_owners.keys().copied().collect();
    // Socket IDs and the first witness for a shared endpoint must be repeatable.
    all_sk_addrs.sort_unstable();
    let mut seen_sk: HashSet<u64> = all_sk_addrs.iter().copied().collect();
    for sk in ehash_sockets.into_iter().chain(listen_sockets) {
        if seen_sk.insert(sk) {
            all_sk_addrs.push(sk);
        }
    }

    if !workload_socket_fds.is_empty() {
        add_socket_owners(&mut sock_owners, workload_socket_fds);
        let mut additional_addresses: Vec<_> = sock_owners
            .keys()
            .copied()
            .filter(|sk| !seen_sk.contains(sk))
            .collect();
        additional_addresses.sort_unstable();
        all_sk_addrs.extend(additional_addresses);
    }

    let mut sockets = Vec::new();
    let mut socket_states = Vec::new();
    let mut socket_payloads = Vec::new();
    let mut ktls_sessions = Vec::new();
    let mut seen_skb_records: HashSet<(u64, u64, String)> = HashSet::new();

    for sk_va in all_sk_addrs {
        let (pids, file_addr, ino_num) = sock_owners
            .get(&sk_va)
            .cloned()
            .unwrap_or_else(|| (Vec::new(), None, None));

        let family_num = kernel.layer.read_u16(sk_va + skc_family_off).unwrap_or(0);
        let state_num = kernel.layer.read_u8(sk_va + skc_state_off).unwrap_or(0);
        let is_request_sock = state_num == 12;
        let family = match family_num {
            1 => "AF_UNIX",
            2 => "AF_INET",
            10 => "AF_INET6",
            16 => "AF_NETLINK",
            17 => "AF_PACKET",
            _ => "OTHER",
        }
        .to_string();

        let netns_inum = skc_net_off
            .and_then(|o| kernel.layer.read_u64(sk_va + o).ok())
            .filter(|&v| is_kvaddr(v))
            .and_then(|net_va| net_inum_off.and_then(|o| kernel.layer.read_u32(net_va + o).ok()))
            .map(|v| v as i64);

        let proto_num = if is_request_sock {
            6
        } else {
            sk_protocol_off
                .and_then(|o| kernel.layer.read_u16(sk_va + o).ok())
                .unwrap_or(6)
        };
        let inet_proto = match proto_num {
            0 | 6 | 262 => "TCP".to_string(),
            17 => "UDP".to_string(),
            1 => "ICMP".to_string(),
            58 => "ICMPv6".to_string(),
            other => format!("IP#{other}"),
        };

        let (src_ip, src_port, dst_ip, dst_port, protocol) = if family_num == 2 {
            let sport = kernel.layer.read_u16(sk_va + skc_num_off).unwrap_or(0) as i64;
            let dport_be = kernel.layer.read_u16(sk_va + skc_dport_off).unwrap_or(0);
            let dport = u16::from_be(dport_be) as i64;
            let saddr = kernel
                .layer
                .read_u32(sk_va + skc_rcv_saddr_off)
                .unwrap_or(0);
            let daddr = kernel.layer.read_u32(sk_va + skc_daddr_off).unwrap_or(0);
            (
                Some(Ipv4Addr::from(u32::from_be(saddr)).to_string()),
                Some(sport),
                Some(Ipv4Addr::from(u32::from_be(daddr)).to_string()),
                Some(dport),
                inet_proto,
            )
        } else if family_num == 10 {
            let sport = kernel.layer.read_u16(sk_va + skc_num_off).unwrap_or(0) as i64;
            let dport_be = kernel.layer.read_u16(sk_va + skc_dport_off).unwrap_or(0);
            let dport = u16::from_be(dport_be) as i64;
            let sip = skc_v6_rcv_saddr_off
                .and_then(|o| kernel.layer.read(sk_va + o, 16).ok())
                .and_then(|b| normalize_ipv6(&b));
            let dip = skc_v6_daddr_off
                .and_then(|o| kernel.layer.read(sk_va + o, 16).ok())
                .and_then(|b| normalize_ipv6(&b));
            (sip, Some(sport), dip, Some(dport), inet_proto)
        } else {
            (None, None, None, None, family.clone())
        };

        let (unix_path, peer_sk_va, peer_sk_address) = if family_num == 1 && !is_request_sock {
            let peer_va = unix_peer_off
                .and_then(|o| kernel.layer.read_u64(sk_va + o).ok())
                .filter(|&v| is_kvaddr(v));
            let peer = peer_va.map(|v| format!("{v:#x}"));
            let upath = unix_addr_off
                .and_then(|o| kernel.layer.read_u64(sk_va + o).ok())
                .filter(|&v| is_kvaddr(v))
                .and_then(|ua| {
                    let base = ua + uaddr_name_off.unwrap_or(8);
                    // sockaddr_un: sa_family(2) + sun_path(108)
                    let sun = kernel.layer.read(base + 2, 108).ok()?;
                    if sun.first() == Some(&0) {
                        let rest = &sun[1..];
                        let nul = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
                        if nul > 0 {
                            return Some(format!("@{}", String::from_utf8_lossy(&rest[..nul])));
                        }
                        None
                    } else {
                        let nul = sun.iter().position(|&b| b == 0).unwrap_or(sun.len());
                        if nul > 0 {
                            Some(String::from_utf8_lossy(&sun[..nul]).into_owned())
                        } else {
                            None
                        }
                    }
                });
            (upath, peer_va, peer)
        } else {
            (None, None, None)
        };

        let state_str = tcp_state_name(state_num).to_string();
        let sock_addr_str = format!("{sk_va:#x}");

        // Recover sk_buff queues across all observed full sockets (bounded cleanly).
        if !is_request_sock
            && socket_payloads.len() < 4096
            && (rx_head_off.is_some() || tx_head_off.is_some())
        {
            let is_unix = family_num == 1;
            let is_tcp = (family_num == 2 || family_num == 10) && protocol == "TCP";
            if let Some(rx_off) = rx_head_off {
                collect_skb_queue(
                    kernel,
                    &skb_offsets,
                    sk_va,
                    peer_sk_address.as_deref(),
                    sk_va + rx_off,
                    "receive",
                    unix_path.as_deref(),
                    is_unix,
                    is_tcp,
                    &mut seen_skb_records,
                    &mut socket_payloads,
                );
                // Linux af_unix.c enqueues outbound sends on peer->sk_receive_queue.
                if is_unix {
                    if let Some(p_va) = peer_sk_va.filter(|&p| p != sk_va) {
                        collect_skb_queue(
                            kernel,
                            &skb_offsets,
                            sk_va,
                            peer_sk_address.as_deref(),
                            p_va + rx_off,
                            "peer_receive",
                            unix_path.as_deref(),
                            true,
                            false,
                            &mut seen_skb_records,
                            &mut socket_payloads,
                        );
                    }
                }
            }
            if let Some(tx_off) = tx_head_off {
                collect_skb_queue(
                    kernel,
                    &skb_offsets,
                    sk_va,
                    peer_sk_address.as_deref(),
                    sk_va + tx_off,
                    "write",
                    unix_path.as_deref(),
                    is_unix,
                    is_tcp,
                    &mut seen_skb_records,
                    &mut socket_payloads,
                );
            }
            if is_tcp {
                let before_rtx = socket_payloads.len();
                if let (Some(ts_off), Some(anch_off)) = (tsorted_off, tsorted_anchor_off) {
                    collect_tsorted_rtx_queue(
                        kernel,
                        &skb_offsets,
                        sk_va,
                        sk_va + ts_off,
                        anch_off,
                        &mut seen_skb_records,
                        &mut socket_payloads,
                    );
                }
                if socket_payloads.len() == before_rtx {
                    if let (Some(rtx_off), Some(rb_off)) = (rtx_root_off, skb_rbnode_off) {
                        collect_rb_skb_tree(
                            kernel,
                            &skb_offsets,
                            sk_va,
                            sk_va + rtx_off,
                            rb_off,
                            rb_left_off,
                            rb_right_off,
                            "retransmit",
                            &mut seen_skb_records,
                            &mut socket_payloads,
                        );
                    }
                }
                if let (Some(ofo_off), Some(rb_off)) = (ofo_root_off, skb_rbnode_off) {
                    collect_rb_skb_tree(
                        kernel,
                        &skb_offsets,
                        sk_va,
                        sk_va + ofo_off,
                        rb_off,
                        rb_left_off,
                        rb_right_off,
                        "ofo_receive",
                        &mut seen_skb_records,
                        &mut socket_payloads,
                    );
                }
                if let Some(bl_off) = backlog_head_off {
                    collect_backlog_queue(
                        kernel,
                        &skb_offsets,
                        sk_va,
                        sk_va + bl_off,
                        &mut seen_skb_records,
                        &mut socket_payloads,
                    );
                }
            }
        }
        if !is_request_sock && (family_num == 2 || family_num == 10) && protocol == "TCP" {
            if let (Some(ulp_off), Some(ref ko)) = (icsk_ulp_off, &ktls_offsets) {
                if let Some(ktls) = inspect_ktls_socket(kernel, sk_va, ulp_off, ko) {
                    ktls_sessions.push(ktls);
                }
            }
        }

        let is_tcp_full =
            !is_request_sock && (family_num == 2 || family_num == 10) && protocol == "TCP";
        let bytes_sent = is_tcp_full
            .then(|| bytes_sent_off.and_then(|o| kernel.layer.read_u64(sk_va + o).ok()))
            .flatten();
        let bytes_received = is_tcp_full
            .then(|| bytes_received_off.and_then(|o| kernel.layer.read_u64(sk_va + o).ok()))
            .flatten();
        let segs_in = is_tcp_full
            .then(|| segs_in_off.and_then(|o| kernel.layer.read_u32(sk_va + o).ok()))
            .flatten();
        let segs_out = is_tcp_full
            .then(|| segs_out_off.and_then(|o| kernel.layer.read_u32(sk_va + o).ok()))
            .flatten();
        let lsndtime = is_tcp_full
            .then(|| lsndtime_off.and_then(|o| kernel.layer.read_u32(sk_va + o).ok()))
            .flatten();
        let rcv_tstamp = is_tcp_full
            .then(|| rcv_tstamp_off.and_then(|o| kernel.layer.read_u32(sk_va + o).ok()))
            .flatten();
        let sk_err = (!is_request_sock)
            .then(|| sk_err_off.and_then(|o| kernel.layer.read_i32(sk_va + o).ok()))
            .flatten();
        let sk_err_soft = (!is_request_sock)
            .then(|| sk_err_soft_off.and_then(|o| kernel.layer.read_i32(sk_va + o).ok()))
            .flatten();
        let sk_shutdown = (!is_request_sock)
            .then(|| sk_shutdown_off.and_then(|o| kernel.layer.read_u8(sk_va + o).ok()))
            .flatten();

        sockets.push(KernelSocketRecord {
            sock_address: sock_addr_str.clone(),
            file_address: file_addr.clone(),
            inode_number: ino_num.clone(),
            netns_inum,
            family,
            protocol: protocol.clone(),
            state: state_str.clone(),
            src_ip: src_ip.clone(),
            src_port,
            dst_ip: dst_ip.clone(),
            dst_port,
            unix_path,
            peer_sk_address,
            owner_pids: pids.clone(),
            bytes_sent,
            bytes_received,
            segs_in,
            segs_out,
            lsndtime,
            rcv_tstamp,
            sk_err,
            sk_err_soft,
            sk_shutdown,
        });

        if !is_request_sock && (family_num == 2 || family_num == 10) {
            let copied_seq = copied_seq_off
                .and_then(|o| kernel.layer.read_u32(sk_va + o).ok())
                .unwrap_or(0) as i64;
            let rcv_nxt = rcv_nxt_off
                .and_then(|o| kernel.layer.read_u32(sk_va + o).ok())
                .unwrap_or(0) as i64;
            let write_seq = write_seq_off
                .and_then(|o| kernel.layer.read_u32(sk_va + o).ok())
                .unwrap_or(0) as i64;
            let snd_nxt = snd_nxt_off
                .and_then(|o| kernel.layer.read_u32(sk_va + o).ok())
                .unwrap_or(0) as i64;
            let snd_una = snd_una_off
                .and_then(|o| kernel.layer.read_u32(sk_va + o).ok())
                .unwrap_or(0) as i64;
            let snd_wnd = snd_wnd_off
                .and_then(|o| kernel.layer.read_u32(sk_va + o).ok())
                .unwrap_or(0) as i64;
            let packets_out = packets_out_off
                .and_then(|o| kernel.layer.read_u32(sk_va + o).ok())
                .unwrap_or(0) as i64;

            let seq_delta = |hi: i64, lo: i64| -> i64 {
                let d = (hi as u32).wrapping_sub(lo as u32);
                if d < (1u32 << 31) {
                    d as i64
                } else {
                    0
                }
            };
            socket_states.push(KernelSocketStateRecord {
                sock_address: sock_addr_str,
                file_address: file_addr.clone(),
                protocol,
                state: state_str,
                netns_inum,
                src_ip,
                src_port,
                dst_ip,
                dst_port,
                receive_unread_bytes: seq_delta(rcv_nxt, copied_seq),
                send_not_sent_bytes: seq_delta(write_seq, snd_nxt),
                send_unacknowledged_bytes: seq_delta(snd_nxt, snd_una),
                copied_seq,
                rcv_nxt,
                write_seq,
                snd_nxt,
                snd_una,
                snd_wnd,
                packets_out,
            });
        }
    }

    timewait_sockets.sort_by(|a, b| a.sk_address.cmp(&b.sk_address));
    let conntrack = scan_conntrack(kernel).unwrap_or_default();
    let arp_neighbors = scan_arp_table(kernel).unwrap_or_default();

    Ok(NetworkScanResult {
        sockets,
        socket_states,
        timewait_sockets,
        conntrack,
        socket_payloads,
        arp_neighbors,
        ktls_sessions,
        residual_tls_skbs: Vec::new(),
    })
}

fn scan_tcp_hashinfo(kernel: &LinuxKernel) -> Result<(Vec<u64>, Vec<KernelTimewaitRecord>)> {
    let hashinfo_va = match kernel.symbol_va("tcp_hashinfo") {
        Some(va) => va,
        None => return Ok((Vec::new(), Vec::new())),
    };
    let ehash_off = kernel
        .isf
        .field_offset("inet_hashinfo", "ehash")
        .unwrap_or(0);
    let ehash_mask_off = kernel
        .isf
        .field_offset("inet_hashinfo", "ehash_mask")
        .unwrap_or(8);
    let ehash_va = kernel.layer.read_u64(hashinfo_va + ehash_off)?;
    let ehash_mask = kernel.layer.read_u32(hashinfo_va + ehash_mask_off)? as usize;
    if !is_kvaddr(ehash_va) || ehash_mask == 0 || ehash_mask > 4_194_304 {
        return Ok((Vec::new(), Vec::new()));
    }

    let bucket_count = ehash_mask + 1;
    let bucket_size = kernel.isf.type_size("inet_ehash_bucket").unwrap_or(8) as usize;
    let table_bytes = kernel.layer.read(ehash_va, bucket_count * bucket_size)?;

    let skc_state_off = kernel
        .isf
        .nested_offset("sock_common", "skc_state")
        .unwrap_or(18);
    let skc_family_off = kernel
        .isf
        .nested_offset("sock_common", "skc_family")
        .unwrap_or(16);
    let skc_num_off = kernel
        .isf
        .nested_offset("sock_common", "skc_num")
        .unwrap_or(14);
    let skc_dport_off = kernel
        .isf
        .nested_offset("sock_common", "skc_dport")
        .unwrap_or(12);
    let skc_daddr_off = kernel
        .isf
        .nested_offset("sock_common", "skc_daddr")
        .unwrap_or(0);
    let skc_rcv_saddr_off = kernel
        .isf
        .nested_offset("sock_common", "skc_rcv_saddr")
        .unwrap_or(4);
    let skc_v6_daddr_off = kernel.isf.nested_offset("sock_common", "skc_v6_daddr");
    let skc_v6_rcv_saddr_off = kernel.isf.nested_offset("sock_common", "skc_v6_rcv_saddr");
    let skc_node_off = kernel
        .isf
        .nested_offset("sock_common", "skc_node")
        .unwrap_or(24);
    let skc_net_off = kernel.isf.nested_offset("sock_common", "skc_net.net");
    let net_inum_off = kernel.isf.nested_offset("net", "ns.inum");
    let tw_substate_off = kernel
        .isf
        .field_offset("inet_timewait_sock", "tw_substate")
        .unwrap_or(0);
    let tw_rcv_nxt_off = kernel.isf.field_offset("tcp_timewait_sock", "tw_rcv_nxt");
    let tw_snd_nxt_off = kernel.isf.field_offset("tcp_timewait_sock", "tw_snd_nxt");

    let mut active_sks = Vec::new();
    let mut timewaits = Vec::new();
    let mut seen = HashSet::new();

    for i in 0..bucket_count {
        let off = i * bucket_size;
        let first = u64::from_le_bytes(table_bytes[off..off + 8].try_into().unwrap());
        if (first & 1) != 0 || !is_kvaddr(first) {
            continue;
        }
        let mut node = first;
        for _ in 0..64 {
            if (node & 1) != 0 || !is_kvaddr(node) {
                break;
            }
            let sk_va = node.wrapping_sub(skc_node_off);
            if !seen.insert(sk_va) {
                break;
            }
            let state = kernel.layer.read_u8(sk_va + skc_state_off).unwrap_or(0);
            if state == 6 {
                let fam = kernel.layer.read_u16(sk_va + skc_family_off).unwrap_or(0);
                let sport = kernel.layer.read_u16(sk_va + skc_num_off).unwrap_or(0) as i64;
                let dport =
                    u16::from_be(kernel.layer.read_u16(sk_va + skc_dport_off).unwrap_or(0)) as i64;
                let (sip, dip) = if fam == 10 {
                    (
                        skc_v6_rcv_saddr_off
                            .and_then(|o| kernel.layer.read(sk_va + o, 16).ok())
                            .and_then(|b| normalize_ipv6(&b)),
                        skc_v6_daddr_off
                            .and_then(|o| kernel.layer.read(sk_va + o, 16).ok())
                            .and_then(|b| normalize_ipv6(&b)),
                    )
                } else {
                    let saddr = kernel
                        .layer
                        .read_u32(sk_va + skc_rcv_saddr_off)
                        .unwrap_or(0);
                    let daddr = kernel.layer.read_u32(sk_va + skc_daddr_off).unwrap_or(0);
                    (
                        Some(Ipv4Addr::from(u32::from_be(saddr)).to_string()),
                        Some(Ipv4Addr::from(u32::from_be(daddr)).to_string()),
                    )
                };
                let net_va = skc_net_off
                    .and_then(|o| kernel.layer.read_u64(sk_va + o).ok())
                    .filter(|&v| is_kvaddr(v));
                let netns_inum = net_va
                    .and_then(|nv| net_inum_off.and_then(|o| kernel.layer.read_u32(nv + o).ok()))
                    .map(|v| v as i64);
                let tw_substate = kernel.layer.read_u8(sk_va + tw_substate_off).unwrap_or(0) as i64;
                let tw_rcv_nxt = tw_rcv_nxt_off
                    .and_then(|o| kernel.layer.read_u32(sk_va + o).ok())
                    .unwrap_or(0) as i64;
                let tw_snd_nxt = tw_snd_nxt_off
                    .and_then(|o| kernel.layer.read_u32(sk_va + o).ok())
                    .unwrap_or(0) as i64;

                timewaits.push(KernelTimewaitRecord {
                    sk_address: format!("{sk_va:#x}"),
                    family: if fam == 10 {
                        "AF_INET6".into()
                    } else {
                        "AF_INET".into()
                    },
                    state: "TIME_WAIT".to_string(),
                    src_ip: sip,
                    src_port: Some(sport),
                    dst_ip: dip,
                    dst_port: Some(dport),
                    netns_address: net_va.map(|v| format!("{v:#x}")),
                    netns_inum,
                    tw_substate,
                    tw_rcv_nxt,
                    tw_snd_nxt,
                });
            } else {
                // Include full sockets AND half-open request_sock (TCP_NEW_SYN_RECV=12);
                // caller guards tcp_sock/queue reads when state_num == 12.
                active_sks.push(sk_va);
            }
            node = match kernel.layer.read_u64(node) {
                Ok(v) => v,
                Err(_) => break,
            };
        }
    }

    Ok((active_sks, timewaits))
}

fn scan_tcp_listening(kernel: &LinuxKernel) -> Result<Vec<u64>> {
    let hashinfo_va = match kernel.symbol_va("tcp_hashinfo") {
        Some(va) => va,
        None => return Ok(Vec::new()),
    };
    let lhash2_off = match kernel.isf.field_offset("inet_hashinfo", "lhash2") {
        Some(o) => o,
        None => return Ok(Vec::new()),
    };
    let lhash2_mask_off = match kernel.isf.field_offset("inet_hashinfo", "lhash2_mask") {
        Some(o) => o,
        None => return Ok(Vec::new()),
    };
    let lhash2_va = kernel.layer.read_u64(hashinfo_va + lhash2_off)?;
    let mask = kernel.layer.read_u32(hashinfo_va + lhash2_mask_off)? as usize;
    if !is_kvaddr(lhash2_va) || mask == 0 || mask > 65536 {
        return Ok(Vec::new());
    }
    let bucket_count = mask + 1;
    let bucket_size = kernel.isf.type_size("inet_listen_hashbucket").unwrap_or(16) as usize;
    let head_off = kernel
        .isf
        .field_offset("inet_listen_hashbucket", "head")
        .unwrap_or(8) as usize;
    let skc_node_off = kernel
        .isf
        .nested_offset("sock_common", "skc_node")
        .unwrap_or(24);
    let table_bytes = kernel.layer.read(lhash2_va, bucket_count * bucket_size)?;

    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for i in 0..bucket_count {
        let base = i * bucket_size + head_off;
        if base + 8 > table_bytes.len() {
            break;
        }
        let mut node = u64::from_le_bytes(table_bytes[base..base + 8].try_into().unwrap());
        for _ in 0..64 {
            if (node & 1) != 0 || !is_kvaddr(node) {
                break;
            }
            let sk_va = node.wrapping_sub(skc_node_off);
            if !seen.insert(sk_va) {
                break;
            }
            out.push(sk_va);
            node = kernel.layer.read_u64(node).unwrap_or(0);
        }
    }
    Ok(out)
}

fn find_module_symbols(
    kernel: &LinuxKernel,
    module_name: &str,
    wanted: &[&str],
) -> HashMap<String, u64> {
    let mut found = HashMap::new();
    for &w in wanted {
        if let Some(va) = kernel.symbol_va(w) {
            found.insert(w.to_string(), va);
        }
    }
    if found.len() == wanted.len() {
        return found;
    }

    let Some(modules_va) = kernel.symbol_va("modules") else {
        return found;
    };
    let list_off = kernel.isf.field_offset("module", "list").unwrap_or(8);
    let name_off = kernel.isf.field_offset("module", "name").unwrap_or(24);
    let kallsyms_off = kernel.isf.field_offset("module", "kallsyms");
    let Some(ks_off) = kallsyms_off else {
        return found;
    };

    let num_sym_off = kernel.isf.field_offset("mod_kallsyms", "num_symtab");
    let symtab_off = kernel.isf.field_offset("mod_kallsyms", "symtab");
    let strtab_off = kernel.isf.field_offset("mod_kallsyms", "strtab");
    let sym_size = kernel
        .isf
        .type_size("elf64_sym")
        .or_else(|| kernel.isf.type_size("Elf64_Sym"))
        .unwrap_or(24);

    let mut cur = kernel.layer.read_u64(modules_va).unwrap_or(0);
    let mut seen = HashSet::new();
    for _ in 0..2048 {
        if cur == modules_va || !is_kvaddr(cur) || !seen.insert(cur) {
            break;
        }
        let mod_va = cur.wrapping_sub(list_off);
        let name = kernel
            .layer
            .read_cstring(mod_va + name_off, 64)
            .unwrap_or_default();
        if name == module_name {
            if let (Some(n_off), Some(t_off), Some(s_off)) = (num_sym_off, symtab_off, strtab_off) {
                if let Ok(ks_va) = kernel.layer.read_u64(mod_va + ks_off) {
                    if is_kvaddr(ks_va) {
                        let count = kernel.layer.read_u32(ks_va + n_off).unwrap_or(0) as usize;
                        let table = kernel.layer.read_u64(ks_va + t_off).unwrap_or(0);
                        let strings = kernel.layer.read_u64(ks_va + s_off).unwrap_or(0);
                        if count > 0 && count <= 200_000 && is_kvaddr(table) && is_kvaddr(strings) {
                            if let Ok(raw_syms) =
                                kernel.layer.read(table, count * (sym_size as usize))
                            {
                                for chunk in raw_syms.chunks_exact(sym_size as usize) {
                                    let st_name =
                                        u32::from_le_bytes(chunk[0..4].try_into().unwrap()) as u64;
                                    let st_value =
                                        u64::from_le_bytes(chunk[8..16].try_into().unwrap());
                                    if st_value != 0 && st_name < 16 * 1024 * 1024 {
                                        if let Ok(sym_name) =
                                            kernel.layer.read_cstring(strings + st_name, 128)
                                        {
                                            if wanted.contains(&sym_name.as_str()) {
                                                found.insert(sym_name, st_value);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            break;
        }
        cur = kernel.layer.read_u64(cur).unwrap_or(0);
    }
    found
}

pub fn scan_conntrack(kernel: &LinuxKernel) -> Result<Vec<ConntrackRecord>> {
    let syms = find_module_symbols(
        kernel,
        "nf_conntrack",
        &["nf_conntrack_hash", "nf_conntrack_htable_size"],
    );
    let (Some(&hash_sym_va), Some(&size_sym_va)) = (
        syms.get("nf_conntrack_hash"),
        syms.get("nf_conntrack_htable_size"),
    ) else {
        return Ok(Vec::new());
    };

    let base = kernel.layer.read_u64(hash_sym_va).unwrap_or(0);
    let buckets = kernel.layer.read_u32(size_sym_va).unwrap_or(0) as usize;
    if !is_kvaddr(base) || buckets == 0 || buckets > 524_288 {
        return Ok(Vec::new());
    }

    let Some(tuple_hash_sz) = kernel.isf.type_size("nf_conntrack_tuple_hash") else {
        return Ok(Vec::new());
    };
    let th_hnnode_off = kernel
        .isf
        .field_offset("nf_conntrack_tuple_hash", "hnnode")
        .unwrap_or(0);
    let th_tuple_off = kernel
        .isf
        .field_offset("nf_conntrack_tuple_hash", "tuple")
        .unwrap_or(16);
    let conn_tuplehash_off = kernel.isf.field_offset("nf_conn", "tuplehash").unwrap_or(0);
    let conn_net_off = kernel.isf.nested_offset("nf_conn", "ct_net.net");
    let conn_zone_off = kernel.isf.nested_offset("nf_conn", "zone.id");
    let conn_status_off = kernel.isf.field_offset("nf_conn", "status");
    let net_inum_off = kernel.isf.nested_offset("net", "ns.inum");

    let t_src_l3_off = kernel
        .isf
        .nested_offset("nf_conntrack_tuple", "src.l3num")
        .unwrap_or(18);
    let t_dst_proto_off = kernel
        .isf
        .nested_offset("nf_conntrack_tuple", "dst.protonum")
        .unwrap_or(38);
    let t_dst_dir_off = kernel
        .isf
        .nested_offset("nf_conntrack_tuple", "dst.dir")
        .unwrap_or(39);
    let t_src_u3_off = kernel
        .isf
        .nested_offset("nf_conntrack_tuple", "src.u3")
        .unwrap_or(0);
    let t_dst_u3_off = kernel
        .isf
        .nested_offset("nf_conntrack_tuple", "dst.u3")
        .unwrap_or(20);
    let t_src_port_off = kernel
        .isf
        .nested_offset("nf_conntrack_tuple", "src.u.all")
        .unwrap_or(16);
    let t_dst_port_off = kernel
        .isf
        .nested_offset("nf_conntrack_tuple", "dst.u.all")
        .unwrap_or(36);

    let decode_tuple = |tup_va: u64| -> Option<(String, String, i64, String, i64)> {
        let fam = kernel.layer.read_u16(tup_va + t_src_l3_off).ok()?;
        if fam != 2 && fam != 10 {
            return None;
        }
        let proto = kernel.layer.read_u8(tup_va + t_dst_proto_off).ok()?;
        if proto != 6 && proto != 17 {
            return None;
        }
        let sz = if fam == 2 { 4 } else { 16 };
        let src_raw = kernel.layer.read(tup_va + t_src_u3_off, sz).ok()?;
        let dst_raw = kernel.layer.read(tup_va + t_dst_u3_off, sz).ok()?;
        let src_ip = if fam == 2 {
            normalize_ipv4_be(&src_raw)?
        } else {
            normalize_ipv6(&src_raw)?
        };
        let dst_ip = if fam == 2 {
            normalize_ipv4_be(&dst_raw)?
        } else {
            normalize_ipv6(&dst_raw)?
        };
        let sport = u16::from_be(kernel.layer.read_u16(tup_va + t_src_port_off).ok()?) as i64;
        let dport = u16::from_be(kernel.layer.read_u16(tup_va + t_dst_port_off).ok()?) as i64;
        Some((
            if proto == 6 { "tcp" } else { "udp" }.to_string(),
            src_ip,
            sport,
            dst_ip,
            dport,
        ))
    };

    let mut out = Vec::new();
    let mut seen_ct = HashSet::new();

    for first in (0..buckets).step_by(512) {
        let take = (buckets - first).min(512);
        let Ok(raw) = kernel.layer.read(base + (first as u64) * 8, take * 8) else {
            continue;
        };
        for chunk in raw.chunks_exact(8) {
            let mut ptr = u64::from_le_bytes(chunk.try_into().unwrap());
            let mut visited = HashSet::new();
            for _ in 0..128 {
                if ptr == 0 || (ptr & 1) != 0 || !is_kvaddr(ptr) || !visited.insert(ptr) {
                    break;
                }
                let th_va = ptr.wrapping_sub(th_hnnode_off);
                let dir = kernel
                    .layer
                    .read_u8(th_va + th_tuple_off + t_dst_dir_off)
                    .unwrap_or(255) as u64;
                if dir > 1 {
                    break;
                }
                let ct_va = th_va
                    .wrapping_sub(conn_tuplehash_off)
                    .wrapping_sub(dir * tuple_hash_sz);
                let next_ptr = kernel.layer.read_u64(ptr).unwrap_or(1);

                if seen_ct.insert(ct_va) {
                    let orig_tup = ct_va + conn_tuplehash_off + th_tuple_off;
                    let reply_tup = ct_va + conn_tuplehash_off + tuple_hash_sz + th_tuple_off;
                    if let (Some(orig), Some(reply)) =
                        (decode_tuple(orig_tup), decode_tuple(reply_tup))
                    {
                        let net_va = conn_net_off
                            .and_then(|o| kernel.layer.read_u64(ct_va + o).ok())
                            .filter(|&v| is_kvaddr(v))
                            .unwrap_or(0);
                        let netns_inum = if is_kvaddr(net_va) {
                            net_inum_off
                                .and_then(|o| kernel.layer.read_u32(net_va + o).ok())
                                .map(|v| v as i64)
                        } else {
                            None
                        };
                        let zone_id = conn_zone_off
                            .and_then(|o| kernel.layer.read_u16(ct_va + o).ok())
                            .unwrap_or(0) as i64;
                        let status_bits = conn_status_off
                            .and_then(|o| kernel.layer.read_u64(ct_va + o).ok())
                            .unwrap_or(0);
                        let translated = !(orig.0 == reply.0
                            && orig.1 == reply.3
                            && orig.2 == reply.4
                            && orig.3 == reply.1
                            && orig.4 == reply.2);

                        out.push(ConntrackRecord {
                            ct_address: format!("{ct_va:#x}"),
                            protocol: orig.0,
                            orig_src_ip: orig.1,
                            orig_src_port: orig.2,
                            orig_dst_ip: orig.3,
                            orig_dst_port: orig.4,
                            reply_src_ip: reply.1,
                            reply_src_port: reply.2,
                            reply_dst_ip: reply.3,
                            reply_dst_port: reply.4,
                            netns_address: format!("{net_va:#x}"),
                            netns_inum,
                            zone_id,
                            status_bits,
                            translated,
                        });
                    }
                }
                ptr = next_ptr;
            }
        }
    }

    Ok(out)
}

#[derive(Clone, Copy)]
struct SkbLayoutOffsets {
    qlen: u64,
    len: u64,
    data_len: u64,
    head: u64,
    data: u64,
    tail: u64,
    end: u64,
    cb: Option<u64>,
    unix_consumed: Option<u64>,
    tcp_seq: Option<u64>,
    nr_frags: u64,
    frags: Option<u64>,
    frag_list: Option<u64>,
    page_size: u64,
    bv_page: u64,
    bv_len: u64,
    bv_offset: u64,
    frag_size: u64,
}

impl SkbLayoutOffsets {
    fn from_kernel(kernel: &LinuxKernel) -> Self {
        Self {
            qlen: kernel
                .isf
                .field_offset("sk_buff_head", "qlen")
                .unwrap_or(16),
            len: kernel.isf.field_offset("sk_buff", "len").unwrap_or(112),
            data_len: kernel
                .isf
                .field_offset("sk_buff", "data_len")
                .unwrap_or(116),
            head: kernel.isf.field_offset("sk_buff", "head").unwrap_or(200),
            data: kernel.isf.field_offset("sk_buff", "data").unwrap_or(208),
            tail: kernel.isf.field_offset("sk_buff", "tail").unwrap_or(188),
            end: kernel.isf.field_offset("sk_buff", "end").unwrap_or(192),
            cb: kernel.isf.field_offset("sk_buff", "cb"),
            unix_consumed: kernel.isf.field_offset("unix_skb_parms", "consumed"),
            tcp_seq: kernel.isf.field_offset("tcp_skb_cb", "seq"),
            nr_frags: kernel
                .isf
                .field_offset("skb_shared_info", "nr_frags")
                .unwrap_or(1),
            frags: kernel.isf.field_offset("skb_shared_info", "frags"),
            frag_list: kernel.isf.field_offset("skb_shared_info", "frag_list"),
            page_size: kernel.isf.type_size("page").unwrap_or(64),
            bv_page: kernel.isf.field_offset("bio_vec", "bv_page").unwrap_or(0),
            bv_len: kernel.isf.field_offset("bio_vec", "bv_len").unwrap_or(8),
            bv_offset: kernel
                .isf
                .field_offset("bio_vec", "bv_offset")
                .unwrap_or(12),
            frag_size: kernel.isf.type_size("bio_vec").unwrap_or(16),
        }
    }
}

struct KtlsOffsets {
    ctx_sk: u64,
    prot_version: u64,
    prot_cipher_type: u64,
    tx_rec_seq: u64,
    rx_rec_seq: u64,
    crypto_send: u64,
    crypto_recv: u64,
}

impl KtlsOffsets {
    fn from_kernel(kernel: &LinuxKernel) -> Option<Self> {
        let prot_off = kernel.isf.field_offset("tls_context", "prot_info")?;
        let ver_sub = kernel.isf.field_offset("tls_prot_info", "version")?;
        let ciph_sub = kernel.isf.field_offset("tls_prot_info", "cipher_type")?;
        let tx_off = kernel.isf.field_offset("tls_context", "tx")?;
        let rx_off = kernel.isf.field_offset("tls_context", "rx")?;
        let seq_sub = kernel.isf.field_offset("cipher_context", "rec_seq")?;
        Some(Self {
            ctx_sk: kernel.isf.field_offset("tls_context", "sk")?,
            prot_version: prot_off + ver_sub,
            prot_cipher_type: prot_off + ciph_sub,
            tx_rec_seq: tx_off + seq_sub,
            rx_rec_seq: rx_off + seq_sub,
            crypto_send: kernel.isf.field_offset("tls_context", "crypto_send")?,
            crypto_recv: kernel.isf.field_offset("tls_context", "crypto_recv")?,
        })
    }
}

fn parse_ktls_half_conn(
    kernel: &LinuxKernel,
    crypto_info_va: u64,
    live_seq_va: u64,
    tls_version: u16,
    cipher_type: u16,
) -> Option<TlsHalfConnState> {
    let info_ver = kernel.layer.read_u16(crypto_info_va).ok()?;
    let info_ciph = kernel.layer.read_u16(crypto_info_va + 2).ok()?;
    if info_ver != tls_version || info_ciph != cipher_type {
        return None;
    }
    let live_seq = kernel
        .layer
        .read(live_seq_va, 8)
        .ok()
        .and_then(|b| <[u8; 8]>::try_from(b.as_slice()).ok())
        .map(u64::from_be_bytes);

    match cipher_type {
        51 | 52 => {
            // TLS_CIPHER_AES_GCM_128 (51) / AES_GCM_256 (52)
            let tname = if cipher_type == 51 {
                "tls12_crypto_info_aes_gcm_128"
            } else {
                "tls12_crypto_info_aes_gcm_256"
            };
            let klen = if cipher_type == 51 { 16 } else { 32 };
            let iv_off = kernel.isf.field_offset(tname, "iv").unwrap_or(4);
            let key_off = kernel.isf.field_offset(tname, "key").unwrap_or(12);
            let salt_off = kernel
                .isf
                .field_offset(tname, "salt")
                .unwrap_or(12 + klen as u64);
            let seq_off = kernel
                .isf
                .field_offset(tname, "rec_seq")
                .unwrap_or(16 + klen as u64);
            let key = kernel.layer.read(crypto_info_va + key_off, klen).ok()?;
            let iv8 = kernel.layer.read(crypto_info_va + iv_off, 8).ok()?;
            let salt4 = kernel.layer.read(crypto_info_va + salt_off, 4).ok()?;
            let init_seq = kernel
                .layer
                .read(crypto_info_va + seq_off, 8)
                .ok()
                .and_then(|b| <[u8; 8]>::try_from(b.as_slice()).ok())
                .map(u64::from_be_bytes)
                .unwrap_or(0);
            let seq = live_seq.unwrap_or(init_seq).max(init_seq);
            if tls_version == 0x0304 {
                let mut nonce = Vec::with_capacity(12);
                nonce.extend_from_slice(&salt4);
                nonce.extend_from_slice(&iv8);
                Some(TlsHalfConnState {
                    tls_version,
                    cipher_suite: Some(if cipher_type == 51 { 0x1301 } else { 0x1302 }),
                    mode: TlsAeadMode::XorNonceAesGcm,
                    key_candidates: vec![key],
                    nonce_material: nonce,
                    seq,
                })
            } else {
                Some(TlsHalfConnState {
                    tls_version,
                    cipher_suite: Some(if cipher_type == 51 { 0xc02f } else { 0xc030 }),
                    mode: TlsAeadMode::PrefixNonceAesGcm,
                    key_candidates: vec![key],
                    nonce_material: salt4,
                    seq,
                })
            }
        }
        54 => {
            // TLS_CIPHER_CHACHA20_POLY1305 (54)
            let tname = "tls12_crypto_info_chacha20_poly1305";
            let iv_off = kernel.isf.field_offset(tname, "iv").unwrap_or(4);
            let key_off = kernel.isf.field_offset(tname, "key").unwrap_or(16);
            let seq_off = kernel.isf.field_offset(tname, "rec_seq").unwrap_or(48);
            let key = kernel.layer.read(crypto_info_va + key_off, 32).ok()?;
            let iv12 = kernel.layer.read(crypto_info_va + iv_off, 12).ok()?;
            let init_seq = kernel
                .layer
                .read(crypto_info_va + seq_off, 8)
                .ok()
                .and_then(|b| <[u8; 8]>::try_from(b.as_slice()).ok())
                .map(u64::from_be_bytes)
                .unwrap_or(0);
            Some(TlsHalfConnState {
                tls_version,
                cipher_suite: Some(if tls_version == 0x0304 {
                    0x1303
                } else {
                    0xcca8
                }),
                mode: TlsAeadMode::XorNonceChaCha20Poly1305,
                key_candidates: vec![key],
                nonce_material: iv12,
                seq: live_seq.unwrap_or(init_seq).max(init_seq),
            })
        }
        _ => None,
    }
}

fn inspect_ktls_socket(
    kernel: &LinuxKernel,
    sk_va: u64,
    icsk_ulp_off: u64,
    ko: &KtlsOffsets,
) -> Option<KernelTlsSocketState> {
    let ulp_va = kernel.layer.read_u64(sk_va + icsk_ulp_off).ok()?;
    if !is_kvaddr(ulp_va) {
        return None;
    }
    let back_sk = kernel.layer.read_u64(ulp_va + ko.ctx_sk).ok()?;
    if back_sk != sk_va {
        return None;
    }
    let tls_version = kernel.layer.read_u16(ulp_va + ko.prot_version).ok()?;
    if !matches!(tls_version, 0x0303 | 0x0304) {
        return None;
    }
    let cipher_type = kernel.layer.read_u16(ulp_va + ko.prot_cipher_type).ok()?;
    if !matches!(cipher_type, 51 | 52 | 54) {
        return None;
    }
    let rx_state = parse_ktls_half_conn(
        kernel,
        ulp_va + ko.crypto_recv,
        ulp_va + ko.rx_rec_seq,
        tls_version,
        cipher_type,
    );
    let tx_state = parse_ktls_half_conn(
        kernel,
        ulp_va + ko.crypto_send,
        ulp_va + ko.tx_rec_seq,
        tls_version,
        cipher_type,
    );
    if rx_state.is_none() && tx_state.is_none() {
        return None;
    }
    Some(KernelTlsSocketState {
        sock_address: format!("{sk_va:#x}"),
        tls_version,
        cipher_type,
        rx_state,
        tx_state,
    })
}

fn extract_skb_payload_bytes(
    kernel: &LinuxKernel,
    offs: &SkbLayoutOffsets,
    skb_va: u64,
) -> Option<Vec<u8>> {
    let mut visited = HashSet::new();
    let mut payload = Vec::new();
    extract_skb_payload_chain(kernel, offs, skb_va, 0, &mut visited, &mut payload);
    (!payload.is_empty()).then_some(payload)
}

fn extract_skb_payload_chain(
    kernel: &LinuxKernel,
    offs: &SkbLayoutOffsets,
    skb_va: u64,
    depth: usize,
    visited: &mut HashSet<u64>,
    payload: &mut Vec<u8>,
) {
    if depth >= 16 || payload.len() >= 131_072 || !is_kvaddr(skb_va) || !visited.insert(skb_va) {
        return;
    }
    let total_len = kernel.layer.read_u32(skb_va + offs.len).unwrap_or(0);
    let data_len = kernel.layer.read_u32(skb_va + offs.data_len).unwrap_or(0);
    if total_len == 0 || total_len > 16 * 1024 * 1024 || data_len > total_len {
        return;
    }
    let linear_len = (total_len - data_len).min(65_536) as usize;
    let skb_head = kernel.layer.read_u64(skb_va + offs.head).unwrap_or(0);
    let skb_data = kernel.layer.read_u64(skb_va + offs.data).unwrap_or(0);
    let skb_tail = kernel.layer.read_u32(skb_va + offs.tail).unwrap_or(0) as u64;
    let skb_end = kernel.layer.read_u32(skb_va + offs.end).unwrap_or(0) as u64;

    if !is_kvaddr(skb_head)
        || !is_kvaddr(skb_data)
        || skb_data < skb_head
        || skb_data > skb_head + skb_tail
        || skb_tail > skb_end
    {
        return;
    }

    if linear_len > 0 {
        let cap = 131_072usize.saturating_sub(payload.len()).min(linear_len);
        if cap > 0 {
            if let Ok(lin) = kernel.layer.read(skb_data, cap) {
                payload.extend_from_slice(&lin);
            }
        }
    }
    if data_len > 0 {
        let shinfo = skb_head + skb_end;
        if let Some(f_off) = offs.frags {
            let nr_frags = kernel.layer.read_u8(shinfo + offs.nr_frags).unwrap_or(0) as usize;
            for fi in 0..nr_frags.min(17) {
                if payload.len() >= 131_072 {
                    break;
                }
                let f_va = shinfo + f_off + (fi as u64) * offs.frag_size;
                let bv_page = kernel.layer.read_u64(f_va + offs.bv_page).unwrap_or(0);
                let bv_len = kernel.layer.read_u32(f_va + offs.bv_len).unwrap_or(0) as usize;
                let bv_off = kernel.layer.read_u32(f_va + offs.bv_offset).unwrap_or(0) as u64;
                if is_kvaddr(bv_page)
                    && bv_page >= kernel.vmemmap_base
                    && bv_len > 0
                    && bv_len <= 65_536
                {
                    let pfn = (bv_page - kernel.vmemmap_base) / offs.page_size;
                    let phys = (pfn << 12) + bv_off;
                    let cap = 131_072usize
                        .saturating_sub(payload.len())
                        .min(bv_len.min(32_768));
                    if cap > 0 {
                        if let Ok(fb) = kernel.case.read_physical(phys, cap) {
                            payload.extend_from_slice(&fb);
                        }
                    }
                }
            }
        }
        // Follow skb_shared_info.frag_list for chained sk_buff fragments.
        if let Some(fl_off) = offs.frag_list {
            let mut frag_skb = kernel.layer.read_u64(shinfo + fl_off).unwrap_or(0);
            for _ in 0..16 {
                if !is_kvaddr(frag_skb) || payload.len() >= 131_072 {
                    break;
                }
                let next_frag = kernel.layer.read_u64(frag_skb).unwrap_or(0);
                extract_skb_payload_chain(kernel, offs, frag_skb, depth + 1, visited, payload);
                frag_skb = next_frag;
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn push_skb_payload_record(
    sk_va: u64,
    peer_sk_address: Option<&str>,
    skb_va: u64,
    direction: &str,
    unix_path: Option<&str>,
    seq: Option<u32>,
    consumed_bytes: Option<u32>,
    payload: Vec<u8>,
    seen_records: &mut HashSet<(u64, u64, String)>,
    out: &mut Vec<SocketQueuePayloadRecord>,
) {
    if !seen_records.insert((sk_va, skb_va, direction.to_string())) {
        return;
    }
    let sha256 = hex::encode(Sha256::digest(&payload));
    let printable: String = payload
        .iter()
        .take(512)
        .map(|&b| {
            if (0x20..0x7f).contains(&b) || b == b'\n' || b == b'\r' || b == b'\t' {
                b as char
            } else {
                '.'
            }
        })
        .collect();
    let text_preview = Some(printable);
    let http_start_line = extract_http_start_line(&payload);
    let (mut cri_uid, mut cri_name, mut cri_ns, mut cri_cid) = extract_cri_hints(&payload);
    let cri_messages = crate::cri_wire::decode_cri_wire_messages(&payload, unix_path);
    let mut cri_service_hint = None;
    for msg in &cri_messages {
        if cri_service_hint.is_none() {
            cri_service_hint = match (&msg.service, &msg.method) {
                (Some(s), Some(m)) => Some(format!("{s}/{m}")),
                (None, Some(m)) => Some(m.clone()),
                (Some(s), None) => Some(s.clone()),
                (None, None) => None,
            };
        }
        if cri_uid.is_none() {
            cri_uid = msg.pod_uid.clone();
        }
        if cri_name.is_none() {
            cri_name = msg.pod_name.clone();
        }
        if cri_ns.is_none() {
            cri_ns = msg.pod_namespace.clone();
        }
        if cri_cid.is_none() {
            cri_cid = msg
                .container_id
                .clone()
                .or_else(|| msg.pod_sandbox_id.clone());
        }
    }

    out.push(SocketQueuePayloadRecord {
        sock_address: format!("{sk_va:#x}"),
        peer_sk_address: peer_sk_address.map(str::to_string),
        direction: direction.to_string(),
        skb_address: format!("{skb_va:#x}"),
        seq,
        consumed_bytes,
        bytes_len: payload.len() as i64,
        text_preview,
        sha256,
        http_start_line,
        cri_pod_uid: cri_uid,
        cri_pod_name: cri_name,
        cri_pod_namespace: cri_ns,
        cri_container_id: cri_cid,
        cri_service_hint,
        cri_messages,
        raw_bytes: payload[..payload.len().min(65_536)].to_vec(),
        payload_hex: Some(hex::encode(&payload[..payload.len().min(4096)])),
    });
}

#[allow(clippy::too_many_arguments)]
fn collect_skb_queue(
    kernel: &LinuxKernel,
    offs: &SkbLayoutOffsets,
    sk_va: u64,
    peer_sk_address: Option<&str>,
    head_va: u64,
    direction: &str,
    unix_path: Option<&str>,
    is_unix: bool,
    is_tcp: bool,
    seen_records: &mut HashSet<(u64, u64, String)>,
    out: &mut Vec<SocketQueuePayloadRecord>,
) {
    let qlen = kernel.layer.read_u32(head_va + offs.qlen).unwrap_or(0);
    if qlen == 0 || qlen > 4096 {
        return;
    }

    let mut cur = kernel.layer.read_u64(head_va).unwrap_or(0);
    let mut seen = HashSet::new();
    for _ in 0..64 {
        if cur == head_va || !is_kvaddr(cur) || !seen.insert(cur) {
            break;
        }
        let next = kernel.layer.read_u64(cur).unwrap_or(head_va);
        if let Some(payload) = extract_skb_payload_bytes(kernel, offs, cur) {
            let consumed = if is_unix {
                offs.cb
                    .zip(offs.unix_consumed)
                    .and_then(|(cb, uoff)| kernel.layer.read_u32(cur + cb + uoff).ok())
                    .filter(|&c| (c as usize) <= payload.len())
            } else {
                None
            };
            let seq = if is_tcp {
                offs.cb
                    .zip(offs.tcp_seq)
                    .and_then(|(cb, toff)| kernel.layer.read_u32(cur + cb + toff).ok())
            } else {
                None
            };
            push_skb_payload_record(
                sk_va,
                peer_sk_address,
                cur,
                direction,
                unix_path,
                seq,
                consumed,
                payload,
                seen_records,
                out,
            );
        }
        cur = next;
    }
}

fn collect_tsorted_rtx_queue(
    kernel: &LinuxKernel,
    offs: &SkbLayoutOffsets,
    sk_va: u64,
    list_head_va: u64,
    anchor_off: u64,
    seen_records: &mut HashSet<(u64, u64, String)>,
    out: &mut Vec<SocketQueuePayloadRecord>,
) {
    let mut cur = kernel.layer.read_u64(list_head_va).unwrap_or(0);
    let mut seen = HashSet::new();
    for _ in 0..64 {
        if cur == list_head_va || !is_kvaddr(cur) || !seen.insert(cur) {
            break;
        }
        let next = kernel.layer.read_u64(cur).unwrap_or(list_head_va);
        let skb_va = cur.saturating_sub(anchor_off);
        if is_kvaddr(skb_va) {
            if let Some(payload) = extract_skb_payload_bytes(kernel, offs, skb_va) {
                let seq = offs
                    .cb
                    .zip(offs.tcp_seq)
                    .and_then(|(cb, toff)| kernel.layer.read_u32(skb_va + cb + toff).ok());
                push_skb_payload_record(
                    sk_va,
                    None,
                    skb_va,
                    "retransmit",
                    None,
                    seq,
                    None,
                    payload,
                    seen_records,
                    out,
                );
            }
        }
        cur = next;
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_rb_skb_tree(
    kernel: &LinuxKernel,
    offs: &SkbLayoutOffsets,
    sk_va: u64,
    rb_root_va: u64,
    skb_rbnode_off: u64,
    rb_left_off: u64,
    rb_right_off: u64,
    direction: &str,
    seen_records: &mut HashSet<(u64, u64, String)>,
    out: &mut Vec<SocketQueuePayloadRecord>,
) {
    let root = kernel.layer.read_u64(rb_root_va).unwrap_or(0);
    if !is_kvaddr(root) {
        return;
    }
    let mut stack = vec![root];
    let mut seen = HashSet::new();
    while let Some(node_va) = stack.pop() {
        if seen.len() >= 64 || !is_kvaddr(node_va) || !seen.insert(node_va) {
            continue;
        }
        if let Ok(right) = kernel.layer.read_u64(node_va + rb_right_off) {
            if is_kvaddr(right) {
                stack.push(right);
            }
        }
        if let Ok(left) = kernel.layer.read_u64(node_va + rb_left_off) {
            if is_kvaddr(left) {
                stack.push(left);
            }
        }
        let skb_va = node_va.saturating_sub(skb_rbnode_off);
        if is_kvaddr(skb_va) {
            if let Some(payload) = extract_skb_payload_bytes(kernel, offs, skb_va) {
                let seq = offs
                    .cb
                    .zip(offs.tcp_seq)
                    .and_then(|(cb, toff)| kernel.layer.read_u32(skb_va + cb + toff).ok());
                push_skb_payload_record(
                    sk_va,
                    None,
                    skb_va,
                    direction,
                    None,
                    seq,
                    None,
                    payload,
                    seen_records,
                    out,
                );
            }
        }
    }
}

fn collect_backlog_queue(
    kernel: &LinuxKernel,
    offs: &SkbLayoutOffsets,
    sk_va: u64,
    backlog_head_ptr_va: u64,
    seen_records: &mut HashSet<(u64, u64, String)>,
    out: &mut Vec<SocketQueuePayloadRecord>,
) {
    let mut cur = kernel.layer.read_u64(backlog_head_ptr_va).unwrap_or(0);
    let mut seen = HashSet::new();
    for _ in 0..32 {
        if !is_kvaddr(cur) || !seen.insert(cur) {
            break;
        }
        let next = kernel.layer.read_u64(cur).unwrap_or(0);
        if let Some(payload) = extract_skb_payload_bytes(kernel, offs, cur) {
            let seq = offs
                .cb
                .zip(offs.tcp_seq)
                .and_then(|(cb, toff)| kernel.layer.read_u32(cur + cb + toff).ok());
            push_skb_payload_record(
                sk_va,
                None,
                cur,
                "backlog_receive",
                None,
                seq,
                None,
                payload,
                seen_records,
                out,
            );
        }
        cur = next;
    }
}

fn extract_http_start_line(data: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(&data[..data.len().min(512)]);
    let line = text.lines().next()?.trim();
    if line.starts_with("HTTP/1.")
        || ((line.starts_with("GET ")
            || line.starts_with("POST ")
            || line.starts_with("PUT ")
            || line.starts_with("DELETE "))
            && line.contains("HTTP/1."))
    {
        Some(line.to_string())
    } else {
        None
    }
}

fn extract_cri_hints(
    data: &[u8],
) -> (
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
) {
    let text = String::from_utf8_lossy(&data[..data.len().min(4096)]);
    if !(text.contains("runtime.v1.") || text.contains("containerd") || text.contains("Sandbox")) {
        return (None, None, None, None);
    }
    let mut pod_uid = None;
    for tok in text.split(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_') {
        let parts: Vec<&str> = tok.split('-').collect();
        if tok.len() == 36
            && parts.len() == 5
            && parts[0].len() == 8
            && parts[1].len() == 4
            && parts[2].len() == 4
            && parts[3].len() == 4
            && parts[4].len() == 12
            && parts
                .iter()
                .all(|p| p.bytes().all(|b| b.is_ascii_hexdigit()))
            && pod_uid.is_none()
        {
            pod_uid = Some(tok.to_string());
            break;
        }
    }
    (pod_uid, None, None, None)
}

fn arp_nud_state_name(state: Option<u8>) -> &'static str {
    // Linux include/uapi/linux/neighbour.h.
    match state {
        Some(0x00) => "NONE",
        Some(0x01) => "INCOMPLETE",
        Some(0x02) => "REACHABLE",
        Some(0x04) => "STALE",
        Some(0x08) => "DELAY",
        Some(0x10) => "PROBE",
        Some(0x20) => "FAILED",
        Some(0x40) => "NOARP",
        Some(0x80) => "PERMANENT",
        _ => "OTHER",
    }
}

fn scan_arp_table(kernel: &LinuxKernel) -> Result<Vec<KernelArpRecord>> {
    let arp_va = match kernel.symbol_va("arp_tbl") {
        Some(va) => va,
        None => return Ok(Vec::new()),
    };
    let nht_off = kernel.isf.field_offset("neigh_table", "nht").unwrap_or(0);
    let nht_va = kernel.layer.read_u64(arp_va + nht_off)?;
    if !is_kvaddr(nht_va) {
        return Ok(Vec::new());
    }
    let hash_buckets_off = kernel
        .isf
        .field_offset("neigh_hash_table", "hash_buckets")
        .unwrap_or(0);
    let hash_shift_off = kernel
        .isf
        .field_offset("neigh_hash_table", "hash_shift")
        .unwrap_or(8);
    let buckets_va = kernel.layer.read_u64(nht_va + hash_buckets_off)?;
    let hash_shift = kernel
        .layer
        .read_u32(nht_va + hash_shift_off)
        .unwrap_or(0)
        .min(12);
    let num_buckets = 1usize << hash_shift;
    if !is_kvaddr(buckets_va) {
        return Ok(Vec::new());
    }

    let next_off = kernel.isf.field_offset("neighbour", "next").unwrap_or(0);
    let nud_state_off = kernel.isf.field_offset("neighbour", "nud_state");
    let ha_off = kernel.isf.field_offset("neighbour", "ha").unwrap_or(0);
    let primary_key_off = kernel
        .isf
        .field_offset("neighbour", "primary_key")
        .unwrap_or(0);
    let dev_off = kernel.isf.field_offset("neighbour", "dev").unwrap_or(0);
    let dev_name_off = kernel.isf.field_offset("net_device", "name").unwrap_or(0);

    let mut out = Vec::new();
    let mut seen = HashSet::new();

    for i in 0..num_buckets {
        let mut cur = kernel
            .layer
            .read_u64(buckets_va + (i as u64) * 8)
            .unwrap_or(0);
        for _ in 0..64 {
            if !is_kvaddr(cur) || !seen.insert(cur) {
                break;
            }
            let nud = nud_state_off.and_then(|off| kernel.layer.read_u8(cur + off).ok());
            let ip_raw = kernel.layer.read_u32(cur + primary_key_off).unwrap_or(0);
            let ip = Ipv4Addr::from(u32::from_be(ip_raw)).to_string();
            let ha = kernel
                .layer
                .read(cur + ha_off, 6)
                .unwrap_or_else(|_| vec![0; 6]);
            let mac = format!(
                "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                ha[0], ha[1], ha[2], ha[3], ha[4], ha[5]
            );
            let dev_va = kernel.layer.read_u64(cur + dev_off).unwrap_or(0);
            let iface = if is_kvaddr(dev_va) {
                kernel.layer.read_cstring(dev_va + dev_name_off, 16).ok()
            } else {
                None
            };

            out.push(KernelArpRecord {
                neighbour_address: format!("{cur:#x}"),
                ip_address: ip,
                mac_address: mac,
                nud_state: arp_nud_state_name(nud).to_string(),
                interface: iface,
            });

            cur = kernel.layer.read_u64(cur + next_off).unwrap_or(0);
        }
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::arp_nud_state_name;

    #[test]
    fn decodes_linux_arp_neighbour_states() {
        for (state, expected) in [
            (Some(0x00), "NONE"),
            (Some(0x01), "INCOMPLETE"),
            (Some(0x02), "REACHABLE"),
            (Some(0x04), "STALE"),
            (Some(0x08), "DELAY"),
            (Some(0x10), "PROBE"),
            (Some(0x20), "FAILED"),
            (Some(0x40), "NOARP"),
            (Some(0x80), "PERMANENT"),
            (Some(0xff), "OTHER"),
            (None, "OTHER"),
        ] {
            assert_eq!(arp_nud_state_name(state), expected, "state {state:?}");
        }
    }
}
