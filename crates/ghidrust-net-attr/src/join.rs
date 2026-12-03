//! Join a packet 5-tuple to a host socket row's owner image.

use ghidrust_net_schema::{ConnectionView, FlowKey, Owner};

/// Parse `ip:port` or `[v6]:port`. Last colon is the port.
pub fn parse_hostport(s: &str) -> Option<(String, u16)> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    if let Some(rest) = s.strip_prefix('[') {
        let (host, portpart) = rest.split_once("]:")?;
        let port: u16 = portpart.parse().ok()?;
        return Some((host.to_ascii_lowercase(), port));
    }
    let (host, port) = s.rsplit_once(':')?;
    let port: u16 = port.parse().ok()?;
    if host.contains(':') {
        return Some((host.to_ascii_lowercase(), port));
    }
    Some((host.to_ascii_lowercase(), port))
}

fn proto_eq(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

fn ep(host: &str, port: u16) -> (String, u16) {
    (host.to_ascii_lowercase(), port)
}

/// Exact 5-tuple (forward or reverse), else remote IP+port. Never IP-only.
pub fn owner_for_flow(
    conns: &[ConnectionView],
    proto: &str,
    src: &str,
    src_port: u16,
    dst: &str,
    dst_port: u16,
) -> Option<Owner> {
    let src_e = ep(src, src_port);
    let dst_e = ep(dst, dst_port);
    let mut fallback = None;
    for c in conns {
        if !proto_eq(&c.proto, proto) {
            continue;
        }
        let Some(local) = parse_hostport(&c.local) else {
            continue;
        };
        let Some(remote) = parse_hostport(&c.remote) else {
            continue;
        };
        let fwd = local == src_e && remote == dst_e;
        let rev = local == dst_e && remote == src_e;
        if fwd || rev {
            return Some(owner_from_conn(c));
        }
        if fallback.is_none() && (remote == dst_e || remote == src_e || local == dst_e) {
            fallback = Some(owner_from_conn(c));
        }
    }
    fallback
}

pub fn owner_from_conn(c: &ConnectionView) -> Owner {
    Owner {
        pid: c.pid,
        image_path: c.image_path.clone(),
        image_confidence: c.image_confidence,
        pid_confidence: c.pid_confidence,
    }
}

/// Peer to block. Both endpoints local, or a missing tuple, is `None`.
/// Neither local: block `dst` (outbound-shaped). One local: block the other end.
pub fn alert_block_peer(flow: &FlowKey, local_ips: &[String]) -> Option<(String, u16)> {
    let local = |ip: &str| {
        local_ips
            .iter()
            .any(|l| l.eq_ignore_ascii_case(ip))
    };
    let src_l = local(&flow.src);
    let dst_l = local(&flow.dst);
    match (src_l, dst_l) {
        (true, true) => None,
        (false, true) => Some((flow.src.clone(), flow.src_port)),
        _ => Some((flow.dst.clone(), flow.dst_port)),
    }
}

pub fn owners_for_frames(
    frames: &[(String, String, u16, String, u16)],
    conns: &[ConnectionView],
) -> Vec<(FlowKey, Owner)> {
    let mut out = Vec::new();
    for (proto, src, sp, dst, dp) in frames {
        if let Some(o) = owner_for_flow(conns, proto, src, *sp, dst, *dp) {
            out.push((
                FlowKey {
                    proto: proto.clone(),
                    src: src.clone(),
                    dst: dst.clone(),
                    src_port: *sp,
                    dst_port: *dp,
                },
                o,
            ));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use ghidrust_net_schema::Confidence;

    fn conn(local: &str, remote: &str, path: &str) -> ConnectionView {
        ConnectionView {
            proto: "udp".into(),
            local: local.into(),
            remote: remote.into(),
            state: "established".into(),
            pid: 4242,
            pid_confidence: Confidence::Exact,
            image_path: Some(path.into()),
            image_confidence: Confidence::Exact,
        }
    }

    #[test]
    fn exact_forward() {
        let c = conn("10.0.0.2:12345", "8.8.8.8:53", r"C:\tmp\sample.exe");
        let o = owner_for_flow(&[c], "udp", "10.0.0.2", 12345, "8.8.8.8", 53).unwrap();
        assert_eq!(o.image_path.as_deref(), Some(r"C:\tmp\sample.exe"));
        assert_eq!(o.pid, 4242);
    }

    #[test]
    fn exact_reverse() {
        let c = conn("10.0.0.2:12345", "8.8.8.8:53", r"C:\tmp\sample.exe");
        let o = owner_for_flow(&[c], "UDP", "8.8.8.8", 53, "10.0.0.2", 12345).unwrap();
        assert_eq!(o.image_path.as_deref(), Some(r"C:\tmp\sample.exe"));
    }

    #[test]
    fn remote_port_fallback() {
        let c = conn("10.0.0.2:9", "8.8.8.8:53", r"C:\tmp\resolver.exe");
        let o = owner_for_flow(&[c], "udp", "192.168.1.5", 55555, "8.8.8.8", 53).unwrap();
        assert_eq!(o.image_path.as_deref(), Some(r"C:\tmp\resolver.exe"));
    }

    #[test]
    fn ip_only_does_not_match() {
        let c = conn("10.0.0.2:9", "8.8.8.8:53", r"C:\tmp\resolver.exe");
        let o = owner_for_flow(&[c], "udp", "10.0.0.2", 1, "1.2.3.4", 80);
        assert!(o.is_none());
    }

    #[test]
    fn no_conn() {
        assert!(owner_for_flow(&[], "tcp", "1.1.1.1", 1, "2.2.2.2", 2).is_none());
    }

    fn flow(src: &str, sp: u16, dst: &str, dp: u16) -> FlowKey {
        FlowKey {
            proto: "tcp".into(),
            src: src.into(),
            dst: dst.into(),
            src_port: sp,
            dst_port: dp,
        }
    }

    #[test]
    fn block_peer_inbound_uses_src() {
        let p = alert_block_peer(&flow("8.8.8.8", 53, "10.0.0.2", 443), &["10.0.0.2".into()]).unwrap();
        assert_eq!(p, ("8.8.8.8".into(), 53));
    }

    #[test]
    fn block_peer_outbound_uses_dst() {
        let p = alert_block_peer(&flow("10.0.0.2", 9, "1.2.3.4", 443), &["10.0.0.2".into()]).unwrap();
        assert_eq!(p, ("1.2.3.4".into(), 443));
    }

    #[test]
    fn block_peer_both_local_is_none() {
        assert!(alert_block_peer(&flow("10.0.0.2", 1, "10.0.0.3", 2), &["10.0.0.2".into(), "10.0.0.3".into()]).is_none());
    }
}
