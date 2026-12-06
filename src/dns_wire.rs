use std::collections::HashSet;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::time::Duration;

pub const QTYPE_A: u16 = 1;
pub const QTYPE_AAAA: u16 = 28;
pub const QTYPE_SVCB: u16 = 64;
pub const QTYPE_HTTPS: u16 = 65;

pub const RCODE_SERVFAIL: u8 = 2;
#[allow(dead_code)]
pub const RCODE_NXDOMAIN: u8 = 3;
#[allow(dead_code)]
pub const RCODE_REFUSED: u8 = 5;

#[derive(Debug, Clone)]
pub struct DnsQuery {
    #[allow(dead_code)]
    pub id: u16,
    pub qname: String,
    pub qtype: u16,
    #[allow(dead_code)]
    pub qclass: u16,
    pub question_end: usize,
}

pub fn parse_query(packet: &[u8]) -> Result<DnsQuery, String> {
    if packet.len() < 12 {
        return Err("DNS 数据包长度不足 12 字节".to_string());
    }
    let id = u16::from_be_bytes([packet[0], packet[1]]);
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    if qdcount == 0 {
        return Err("DNS 请求不包含 Question 段".to_string());
    }
    let (qname, offset) = read_dns_name(packet, 12)?;
    if offset + 4 > packet.len() {
        return Err("DNS Question 段截断".to_string());
    }
    let qtype = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
    let qclass = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]);
    Ok(DnsQuery {
        id,
        qname,
        qtype,
        qclass,
        question_end: offset + 4,
    })
}

pub fn build_error_response(query_packet: &[u8], rcode: u8) -> Result<Vec<u8>, String> {
    let q = parse_query(query_packet)?;
    let mut resp = Vec::with_capacity(q.question_end);
    resp.extend_from_slice(&query_packet[..q.question_end]);

    // Byte 2: QR(1)=1, keep OPCODE(4), AA=0, TC=0, keep RD(1)
    let orig_b2 = query_packet[2];
    let opcode = orig_b2 & 0x78;
    let rd = orig_b2 & 0x01;
    resp[2] = 0x80 | opcode | rd;
    // Byte 3: RA(1)=1, Z(3)=0, RCODE(4)
    resp[3] = 0x80 | (rcode & 0x0f);
    // QDCOUNT = 1, ANCOUNT = 0, NSCOUNT = 0, ARCOUNT = 0
    resp[4] = 0;
    resp[5] = 1;
    resp[6] = 0;
    resp[7] = 0;
    resp[8] = 0;
    resp[9] = 0;
    resp[10] = 0;
    resp[11] = 0;

    Ok(resp)
}

pub fn build_query_packet(id: u16, domain: &str, qtype: u16) -> Result<Vec<u8>, String> {
    let clean = domain.trim().trim_end_matches('.');
    if clean.is_empty() {
        return Err("空域名无法构造 DNS 查询".to_string());
    }
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&id.to_be_bytes());
    // Standard query with RD=1
    pkt.extend_from_slice(&[0x01, 0x00]);
    // QDCOUNT = 1, others = 0
    pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);

    for label in clean.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(format!("无效 DNS 标签: '{}'", label));
        }
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0); // root terminator
    pkt.extend_from_slice(&qtype.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
    Ok(pkt)
}

pub fn is_truncated(packet: &[u8]) -> bool {
    packet.len() >= 12 && (packet[2] & 0x02) != 0
}

/// Extract all IPv4 and IPv6 addresses from A, AAAA, HTTPS (ipv4hint/ipv6hint),
/// and SVCB records in Answer and Additional sections of a DNS response.
pub fn extract_response_ips(packet: &[u8]) -> Result<Vec<IpAddr>, String> {
    if packet.len() < 12 {
        return Err("DNS 响应长度不足 12 字节".to_string());
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let ancount = u16::from_be_bytes([packet[6], packet[7]]) as usize;
    let nscount = u16::from_be_bytes([packet[8], packet[9]]) as usize;
    let arcount = u16::from_be_bytes([packet[10], packet[11]]) as usize;

    let mut offset = 12;

    // Skip Questions
    for _ in 0..qdcount {
        let (_, next) = read_dns_name(packet, offset)?;
        if next + 4 > packet.len() {
            return Err("DNS 响应 Question 段越界".to_string());
        }
        offset = next + 4;
    }

    let mut ips = Vec::new();
    let mut seen = HashSet::new();

    // Helper to parse N resource records
    let mut parse_rrs = |count: usize, collect: bool, pos: &mut usize| -> Result<(), String> {
        for _ in 0..count {
            let (_, next) = read_dns_name(packet, *pos)?;
            if next + 10 > packet.len() {
                return Err("DNS 资源记录头部越界".to_string());
            }
            let rtype = u16::from_be_bytes([packet[next], packet[next + 1]]);
            let rdlen = u16::from_be_bytes([packet[next + 8], packet[next + 9]]) as usize;
            let rdata_start = next + 10;
            let rdata_end = rdata_start + rdlen;
            if rdata_end > packet.len() {
                return Err("DNS RDATA 越界".to_string());
            }

            if collect {
                match rtype {
                    QTYPE_A if rdlen == 4 => {
                        let ip = IpAddr::V4(Ipv4Addr::new(
                            packet[rdata_start],
                            packet[rdata_start + 1],
                            packet[rdata_start + 2],
                            packet[rdata_start + 3],
                        ));
                        if seen.insert(ip) {
                            ips.push(ip);
                        }
                    }
                    QTYPE_AAAA if rdlen == 16 => {
                        let mut octets = [0u8; 16];
                        octets.copy_from_slice(&packet[rdata_start..rdata_end]);
                        let ip = IpAddr::V6(Ipv6Addr::from(octets));
                        if seen.insert(ip) {
                            ips.push(ip);
                        }
                    }
                    QTYPE_SVCB | QTYPE_HTTPS => {
                        extract_svcb_ip_hints(&packet[rdata_start..rdata_end], &mut seen, &mut ips);
                    }
                    _ => {}
                }
            }

            *pos = rdata_end;
        }
        Ok(())
    };

    parse_rrs(ancount, true, &mut offset)?;
    parse_rrs(nscount, false, &mut offset)?;
    parse_rrs(arcount, true, &mut offset)?;

    Ok(ips)
}

fn extract_svcb_ip_hints(rdata: &[u8], seen: &mut HashSet<IpAddr>, ips: &mut Vec<IpAddr>) {
    // RFC 9460: SvcPriority (2 bytes) + TargetName (uncompressed wire format) + SvcParams
    if rdata.len() < 3 {
        return;
    }
    let mut pos = 2;
    // Walk TargetName labels (uncompressed per RFC 9460)
    while pos < rdata.len() {
        let len = rdata[pos] as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        if (len & 0xC0) != 0 || pos + len > rdata.len() {
            return;
        }
        pos += len;
    }

    // Parse SvcParams TLV
    while pos + 4 <= rdata.len() {
        let key = u16::from_be_bytes([rdata[pos], rdata[pos + 1]]);
        let val_len = u16::from_be_bytes([rdata[pos + 2], rdata[pos + 3]]) as usize;
        pos += 4;
        if pos + val_len > rdata.len() {
            return;
        }
        let val = &rdata[pos..pos + val_len];
        match key {
            4 if val_len % 4 == 0 => {
                // ipv4hint
                for chunk in val.chunks_exact(4) {
                    let ip = IpAddr::V4(Ipv4Addr::new(chunk[0], chunk[1], chunk[2], chunk[3]));
                    if seen.insert(ip) {
                        ips.push(ip);
                    }
                }
            }
            6 if val_len % 16 == 0 => {
                // ipv6hint
                for chunk in val.chunks_exact(16) {
                    let mut octets = [0u8; 16];
                    octets.copy_from_slice(chunk);
                    let ip = IpAddr::V6(Ipv6Addr::from(octets));
                    if seen.insert(ip) {
                        ips.push(ip);
                    }
                }
            }
            _ => {}
        }
        pos += val_len;
    }
}

fn read_dns_name(packet: &[u8], start: usize) -> Result<(String, usize), String> {
    let mut labels = Vec::new();
    let mut pos = start;
    let mut end_pos = None;
    let mut jumps = 0usize;

    loop {
        if pos >= packet.len() {
            return Err("DNS 域名解析越界".to_string());
        }
        let len = packet[pos];
        if len == 0 {
            if end_pos.is_none() {
                end_pos = Some(pos + 1);
            }
            break;
        }
        if (len & 0xC0) == 0xC0 {
            if pos + 1 >= packet.len() {
                return Err("DNS 压缩指针截断".to_string());
            }
            let ptr = (((len & 0x3F) as usize) << 8) | (packet[pos + 1] as usize);
            if ptr >= packet.len() {
                return Err("DNS 压缩指针越界".to_string());
            }
            if end_pos.is_none() {
                end_pos = Some(pos + 2);
            }
            pos = ptr;
            jumps += 1;
            if jumps > 32 {
                return Err("DNS 压缩指针循环".to_string());
            }
        } else if (len & 0xC0) != 0 {
            return Err("不支持的 DNS 标签类型".to_string());
        } else {
            let label_len = len as usize;
            pos += 1;
            if pos + label_len > packet.len() {
                return Err("DNS 标签长度越界".to_string());
            }
            let label = String::from_utf8_lossy(&packet[pos..pos + label_len]).to_ascii_lowercase();
            labels.push(label);
            pos += label_len;
        }
    }

    Ok((labels.join("."), end_pos.unwrap_or(pos)))
}

pub fn forward_dns_packet(
    upstreams: &[IpAddr],
    packet: &[u8],
    force_tcp: bool,
) -> Result<Vec<u8>, String> {
    if upstreams.is_empty() {
        return Err("没有可用的上游 DNS 服务器".to_string());
    }
    let timeout = Duration::from_secs(2);
    let mut last_err = String::new();

    for &upstream in upstreams {
        let res = if force_tcp {
            query_upstream_tcp(upstream, packet, timeout)
        } else {
            match query_upstream_udp(upstream, packet, timeout) {
                Ok(resp) if is_truncated(&resp) => {
                    query_upstream_tcp(upstream, packet, timeout).or(Ok(resp))
                }
                other => other,
            }
        };
        match res {
            Ok(resp) => return Ok(resp),
            Err(e) => last_err = format!("{}: {}", upstream, e),
        }
    }
    Err(format!("所有上游 DNS 均查询失败 (最后错误: {})", last_err))
}

pub fn query_upstream_udp(
    upstream: IpAddr,
    packet: &[u8],
    timeout: Duration,
) -> Result<Vec<u8>, String> {
    let bind_addr = match upstream {
        IpAddr::V4(_) => SocketAddr::from(([0, 0, 0, 0], 0)),
        IpAddr::V6(_) => SocketAddr::from(([0u16; 8], 0)),
    };
    let sock = UdpSocket::bind(bind_addr).map_err(|e| format!("绑定 UDP 套接字失败: {}", e))?;
    sock.set_read_timeout(Some(timeout))
        .map_err(|e| format!("设置 UDP 读超时失败: {}", e))?;
    sock.set_write_timeout(Some(timeout))
        .map_err(|e| format!("设置 UDP 写超时失败: {}", e))?;

    let target = SocketAddr::new(upstream, 53);
    sock.send_to(packet, target)
        .map_err(|e| format!("发送 UDP DNS 查询失败: {}", e))?;

    let mut buf = vec![0u8; 4096];
    let (n, _) = sock
        .recv_from(&mut buf)
        .map_err(|e| format!("接收 UDP DNS 响应失败: {}", e))?;
    buf.truncate(n);
    Ok(buf)
}

pub fn query_upstream_tcp(
    upstream: IpAddr,
    packet: &[u8],
    timeout: Duration,
) -> Result<Vec<u8>, String> {
    let target = SocketAddr::new(upstream, 53);
    let mut stream = TcpStream::connect_timeout(&target, timeout)
        .map_err(|e| format!("连接上游 TCP DNS 失败: {}", e))?;
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|e| format!("设置 TCP 读超时失败: {}", e))?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(|e| format!("设置 TCP 写超时失败: {}", e))?;

    let len = u16::try_from(packet.len()).map_err(|_| "DNS 请求过大".to_string())?;
    stream
        .write_all(&len.to_be_bytes())
        .and_then(|_| stream.write_all(packet))
        .map_err(|e| format!("发送 TCP DNS 查询失败: {}", e))?;

    let mut len_buf = [0u8; 2];
    stream
        .read_exact(&mut len_buf)
        .map_err(|e| format!("读取 TCP DNS 长度失败: {}", e))?;
    let resp_len = u16::from_be_bytes(len_buf) as usize;
    let mut resp = vec![0u8; resp_len];
    stream
        .read_exact(&mut resp)
        .map_err(|e| format!("读取 TCP DNS 响应失败: {}", e))?;
    Ok(resp)
}

/// Directly resolve A and AAAA records for a domain via upstream DNS servers.
pub fn resolve_domain_direct(domain: &str, upstreams: &[IpAddr]) -> Vec<IpAddr> {
    let mut result = Vec::new();
    let mut seen = HashSet::new();

    for (idx, &qtype) in [QTYPE_A, QTYPE_AAAA].iter().enumerate() {
        let id = 0x5050u16.wrapping_add(idx as u16);
        if let Ok(pkt) = build_query_packet(id, domain, qtype) {
            if let Ok(resp) = forward_dns_packet(upstreams, &pkt, false) {
                if let Ok(ips) = extract_response_ips(&resp) {
                    for ip in ips {
                        if seen.insert(ip) {
                            result.push(ip);
                        }
                    }
                }
            }
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_build_and_parse_query_and_error_response() {
        let pkt = build_query_packet(0x1234, "api.github.com", QTYPE_A).unwrap();
        let q = parse_query(&pkt).unwrap();
        assert_eq!(q.id, 0x1234);
        assert_eq!(q.qname, "api.github.com");
        assert_eq!(q.qtype, QTYPE_A);
        assert_eq!(q.qclass, 1);

        let resp = build_error_response(&pkt, RCODE_NXDOMAIN).unwrap();
        assert_eq!(resp[0], 0x12);
        assert_eq!(resp[1], 0x34);
        assert_eq!(resp[2] & 0x80, 0x80); // QR=1
        assert_eq!(resp[3] & 0x0f, RCODE_NXDOMAIN);
        let q2 = parse_query(&resp).unwrap();
        assert_eq!(q2.qname, "api.github.com");
    }

    #[test]
    fn test_extract_a_aaaa_and_https_hints() {
        // Construct a synthetic DNS response with 1 question + 3 answers (A, AAAA, HTTPS)
        let mut pkt = build_query_packet(0xabcd, "example.com", QTYPE_A).unwrap();
        pkt[2] = 0x81; // QR=1, RD=1
        pkt[3] = 0x80; // RA=1
        pkt[6] = 0x00;
        pkt[7] = 0x03; // ANCOUNT=3

        // Answer 1: compressed pointer to offset 12, A record -> 93.184.216.34
        pkt.extend_from_slice(&[0xc0, 0x0c]);
        pkt.extend_from_slice(&QTYPE_A.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&60u32.to_be_bytes());
        pkt.extend_from_slice(&4u16.to_be_bytes());
        pkt.extend_from_slice(&[93, 184, 216, 34]);

        // Answer 2: compressed pointer to offset 12, AAAA record -> 2606:2800:220:1::1
        pkt.extend_from_slice(&[0xc0, 0x0c]);
        pkt.extend_from_slice(&QTYPE_AAAA.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&60u32.to_be_bytes());
        pkt.extend_from_slice(&16u16.to_be_bytes());
        let v6: Ipv6Addr = "2606:2800:220:1::1".parse().unwrap();
        pkt.extend_from_slice(&v6.octets());

        // Answer 3: HTTPS record with ipv4hint=1.2.3.4
        pkt.extend_from_slice(&[0xc0, 0x0c]);
        pkt.extend_from_slice(&QTYPE_HTTPS.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&60u32.to_be_bytes());
        // RDATA: prio(2) + root target(1) + key4(2) + len4(2) + ip(4) = 11 bytes
        pkt.extend_from_slice(&11u16.to_be_bytes());
        pkt.extend_from_slice(&[0, 1, 0, 0, 4, 0, 4, 1, 2, 3, 4]);

        let ips = extract_response_ips(&pkt).unwrap();
        assert_eq!(ips.len(), 3);
        assert!(ips.contains(&"93.184.216.34".parse::<IpAddr>().unwrap()));
        assert!(ips.contains(&"2606:2800:220:1::1".parse::<IpAddr>().unwrap()));
        assert!(ips.contains(&"1.2.3.4".parse::<IpAddr>().unwrap()));
    }
}
