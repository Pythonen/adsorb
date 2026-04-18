pub struct DnsHeader {
    id: u16,
    flags: Flags,
    qd_count: u16,
    an_count: u16,
    ns_count: u16,
    ar_count: u16,
}

pub struct Flags {
    qr: bool,
    op_code: Opcode,
    aa: bool,
    tc: bool,
    ra: bool,
    rd: bool,
    z: u8,
    rcode: u8,
}

#[repr(u8)]
enum Opcode {
    Query,
    IQuery,
    Status,
}

impl TryFrom<u8> for Opcode {
    type Error = ();

    fn try_from(v: u8) -> Result<Self, Self::Error> {
        match v {
            0 => Ok(Opcode::Query),
            1 => Ok(Opcode::IQuery),
            2 => Ok(Opcode::Status),
            _ => Err(()),
        }
    }
}

impl DnsHeader {
    pub fn new(
        id: u16,
        flags: Flags,
        qd_count: u16,
        an_count: u16,
        ns_count: u16,
        ar_count: u16,
    ) -> Self {
        Self {
            id: id,
            flags: flags,
            qd_count: qd_count,
            an_count: an_count,
            ns_count: ns_count,
            ar_count: ar_count,
        }
    }
}

struct QuestionSection<'a> {
    qname: &'a [u8],
    qtype: u16,
    qclass: u16,
}

impl<'a> QuestionSection<'a> {
    pub fn new(qname: &'a [u8], qtype: u16, qclass: u16) -> Self {
        Self {
            qname,
            qtype,
            qclass,
        }
    }
}

// TODO: we could have some running pointer for accessing the bytes
pub fn parse_message(query: &[u8]) -> Option<DnsHeader> {
    // Malformed, as header should be at least 12
    if query.len() < 12 {
        return None;
    }
    let header = &query[..12];
    let id = u16::from_be_bytes([header[0], header[1]]);
    let flags = u16::from_be_bytes([header[2], header[3]]);
    let qr = (flags >> 15) & 1 != 0; // Casts to bool
    let opcode_raw = get_bits(flags, 11, 4) as u8;
    let op_code = Opcode::try_from(opcode_raw).ok()?;
    let aa = (flags >> 10) & 1 != 0;
    let tc = (flags >> 9) & 1 != 0;
    let rd = (flags >> 8) & 1 != 0;
    let ra = (flags >> 7) & 1 != 0;
    let z = get_bits(flags, 4, 3) as u8;
    let rcode = get_bits(flags, 0, 4) as u8;
    let qd_count = u16::from_be_bytes([header[4], header[5]]);
    let an_count = u16::from_be_bytes([header[6], header[7]]);
    let ns_count = u16::from_be_bytes([header[8], header[9]]);
    let ar_count = u16::from_be_bytes([header[10], header[11]]);
    let flags = Flags {
        qr,
        op_code,
        aa,
        tc,
        rd,
        ra,
        z,
        rcode,
    };

    let questions = &query[12..];
    let mut qname_end = 0;
    while qname_end < questions.len() && questions[qname_end] != 0 {
        qname_end += 1;
    }
    // 5 is 0 + qtype + qclass
    if questions.len() < qname_end + 5 {
        return None;
    }
    let qname = &questions[..qname_end];
    let qtype = u16::from_be_bytes([questions[qname_end + 1], questions[qname_end + 2]]);
    let qclass = u16::from_be_bytes([questions[qname_end + 3], questions[qname_end + 4]]);

    let question_section = QuestionSection::new(qname, qtype, qclass);

    Some(DnsHeader::new(
        id, flags, qd_count, an_count, ns_count, ar_count,
    ))
}

fn get_bits(value: u16, start: u8, length: u8) -> u16 {
    (value >> start) & ((1 << length) - 1)
}

// #[cfg(all(test, not(target_arch = "xtensa")))]
// mod tests {
//     use super::*;
//     #[test]
//     fn test_message_parsing() {
//         let dns_query: [u8; 33] = [
//             // Header (12 bytes)
//             0x12, 0x34, // ID
//             0x01, 0x00, // flags: standard query
//             0x00, 0x01, // QDCOUNT = 1
//             0x00, 0x00, // ANCOUNT
//             0x00, 0x00, // NSCOUNT
//             0x00, 0x00, // ARCOUNT
//             // Question: www.example.com
//             0x03, b'w', b'w', b'w', 0x07, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0x03, b'c',
//             b'o', b'm', 0x00, // terminator
//             0x00, 0x01, // QTYPE = A
//             0x00, 0x01, // QCLASS = IN
//         ];
//         if let Some((id, qr, op_code, aa, tx, ra, z, rcode)) = parse_message(&dns_query) {
//             assert_eq!(id, u16::from_be_bytes([0x12, 0x34]))
//         }
//     }
// }
