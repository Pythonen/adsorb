use domain::base::iana::{Class, Rcode, Rtype};
use domain::base::{Message, MessageBuilder, Record, ToName, Ttl};
use domain::rdata::A;

// TODO: Get from federated list of ad related domains
static BLOCKED_DOMAINS: &[&str] = &[
    "doubleclick.net",
    "googlesyndication.com",
    "ad.doubleclick.net",
    "pagead2.googlesyndication.com",
];

fn normalize_domain(domain: &str) -> String {
    domain.trim_end_matches('.').to_ascii_lowercase()
}

pub fn is_blocked_domain(domain: &str) -> bool {
    let normalized_domain = normalize_domain(domain);
    BLOCKED_DOMAINS.iter().any(|blocked| {
        normalized_domain == *blocked || normalized_domain.ends_with(&format!(".{blocked}"))
    })
}

pub fn resolve_sinkhole(msg: &Message<Vec<u8>>) -> Vec<u8> {
    let mut builder = MessageBuilder::new_vec()
        .start_answer(msg, Rcode::NOERROR)
        .unwrap();

    for question in msg.question().flatten() {
        if question.qtype() != Rtype::A {
            continue;
        }

        let domain_name = question.qname().to_name::<Vec<u8>>();
        let record = Record::new(
            domain_name,
            Class::IN,
            Ttl::from_secs(86400),
            A::from_octets(0, 0, 0, 0),
        );
        let _ = builder.push(record);
    }

    builder.finish()
}

#[cfg(test)]
mod tests {
    use super::is_blocked_domain;

    #[test]
    fn matches_exact_domain() {
        assert!(is_blocked_domain("doubleclick.net"));
    }

    #[test]
    fn matches_trailing_dot_domain() {
        assert!(is_blocked_domain("doubleclick.net."));
    }

    #[test]
    fn matches_subdomain() {
        assert!(is_blocked_domain("ads.pagead2.googlesyndication.com"));
    }

    #[test]
    fn ignores_non_blocked_domain() {
        assert!(!is_blocked_domain("example.com"));
    }
}
