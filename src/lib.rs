use domain::base::iana::{Class, Rcode, Rtype};
use domain::base::net::Ipv6Addr;
use domain::base::{Message, MessageBuilder, Record, ToName, Ttl};
use domain::rdata::{A, Aaaa};
use log::warn;

// TODO: Get from federated list of ad related domains
static BLOCKED_DOMAINS: &[&str] = &[
    "doubleclick.net",
    "googlesyndication.com",
    "ad.doubleclick.net",
    "pagead2.googlesyndication.com",
];
const SINKHOLE_TTL_SECS: u32 = 86_400;

fn normalize_domain(domain: &str) -> String {
    domain.trim_end_matches('.').to_ascii_lowercase()
}

/// Checks whether a queried domain should be sinkholed.
///
/// Matching is case-insensitive, ignores an optional trailing dot, and
/// applies to configured domains and all of their subdomains.
pub fn is_blocked_domain(domain: &str) -> bool {
    let normalized_domain = normalize_domain(domain);
    BLOCKED_DOMAINS.iter().any(|blocked| {
        normalized_domain == *blocked
            || normalized_domain
                .strip_suffix(blocked)
                .is_some_and(|prefix| prefix.ends_with('.'))
    })
}

/// Builds a sinkhole DNS response for blocked queries.
///
/// For `A` questions, this returns `0.0.0.0`.
/// For `AAAA` questions, this returns `::`.
/// Other record types are ignored.
pub fn resolve_sinkhole(msg: &Message<Vec<u8>>) -> Vec<u8> {
    let mut builder = MessageBuilder::new_vec()
        .start_answer(msg, Rcode::NOERROR)
        .unwrap();

    for question in msg.question().flatten() {
        let question_name = question.qname().to_name::<Vec<u8>>();
        let question_type = question.qtype();
        let ttl = Ttl::from_secs(SINKHOLE_TTL_SECS);
        let push_result = match question_type {
            Rtype::A => builder.push(Record::new(
                question_name,
                Class::IN,
                ttl,
                A::from_octets(0, 0, 0, 0),
            )),
            Rtype::AAAA => builder.push(Record::new(
                question_name,
                Class::IN,
                ttl,
                Aaaa::new(Ipv6Addr::UNSPECIFIED),
            )),
            _ => continue,
        };

        if let Err(err) = push_result {
            let question_name_text = question.qname().to_string();
            warn!(
                "failed to build sinkhole DNS answer for {} ({:?}): {:?}",
                question_name_text, question_type, err
            );
            continue;
        }
    }

    builder.finish()
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use domain::base::iana::Rtype;
    use domain::base::name::Name;
    use domain::base::{MessageBuilder, Question};

    use super::{is_blocked_domain, resolve_sinkhole};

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
        assert!(is_blocked_domain("a.b.c.doubleclick.net"));
    }

    #[test]
    fn returns_false_for_non_blocked_domain() {
        assert!(!is_blocked_domain("example.com"));
    }

    #[test]
    fn returns_false_for_partial_suffix_match() {
        assert!(!is_blocked_domain("notdoubleclick.net"));
        assert!(!is_blocked_domain("notadsdoubleclick.net"));
    }

    #[test]
    fn matches_case_insensitive_domain() {
        assert!(is_blocked_domain("PageAd2.GoogleSyndication.Com."));
    }

    #[test]
    fn resolve_sinkhole_adds_a_answer_for_a_query() {
        let mut query = MessageBuilder::new_vec().question();
        query
            .push(Question::new_in(
                Name::<Vec<u8>>::from_str("doubleclick.net.").unwrap(),
                Rtype::A,
            ))
            .unwrap();
        let query_message = query.answer().additional().into_message();

        let response = resolve_sinkhole(&query_message);
        let response_message = domain::base::Message::from_octets(response).unwrap();
        let mut answer_section = response_message.answer().unwrap();
        let answer = answer_section.next().unwrap().unwrap();

        assert_eq!(answer.rtype(), Rtype::A);
        assert!(answer_section.next().is_none());
    }

    #[test]
    fn resolve_sinkhole_adds_aaaa_answer_for_aaaa_query() {
        let mut query = MessageBuilder::new_vec().question();
        query
            .push(Question::new_in(
                Name::<Vec<u8>>::from_str("doubleclick.net.").unwrap(),
                Rtype::AAAA,
            ))
            .unwrap();
        let query_message = query.answer().additional().into_message();

        let response = resolve_sinkhole(&query_message);
        let response_message = domain::base::Message::from_octets(response).unwrap();
        let mut answer_section = response_message.answer().unwrap();
        let answer = answer_section.next().unwrap().unwrap();

        assert_eq!(answer.rtype(), Rtype::AAAA);
        assert!(answer_section.next().is_none());
    }

    #[test]
    fn resolve_sinkhole_skips_unsupported_query_types() {
        let mut query = MessageBuilder::new_vec().question();
        query
            .push(Question::new_in(
                Name::<Vec<u8>>::from_str("doubleclick.net.").unwrap(),
                Rtype::MX,
            ))
            .unwrap();
        let query_message = query.answer().additional().into_message();

        let response = resolve_sinkhole(&query_message);
        let response_message = domain::base::Message::from_octets(response).unwrap();
        let mut answer_section = response_message.answer().unwrap();

        assert!(answer_section.next().is_none());
    }
}
