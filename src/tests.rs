#[cfg(test)]
mod tests {
    use super::*;
    use domain::base::{MessageBuilder, Question, Rtype, Class};
    use domain::base::name::Dname;

    #[test]
    fn test_sinkhole_handler_check_domain() {
        // Test exact matches
        assert!(SinkholeHandler::check_domain("doubleclick.net"));
        assert!(SinkholeHandler::check_domain("googlesyndication.com"));
        
        // Test case insensitivity
        assert!(SinkholeHandler::check_domain("DOUBLECLICK.NET"));
        assert!(SinkholeHandler::check_domain("GoogleSyndication.com"));
        
        // Test subdomain matches
        assert!(SinkholeHandler::check_domain("ads.doubleclick.net"));
        assert!(SinkholeHandler::check_domain("secure.googlesyndication.com"));
        
        // Test legitimate domains
        assert!(!SinkholeHandler::check_domain("google.com"));
        assert!(!SinkholeHandler::check_domain("github.com"));
        assert!(!SinkholeHandler::check_domain("stackoverflow.com"));
        
        // Test edge cases
        assert!(!SinkholeHandler::check_domain("not-doubleclick.net"));
        assert!(!SinkholeHandler::check_domain("doubleclick.net.example.com"));
    }

    #[test]
    fn test_create_sinkhole_response() {
        // Create a test DNS query
        let question = Question::new_in(
            Dname::from_str("ads.doubleclick.net").unwrap(),
            Rtype::A
        );
        
        let mut builder = MessageBuilder::new_vec();
        let mut builder = builder.question().unwrap();
        builder.push(question).unwrap();
        let message = builder.finish();

        // Test sinkhole response creation
        let response = SinkholeHandler::create_sinkhole_response(&message);
        assert!(response.is_ok());
        
        let response_bytes = response.unwrap();
        let response_msg = Message::from_octets(response_bytes).unwrap();
        
        // Verify the response
        assert_eq!(response_msg.header().id(), message.header().id());
        assert_eq!(response_msg.header().rcode(), Rcode::NOERROR);
        assert!(response_msg.header().qr());
        
        // Check that we have answers
        assert!(response_msg.answer().count() > 0);
    }

    #[test]
    fn test_create_error_response() {
        // Create a test DNS query
        let question = Question::new_in(
            Dname::from_str("example.com").unwrap(),
            Rtype::A
        );
        
        let mut builder = MessageBuilder::new_vec();
        let mut builder = builder.question().unwrap();
        builder.push(question).unwrap();
        let message = builder.finish();

        // Test error response creation
        let response = SinkholeHandler::create_error_response(&message, Rcode::SERVFAIL);
        assert!(response.is_ok());
        
        let response_bytes = response.unwrap();
        let response_msg = Message::from_octets(response_bytes).unwrap();
        
        // Verify the error response
        assert_eq!(response_msg.header().id(), message.header().id());
        assert_eq!(response_msg.header().rcode(), Rcode::SERVFAIL);
        assert!(response_msg.header().qr());
    }

    #[test]
    fn test_blocked_domains_list() {
        // Verify that our blocked domains list contains expected entries
        assert!(BLOCKED_DOMAINS.contains(&"doubleclick.net"));
        assert!(BLOCKED_DOMAINS.contains(&"googlesyndication.com"));
        assert!(BLOCKED_DOMAINS.contains(&"google-analytics.com"));
        assert!(BLOCKED_DOMAINS.contains(&"facebook.com"));
        
        // Verify the list isn't empty
        assert!(!BLOCKED_DOMAINS.is_empty());
        
        // Verify all entries are lowercase
        for domain in BLOCKED_DOMAINS {
            assert_eq!(domain, &domain.to_lowercase());
        }
    }
}