#!/bin/bash

# DNS Sink Test Script
# This script tests the DNS functionality by sending DNS queries

set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

DNS_SERVER="${DNS_SERVER:-127.0.0.1}"
DNS_PORT="${DNS_PORT:-53}"

log_info() {
    echo -e "${GREEN}[INFO]${NC} $1"
}

log_warn() {
    echo -e "${YELLOW}[WARN]${NC} $1"
}

log_error() {
    echo -e "${RED}[ERROR]${NC} $1"
}

log_test() {
    echo -e "${BLUE}[TEST]${NC} $1"
}

check_prerequisites() {
    if ! command -v dig &> /dev/null && ! command -v nslookup &> /dev/null; then
        log_error "Neither dig nor nslookup found. Please install dnsutils or bind-tools."
        exit 1
    fi
}

query_dns() {
    local domain="$1"
    local expected_result="$2"
    
    log_test "Querying $domain (expecting $expected_result)"
    
    if command -v dig &> /dev/null; then
        result=$(dig @"$DNS_SERVER" -p "$DNS_PORT" +short "$domain" A 2>/dev/null | head -1)
    else
        # Fallback to nslookup
        result=$(nslookup "$domain" "$DNS_SERVER" 2>/dev/null | grep -A1 "Name:" | tail -1 | awk '{print $2}' | head -1)
    fi
    
    if [ -z "$result" ]; then
        log_warn "No response received for $domain"
        return 1
    fi
    
    if [ "$result" = "$expected_result" ]; then
        log_info "✓ $domain → $result (correct)"
        return 0
    else
        log_error "✗ $domain → $result (expected $expected_result)"
        return 1
    fi
}

run_tests() {
    log_info "Testing DNS Sink functionality"
    log_info "DNS Server: $DNS_SERVER:$DNS_PORT"
    echo ""
    
    local passed=0
    local total=0
    
    # Test blocked domains (should return 0.0.0.0)
    local blocked_domains=(
        "doubleclick.net"
        "googlesyndication.com"
        "google-analytics.com"
        "facebook.com"
        "ads.doubleclick.net"
        "pagead2.googlesyndication.com"
    )
    
    log_info "Testing blocked domains (should return 0.0.0.0):"
    for domain in "${blocked_domains[@]}"; do
        total=$((total + 1))
        if query_dns "$domain" "0.0.0.0"; then
            passed=$((passed + 1))
        fi
    done
    
    echo ""
    
    # Test legitimate domains (should return real IP addresses)
    local legitimate_domains=(
        "google.com"
        "github.com"
        "stackoverflow.com"
    )
    
    log_info "Testing legitimate domains (should return real IPs):"
    for domain in "${legitimate_domains[@]}"; do
        total=$((total + 1))
        log_test "Querying $domain (expecting real IP)"
        
        if command -v dig &> /dev/null; then
            result=$(dig @"$DNS_SERVER" -p "$DNS_PORT" +short "$domain" A 2>/dev/null | head -1)
        else
            result=$(nslookup "$domain" "$DNS_SERVER" 2>/dev/null | grep -A1 "Name:" | tail -1 | awk '{print $2}' | head -1)
        fi
        
        if [ -z "$result" ]; then
            log_warn "No response received for $domain"
        elif [ "$result" = "0.0.0.0" ]; then
            log_error "✗ $domain → $result (should not be blocked)"
        else
            log_info "✓ $domain → $result (legitimate response)"
            passed=$((passed + 1))
        fi
    done
    
    echo ""
    log_info "Test Results: $passed/$total tests passed"
    
    if [ "$passed" -eq "$total" ]; then
        log_info "All tests passed! DNS sink is working correctly."
        return 0
    else
        log_error "Some tests failed. Check DNS sink configuration."
        return 1
    fi
}

usage() {
    echo "Usage: $0 [OPTIONS]"
    echo "Options:"
    echo "  -s, --server SERVER    DNS server to test (default: 127.0.0.1)"
    echo "  -p, --port PORT        DNS port to test (default: 53)"
    echo "  -h, --help             Show this help message"
    echo ""
    echo "Environment variables:"
    echo "  DNS_SERVER             DNS server address"
    echo "  DNS_PORT               DNS server port"
    echo ""
    echo "Examples:"
    echo "  $0                              # Test localhost:53"
    echo "  $0 -s 192.168.1.100             # Test specific IP"
    echo "  $0 -s 192.168.1.100 -p 5353     # Test specific IP and port"
}

# Parse command line arguments
while [[ $# -gt 0 ]]; do
    case $1 in
        -s|--server)
            DNS_SERVER="$2"
            shift 2
            ;;
        -p|--port)
            DNS_PORT="$2"
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            log_error "Unknown option: $1"
            usage
            exit 1
            ;;
    esac
done

main() {
    check_prerequisites
    run_tests
}

main "$@"