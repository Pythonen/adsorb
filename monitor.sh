#!/bin/bash

# ESP32 DNS Sink Monitor Script
# Helps monitor the ESP32 device logs and performance

set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
NC='\033[0m' # No Color

# Default values
MONITOR_MODE="${MONITOR_MODE:-logs}"
ESP32_IP="${ESP32_IP:-}"
PING_INTERVAL="${PING_INTERVAL:-5}"

usage() {
    echo "Usage: $0 [OPTIONS] [MODE]"
    echo ""
    echo "Modes:"
    echo "  logs      Monitor ESP32 serial logs (default)"
    echo "  ping      Ping ESP32 device periodically"
    echo "  dns       Test DNS functionality continuously"
    echo "  stats     Display network statistics"
    echo ""
    echo "Options:"
    echo "  -i, --ip IP           ESP32 IP address (for ping/dns modes)"
    echo "  -p, --port PORT       Serial port for log monitoring"
    echo "  -b, --baud BAUD       Baud rate (default: 115200)"
    echo "  -t, --interval SEC    Ping/test interval in seconds (default: 5)"
    echo "  -h, --help            Show this help message"
    echo ""
    echo "Environment variables:"
    echo "  ESP32_IP              ESP32 device IP address"
    echo "  MONITOR_MODE          Default monitoring mode"
    echo ""
    echo "Examples:"
    echo "  $0                                    # Monitor serial logs"
    echo "  $0 -p /dev/ttyUSB0 logs              # Monitor specific port"
    echo "  $0 -i 192.168.1.100 ping             # Ping ESP32 device"
    echo "  $0 -i 192.168.1.100 dns              # Test DNS continuously"
}

log_info() {
    echo -e "${GREEN}[INFO]${NC} $1"
}

log_warn() {
    echo -e "${YELLOW}[WARN]${NC} $1"
}

log_error() {
    echo -e "${RED}[ERROR]${NC} $1"
}

log_monitor() {
    echo -e "${BLUE}[MONITOR]${NC} $1"
}

log_stats() {
    echo -e "${CYAN}[STATS]${NC} $1"
}

detect_serial_port() {
    # Common ESP32 USB-to-serial devices
    local ports=(
        "/dev/ttyUSB0"
        "/dev/ttyUSB1"
        "/dev/ttyACM0"
        "/dev/ttyACM1"
        "/dev/cu.usbserial*"
        "/dev/cu.SLAB_USBtoUART"
    )
    
    for port in "${ports[@]}"; do
        if [ -e "$port" ] 2>/dev/null; then
            echo "$port"
            return 0
        fi
    done
    
    return 1
}

monitor_logs() {
    local port="$1"
    local baud="${2:-115200}"
    
    if [ -z "$port" ]; then
        port=$(detect_serial_port)
        if [ $? -ne 0 ]; then
            log_error "No ESP32 serial port detected. Please specify with -p option."
            exit 1
        fi
    fi
    
    if [ ! -e "$port" ]; then
        log_error "Serial port $port not found."
        exit 1
    fi
    
    log_info "Monitoring ESP32 logs on $port at ${baud} baud"
    log_info "Press Ctrl+C to stop monitoring"
    echo ""
    
    # Use screen, minicom, or cat depending on what's available
    if command -v screen &> /dev/null; then
        log_monitor "Using screen for serial monitoring"
        screen "$port" "$baud"
    elif command -v minicom &> /dev/null; then
        log_monitor "Using minicom for serial monitoring"
        minicom -D "$port" -b "$baud"
    elif command -v stty &> /dev/null; then
        log_monitor "Using basic terminal for serial monitoring"
        stty -F "$port" "$baud" raw -echo
        cat "$port"
    else
        log_error "No suitable serial terminal found. Install screen or minicom."
        exit 1
    fi
}

monitor_ping() {
    local ip="$1"
    local interval="$2"
    
    if [ -z "$ip" ]; then
        log_error "ESP32 IP address required for ping monitoring. Use -i option."
        exit 1
    fi
    
    log_info "Pinging ESP32 at $ip every ${interval} seconds"
    log_info "Press Ctrl+C to stop monitoring"
    echo ""
    
    local success_count=0
    local failure_count=0
    local start_time=$(date +%s)
    
    while true; do
        if ping -c 1 -W 2 "$ip" &> /dev/null; then
            success_count=$((success_count + 1))
            uptime=$(($(date +%s) - start_time))
            log_stats "Ping successful (${success_count} success, ${failure_count} failed, ${uptime}s uptime)"
        else
            failure_count=$((failure_count + 1))
            log_error "Ping failed (${success_count} success, ${failure_count} failed)"
        fi
        sleep "$interval"
    done
}

monitor_dns() {
    local ip="$1"
    local interval="$2"
    
    if [ -z "$ip" ]; then
        log_error "ESP32 IP address required for DNS monitoring. Use -i option."
        exit 1
    fi
    
    log_info "Testing DNS functionality on $ip every ${interval} seconds"
    log_info "Press Ctrl+C to stop monitoring"
    echo ""
    
    local test_count=0
    local success_count=0
    
    while true; do
        test_count=$((test_count + 1))
        log_monitor "DNS Test #${test_count}"
        
        # Test a blocked domain
        if command -v dig &> /dev/null; then
            blocked_result=$(dig @"$ip" +short doubleclick.net A 2>/dev/null | head -1)
            legit_result=$(dig @"$ip" +short google.com A 2>/dev/null | head -1)
        else
            blocked_result=$(nslookup doubleclick.net "$ip" 2>/dev/null | grep -A1 "Name:" | tail -1 | awk '{print $2}' | head -1)
            legit_result=$(nslookup google.com "$ip" 2>/dev/null | grep -A1 "Name:" | tail -1 | awk '{print $2}' | head -1)
        fi
        
        local test_passed=true
        
        if [ "$blocked_result" = "0.0.0.0" ]; then
            log_info "✓ doubleclick.net correctly blocked (0.0.0.0)"
        else
            log_error "✗ doubleclick.net not blocked ($blocked_result)"
            test_passed=false
        fi
        
        if [ -n "$legit_result" ] && [ "$legit_result" != "0.0.0.0" ]; then
            log_info "✓ google.com correctly resolved ($legit_result)"
        else
            log_error "✗ google.com resolution failed ($legit_result)"
            test_passed=false
        fi
        
        if [ "$test_passed" = true ]; then
            success_count=$((success_count + 1))
        fi
        
        log_stats "Tests: ${test_count}, Success: ${success_count}, Success rate: $(( success_count * 100 / test_count ))%"
        echo ""
        
        sleep "$interval"
    done
}

show_stats() {
    log_info "Network Statistics"
    echo ""
    
    if command -v netstat &> /dev/null; then
        log_stats "Active connections:"
        netstat -tuln | grep :53
        echo ""
    fi
    
    if command -v ss &> /dev/null; then
        log_stats "Socket statistics (port 53):"
        ss -tuln | grep :53
        echo ""
    fi
    
    if command -v arp &> /dev/null; then
        log_stats "ARP table (potential ESP32 devices):"
        arp -a | head -10
        echo ""
    fi
    
    if command -v iwconfig &> /dev/null; then
        log_stats "Wireless interface information:"
        iwconfig 2>/dev/null | grep -A5 "IEEE 802.11" || log_warn "No wireless interfaces found"
        echo ""
    fi
}

# Parse command line arguments
SERIAL_PORT=""
BAUD_RATE="115200"

while [[ $# -gt 0 ]]; do
    case $1 in
        -i|--ip)
            ESP32_IP="$2"
            shift 2
            ;;
        -p|--port)
            SERIAL_PORT="$2"
            shift 2
            ;;
        -b|--baud)
            BAUD_RATE="$2"
            shift 2
            ;;
        -t|--interval)
            PING_INTERVAL="$2"
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        logs|ping|dns|stats)
            MONITOR_MODE="$1"
            shift
            ;;
        *)
            log_error "Unknown option: $1"
            usage
            exit 1
            ;;
    esac
done

main() {
    log_info "ESP32 DNS Sink Monitor"
    log_info "====================="
    
    case "$MONITOR_MODE" in
        logs)
            monitor_logs "$SERIAL_PORT" "$BAUD_RATE"
            ;;
        ping)
            monitor_ping "$ESP32_IP" "$PING_INTERVAL"
            ;;
        dns)
            monitor_dns "$ESP32_IP" "$PING_INTERVAL"
            ;;
        stats)
            show_stats
            ;;
        *)
            log_error "Unknown monitor mode: $MONITOR_MODE"
            usage
            exit 1
            ;;
    esac
}

main "$@"