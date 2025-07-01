#!/bin/bash

# ESP32 DNS Sink Build Script

set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

# Default values
WIFI_SSID="${WIFI_SSID:-}"
WIFI_PASSWORD="${WIFI_PASSWORD:-}"
TARGET="${TARGET:-xtensa-esp32-espidf}"
FLASH_MODE="${FLASH_MODE:-false}"

usage() {
    echo "Usage: $0 [OPTIONS]"
    echo "Options:"
    echo "  -s, --ssid SSID           WiFi SSID (can also use WIFI_SSID env var)"
    echo "  -p, --password PASSWORD   WiFi password (can also use WIFI_PASSWORD env var)"
    echo "  -f, --flash              Flash the firmware after building"
    echo "  -t, --target TARGET      Build target (default: xtensa-esp32-espidf)"
    echo "  -h, --help               Show this help message"
    echo ""
    echo "Environment variables:"
    echo "  WIFI_SSID                WiFi network SSID"
    echo "  WIFI_PASSWORD            WiFi network password"
    echo ""
    echo "Examples:"
    echo "  $0 -s \"MyWiFi\" -p \"MyPassword\" -f"
    echo "  WIFI_SSID=\"MyWiFi\" WIFI_PASSWORD=\"MyPassword\" $0 --flash"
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

check_prerequisites() {
    log_info "Checking prerequisites..."
    
    # Check if cargo is installed
    if ! command -v cargo &> /dev/null; then
        log_error "cargo not found. Please install Rust."
        exit 1
    fi
    
    # Check if the ESP32 target is installed
    if ! rustup target list --installed | grep -q "$TARGET"; then
        log_warn "Target $TARGET not installed. Installing..."
        rustup target add "$TARGET"
    fi
    
    # Check if required tools are available
    if [ "$FLASH_MODE" = "true" ]; then
        if ! command -v espflash &> /dev/null && ! command -v cargo-espflash &> /dev/null; then
            log_warn "espflash not found. Installing cargo-espflash..."
            cargo install cargo-espflash
        fi
    fi
}

validate_wifi_credentials() {
    if [ -z "$WIFI_SSID" ]; then
        log_error "WiFi SSID not provided. Use -s option or WIFI_SSID environment variable."
        exit 1
    fi
    
    if [ -z "$WIFI_PASSWORD" ]; then
        log_error "WiFi password not provided. Use -p option or WIFI_PASSWORD environment variable."
        exit 1
    fi
    
    log_info "Using WiFi SSID: $WIFI_SSID"
}

build_firmware() {
    log_info "Building firmware for $TARGET..."
    
    export WIFI_SSID
    export WIFI_PASSWORD
    
    # Build the project
    cargo build --release --target "$TARGET"
    
    if [ $? -eq 0 ]; then
        log_info "Build completed successfully!"
    else
        log_error "Build failed!"
        exit 1
    fi
}

flash_firmware() {
    log_info "Flashing firmware to ESP32..."
    
    # Try cargo-espflash first, then espflash
    if command -v cargo-espflash &> /dev/null; then
        cargo espflash flash --release --monitor
    elif command -v espflash &> /dev/null; then
        espflash flash target/"$TARGET"/release/adsorb --monitor
    else
        log_error "No flashing tool found. Install cargo-espflash or espflash."
        exit 1
    fi
}

# Parse command line arguments
while [[ $# -gt 0 ]]; do
    case $1 in
        -s|--ssid)
            WIFI_SSID="$2"
            shift 2
            ;;
        -p|--password)
            WIFI_PASSWORD="$2"
            shift 2
            ;;
        -f|--flash)
            FLASH_MODE="true"
            shift
            ;;
        -t|--target)
            TARGET="$2"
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
    log_info "ESP32 DNS Sink Build Script"
    log_info "==========================="
    
    check_prerequisites
    validate_wifi_credentials
    build_firmware
    
    if [ "$FLASH_MODE" = "true" ]; then
        flash_firmware
    else
        log_info "Build complete. Use -f or --flash to flash the firmware."
        log_info "Binary location: target/$TARGET/release/adsorb"
    fi
    
    log_info "Done!"
}

main "$@"