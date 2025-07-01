# ESP32 DNS Sink (Adsorb)

A robust DNS proxy and ad-blocker for ESP32 that filters unwanted domains by returning sinkhole responses (0.0.0.0). This project provides a complete solution for network-level ad blocking using an ESP32 microcontroller.

## 🎯 Features

- **DNS Proxy**: Forwards legitimate DNS requests to upstream DNS servers with automatic failover
- **Ad/Tracker Blocking**: Blocks requests to known advertising and tracking domains (25+ patterns included)
- **Multiple Upstream Servers**: Supports multiple upstream DNS servers with round-robin load balancing
- **Request Management**: Handles concurrent DNS requests with timeout and cleanup mechanisms
- **Error Handling**: Comprehensive error handling with graceful degradation
- **Statistics Tracking**: Real-time statistics on blocked vs forwarded requests
- **Logging**: Detailed logging for monitoring and debugging
- **Robust WiFi**: Automatic WiFi connection with proper error handling
- **Memory Safety**: Protected against memory exhaustion and resource leaks

## 🚀 Quick Start

### Prerequisites

1. **ESP32 Development Environment**:
   - Install [ESP-IDF](https://docs.espressif.com/projects/esp-idf/en/latest/esp32/get-started/)
   - Install [Rust for ESP32](https://esp-rs.github.io/book/installation/index.html)

2. **Hardware**:
   - ESP32 development board
   - USB cable for programming and power
   - WiFi network access

### Configuration

1. **Set WiFi Credentials**:
   ```bash
   export WIFI_SSID="YourWiFiName"
   export WIFI_PASSWORD="YourWiFiPassword"
   ```

2. **Alternative: Use Configuration File**:
   ```bash
   cp config.example.env .env
   # Edit .env with your WiFi credentials
   ```

### Building and Flashing

#### Using the Build Script (Recommended)
```bash
# Build and flash in one command
./build.sh -s "YourWiFi" -p "YourPassword" --flash

# Or using environment variables
export WIFI_SSID="YourWiFi"
export WIFI_PASSWORD="YourPassword"
./build.sh --flash
```

#### Manual Build
```bash
# Set credentials
export WIFI_SSID="YourWiFi"
export WIFI_PASSWORD="YourPassword"

# Build
cargo build --release --target xtensa-esp32-espidf

# Flash (requires espflash)
cargo espflash flash --release --monitor
```

## 📊 Monitoring and Testing

### Real-time Monitoring
```bash
# Monitor ESP32 logs
./monitor.sh logs

# Monitor specific serial port
./monitor.sh -p /dev/ttyUSB0 logs

# Ping monitoring
./monitor.sh -i 192.168.1.100 ping

# DNS functionality testing
./monitor.sh -i 192.168.1.100 dns
```

### Testing DNS Functionality
```bash
# Test DNS blocking (localhost)
./test_dns.sh

# Test remote ESP32
./test_dns.sh -s 192.168.1.100

# Test with custom port
./test_dns.sh -s 192.168.1.100 -p 5353
```

## 🔧 Configuration

### Blocked Domains

The application includes an extensive list of blocked domains:
- **Advertising**: doubleclick.net, googlesyndication.com, googleadservices.com
- **Analytics**: google-analytics.com, googletagmanager.com, hotjar.com
- **Social Tracking**: facebook.com, fbcdn.net
- **Commerce Ads**: amazon-adsystem.com, criteo.com
- **Content Networks**: outbrain.com, taboola.com

### Upstream DNS Servers

**Default Configuration**:
- Primary: Cloudflare (1.1.1.1)
- Secondary: Google (8.8.8.8)
- Tertiary: Quad9 (9.9.9.9)

### Performance Tuning

**Key Configuration Constants** (in `src/main.rs`):
```rust
const MAX_PENDING_REQUESTS: usize = 1000;      // Max concurrent requests
const REQUEST_TIMEOUT_SECS: u64 = 30;          // Request timeout
const DEFAULT_TTL_SECS: u32 = 300;             // DNS response TTL
const STATS_REPORT_INTERVAL_SECS: u64 = 300;   // Statistics reporting
```

## 📈 Architecture

### DNS Proxy Flow
```
Client Request → ESP32 DNS Proxy → Domain Check
                      ↓
              ┌─ If blocked: Return 0.0.0.0
              └─ If allowed: Forward to upstream DNS
                      ↓
              Upstream Response → Forward to client
```

### Key Components

#### **SinkholeHandler**
- Domain blocking logic with pattern matching
- DNS response generation for blocked domains
- Error response creation for malformed requests

#### **DnsProxy**
- Main proxy loop with concurrent request handling
- Upstream server management with failover
- Request timeout and cleanup mechanisms
- Statistics collection and reporting

#### **ProxyStats**
- Real-time performance metrics
- Request classification (blocked/forwarded/failed)
- Uptime tracking and success rates

#### **PendingRequest**
- Request state management
- Client address mapping
- Timestamp tracking for timeouts

## 🛡️ Security Features

### Input Validation
- **DNS Message Parsing**: All incoming DNS messages are validated
- **Buffer Overflow Protection**: Fixed buffer sizes with bounds checking
- **Malformed Request Handling**: Proper error responses for invalid queries

### Resource Protection
- **Request Limiting**: Maximum concurrent request limits
- **Memory Management**: Automatic cleanup of expired requests
- **Timeout Handling**: Protection against hanging requests

### Network Security
- **Upstream Verification**: Only accepts responses from configured servers
- **Source Validation**: Distinguishes between client and upstream traffic
- **Error Isolation**: Errors don't affect other requests

## 🔍 Monitoring and Diagnostics

### Log Levels

- **INFO**: General operation, blocked domains, statistics
- **DEBUG**: Request forwarding details, response handling
- **WARN**: Performance issues, rejected requests
- **ERROR**: Critical errors, connection failures

### Performance Metrics

The system automatically reports:
- Total requests processed
- Blocked vs forwarded request ratios
- Failed request counts
- System uptime
- Memory usage patterns

### Network Usage

To use the ESP32 as your DNS server:

1. **Router Configuration**: Set the ESP32's IP as the primary DNS server
2. **Device Configuration**: Manually configure DNS on individual devices
3. **DHCP Override**: Modify router DHCP to serve ESP32 IP as DNS

## 🐛 Troubleshooting

### Common Issues

#### **WiFi Connection Problems**
```bash
# Check credentials are set
echo $WIFI_SSID $WIFI_PASSWORD

# Monitor connection logs
./monitor.sh logs
```

#### **DNS Resolution Issues**
```bash
# Test DNS functionality
./test_dns.sh -s <ESP32_IP>

# Check if ESP32 is reachable
ping <ESP32_IP>

# Verify port 53 is accessible
nmap -p 53 <ESP32_IP>
```

#### **High Memory Usage**
- Monitor logs for cleanup messages
- Check for excessive request rates
- Verify upstream server connectivity

#### **Slow DNS Responses**
- Test upstream server connectivity
- Check WiFi signal strength
- Monitor request queue sizes

### Debug Mode

For detailed debugging, modify the log level in your environment:
```bash
export RUST_LOG=debug
```

## 📁 Project Structure

```
adsorb/
├── src/
│   ├── main.rs              # Main application logic
│   └── tests.rs             # Unit tests
├── build.sh                 # Build and flash script
├── monitor.sh               # Device monitoring script  
├── test_dns.sh              # DNS functionality tests
├── config.example.env       # Configuration template
├── Cargo.toml              # Rust dependencies
├── sdkconfig.defaults      # ESP-IDF configuration
└── README.md               # This file
```

## 🤝 Contributing

1. **Domain Lists**: Add new blocked domains to `BLOCKED_DOMAINS` array
2. **Features**: Implement new functionality with proper error handling
3. **Testing**: Add unit tests for new components
4. **Documentation**: Update README for new features

## 📄 License

This project is open source. See the license file for details.

## 🙏 Acknowledgments

- **ESP-RS Team**: For excellent Rust ESP32 support
- **Domain DNS Library**: For robust DNS message handling
- **ESP-IDF**: For comprehensive ESP32 framework
- **Community**: For domain blocklist contributions
