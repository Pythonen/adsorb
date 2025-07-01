use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::str::FromStr;
use std::time::{Duration, Instant};

use domain::base::iana::{Class, Rcode};
use domain::base::{Message, MessageBuilder, Record, ToName, Ttl};
use domain::rdata::A;
use esp_idf_svc::eventloop::EspSystemEventLoop;
use esp_idf_svc::hal::prelude::Peripherals;
use esp_idf_svc::log::EspLogger;
use esp_idf_svc::nvs::EspDefaultNvsPartition;
use esp_idf_svc::wifi::*;
use log::{info, warn, error, debug};

#[cfg(test)]
mod tests;

// Configuration constants - should be moved to a config file in production
const SSID: &str = env!("WIFI_SSID");
const PASSWORD: &str = env!("WIFI_PASSWORD");
const DNS_PORT: u16 = 53;
const BUFFER_SIZE: usize = 1024;
const MAX_PENDING_REQUESTS: usize = 1000;
const REQUEST_TIMEOUT_SECS: u64 = 30;
const DEFAULT_TTL_SECS: u32 = 300; // 5 minutes
const STATS_REPORT_INTERVAL_SECS: u64 = 300; // 5 minutes

// Multiple upstream DNS servers for redundancy
const UPSTREAM_DNS_SERVERS: &[&str] = &[
    "1.1.1.1",     // Cloudflare
    "8.8.8.8",     // Google
    "9.9.9.9",     // Quad9
];

#[derive(Debug, Default)]
struct ProxyStats {
    total_requests: u64,
    blocked_requests: u64,
    forwarded_requests: u64,
    failed_requests: u64,
    start_time: Option<Instant>,
}

impl ProxyStats {
    fn new() -> Self {
        Self {
            start_time: Some(Instant::now()),
            ..Default::default()
        }
    }

    fn record_blocked(&mut self) {
        self.total_requests += 1;
        self.blocked_requests += 1;
    }

    fn record_forwarded(&mut self) {
        self.total_requests += 1;
        self.forwarded_requests += 1;
    }

    fn record_failed(&mut self) {
        self.total_requests += 1;
        self.failed_requests += 1;
    }

    fn report(&self) {
        let uptime = self.start_time
            .map(|start| start.elapsed().as_secs())
            .unwrap_or(0);
        
        let block_rate = if self.total_requests > 0 {
            (self.blocked_requests as f32 / self.total_requests as f32) * 100.0
        } else {
            0.0
        };

        info!("=== DNS Proxy Statistics ===");
        info!("Uptime: {} seconds", uptime);
        info!("Total requests: {}", self.total_requests);
        info!("Blocked requests: {} ({:.1}%)", self.blocked_requests, block_rate);
        info!("Forwarded requests: {}", self.forwarded_requests);
        info!("Failed requests: {}", self.failed_requests);
        info!("============================");
    }
}

fn connect_wifi(wifi: &mut BlockingWifi<EspWifi<'static>>) -> Result<(), Box<dyn std::error::Error>> {
    if SSID.is_empty() || PASSWORD.is_empty() {
        return Err("WiFi credentials not set. Please set WIFI_SSID and WIFI_PASSWORD environment variables.".into());
    }

    let wifi_configuration: Configuration = Configuration::Client(ClientConfiguration {
        ssid: SSID.try_into()?,
        bssid: None,
        auth_method: AuthMethod::WPA2Personal,
        password: PASSWORD.try_into()?,
        channel: None,
        ..Default::default()
    });

    wifi.set_configuration(&wifi_configuration)?;
    wifi.start()?;
    info!("WiFi started");

    wifi.connect()?;
    info!("WiFi connected");

    wifi.wait_netif_up()?;
    info!("WiFi network interface is up");
    
    Ok(())
}

// Enhanced blocked domains list - TODO: Load from external source or config
static BLOCKED_DOMAINS: &[&str] = &[
    "doubleclick.net",
    "googlesyndication.com",
    "ad.doubleclick.net",
    "pagead2.googlesyndication.com",
    "googletagmanager.com",
    "google-analytics.com",
    "facebook.com",
    "fbcdn.net",
    "amazon-adsystem.com",
    "adsystem.amazon.com",
    "scorecardresearch.com",
    "outbrain.com",
    "taboola.com",
    // Additional common ad/tracking domains
    "googleadservices.com",
    "googletag.com",
    "adsystem.amazon.com",
    "amazon-adsystem.com",
    "adsystem.amazon.co.uk",
    "amazon-adsystem.com.au",
    "criteo.com",
    "outbrain.com",
    "taboola.com",
    "hotjar.com",
    "mouseflow.com",
    "crazyegg.com",
    "quantserve.com",
    "addthis.com",
    "sharethis.com",
];

struct SinkholeHandler;

impl SinkholeHandler {
    fn check_domain(domain: &str) -> bool {
        let domain_lower = domain.to_lowercase();
        
        // Direct match
        if BLOCKED_DOMAINS.contains(&domain_lower.as_str()) {
            return true;
        }
        
        // Check if any blocked domain is a suffix of the queried domain
        BLOCKED_DOMAINS.iter().any(|&blocked| {
            domain_lower.ends_with(&format!(".{}", blocked)) || domain_lower == blocked
        })
    }

    fn create_sinkhole_response(msg: &Message<Vec<u8>>) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let mut builder = MessageBuilder::new_vec()
            .start_answer(msg, Rcode::NOERROR)?;

        // Process all questions in the DNS message
        for question_result in msg.question() {
            let question = question_result?;
            let domain_name = question.qname().to_name::<Vec<_>>();
            
            // Return 0.0.0.0 for blocked domains (sinkhole)
            let record = Record::new(
                domain_name,
                Class::IN,
                Ttl::from_secs(DEFAULT_TTL_SECS),
                A::from_octets(0, 0, 0, 0),
            );
            builder.push(record)?;
        }
        
        Ok(builder.finish())
    }

    fn create_error_response(msg: &Message<Vec<u8>>, rcode: Rcode) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let builder = MessageBuilder::new_vec()
            .start_answer(msg, rcode)?;
        Ok(builder.finish())
    }
}

#[derive(Debug)]
struct PendingRequest {
    client_addr: SocketAddr,
    id: u16,
    timestamp: Instant,
}

struct DnsProxy {
    socket: UdpSocket,
    upstream_servers: Vec<SocketAddr>,
    current_upstream: usize,
    pending_requests: HashMap<u16, PendingRequest>,
    stats: ProxyStats,
}

impl DnsProxy {
    fn new() -> Result<Self, Box<dyn std::error::Error>> {
        let socket = UdpSocket::bind(format!("0.0.0.0:{}", DNS_PORT))?;
        socket.set_read_timeout(Some(Duration::from_millis(100)))?;
        
        let upstream_servers: Result<Vec<_>, _> = UPSTREAM_DNS_SERVERS
            .iter()
            .map(|&addr_str| {
                let ip = IpAddr::from_str(addr_str)?;
                Ok(SocketAddr::new(ip, DNS_PORT))
            })
            .collect();
        
        let upstream_servers = upstream_servers?;
        
        if upstream_servers.is_empty() {
            return Err("No valid upstream DNS servers configured".into());
        }
        
        info!("DNS proxy listening on port {}", DNS_PORT);
        info!("Upstream DNS servers: {:?}", upstream_servers);
        info!("Blocking {} domain patterns", BLOCKED_DOMAINS.len());
        
        Ok(DnsProxy {
            socket,
            upstream_servers,
            current_upstream: 0,
            pending_requests: HashMap::new(),
            stats: ProxyStats::new(),
        })
    }

    fn cleanup_expired_requests(&mut self) {
        let timeout = Duration::from_secs(REQUEST_TIMEOUT_SECS);
        let now = Instant::now();
        
        let expired_count = self.pending_requests.len();
        self.pending_requests.retain(|_, req| {
            now.duration_since(req.timestamp) < timeout
        });
        
        let current_count = self.pending_requests.len();
        if expired_count > current_count {
            debug!("Cleaned up {} expired requests", expired_count - current_count);
        }
    }

    fn get_next_upstream(&mut self) -> SocketAddr {
        let addr = self.upstream_servers[self.current_upstream];
        self.current_upstream = (self.current_upstream + 1) % self.upstream_servers.len();
        addr
    }

    fn handle_client_request(&mut self, buffer: &[u8], client_addr: SocketAddr) -> Result<(), Box<dyn std::error::Error>> {
        let message = Message::from_octets(buffer.to_vec())?;
        
        // Check if any question contains a blocked domain
        let mut has_blocked_domain = false;
        let mut domain_names = Vec::new();
        
        for question_result in message.question() {
            let question = question_result?;
            let domain = question.qname().to_string();
            domain_names.push(domain.clone());
            
            if SinkholeHandler::check_domain(&domain) {
                has_blocked_domain = true;
                break;
            }
        }

        if has_blocked_domain {
            // Send sinkhole response
            match SinkholeHandler::create_sinkhole_response(&message) {
                Ok(response) => {
                    self.socket.send_to(&response, client_addr)?;
                    self.stats.record_blocked();
                    info!("Blocked request from {}: {:?}", client_addr.ip(), domain_names);
                }
                Err(e) => {
                    error!("Failed to create sinkhole response: {}", e);
                    let error_response = SinkholeHandler::create_error_response(&message, Rcode::SERVFAIL)?;
                    self.socket.send_to(&error_response, client_addr)?;
                    self.stats.record_failed();
                }
            }
        } else {
            // Forward to upstream DNS
            debug!("Forwarding request from {}: {:?}", client_addr.ip(), domain_names);
            
            // Clean up old requests if we're approaching the limit
            if self.pending_requests.len() >= MAX_PENDING_REQUESTS {
                self.cleanup_expired_requests();
                
                // If still too many, reject the request
                if self.pending_requests.len() >= MAX_PENDING_REQUESTS {
                    warn!("Too many pending requests, rejecting request from {}", client_addr);
                    let error_response = SinkholeHandler::create_error_response(&message, Rcode::SERVFAIL)?;
                    self.socket.send_to(&error_response, client_addr)?;
                    self.stats.record_failed();
                    return Ok(());
                }
            }
            
            let upstream_addr = self.get_next_upstream();
            let request_id = message.header().id();
            
            // Store the pending request
            self.pending_requests.insert(request_id, PendingRequest {
                client_addr,
                id: request_id,
                timestamp: Instant::now(),
            });
            
            self.socket.send_to(buffer, upstream_addr)?;
            self.stats.record_forwarded();
        }
        
        Ok(())
    }

    fn handle_upstream_response(&mut self, buffer: &[u8], upstream_addr: SocketAddr) -> Result<(), Box<dyn std::error::Error>> {
        if !self.upstream_servers.contains(&upstream_addr) {
            debug!("Received packet from unknown upstream: {}", upstream_addr);
            return Ok(());
        }
        
        let message = Message::from_octets(buffer.to_vec())?;
        let response_id = message.header().id();
        
        if let Some(pending_request) = self.pending_requests.remove(&response_id) {
            self.socket.send_to(buffer, pending_request.client_addr)?;
            debug!("Forwarded response to {}", pending_request.client_addr);
        } else {
            debug!("Received response for unknown request ID: {}", response_id);
        }
        
        Ok(())
    }

    fn run(&mut self) -> Result<(), Box<dyn std::error::Error>> {
        info!("DNS sink proxy started successfully");
        let mut last_cleanup = Instant::now();
        let mut last_stats_report = Instant::now();
        
        loop {
            let mut buffer = vec![0u8; BUFFER_SIZE];
            
            match self.socket.recv_from(&mut buffer) {
                Ok((size, sender_addr)) => {
                    if size > BUFFER_SIZE {
                        warn!("Received oversized packet from {}, truncating", sender_addr);
                    }
                    buffer.truncate(size);
                    
                    // Determine if this is from an upstream server or a client
                    if self.upstream_servers.contains(&sender_addr) {
                        if let Err(e) = self.handle_upstream_response(&buffer, sender_addr) {
                            error!("Error handling upstream response from {}: {}", sender_addr, e);
                        }
                    } else {
                        if let Err(e) = self.handle_client_request(&buffer, sender_addr) {
                            error!("Error handling client request from {}: {}", sender_addr, e);
                        }
                    }
                }
                Err(e) => {
                    // Handle timeout or other errors
                    match e.kind() {
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut => {
                            // This is expected due to our read timeout
                        }
                        _ => {
                            error!("Socket error: {}", e);
                        }
                    }
                }
            }
            
            // Periodic cleanup
            if last_cleanup.elapsed() > Duration::from_secs(60) {
                self.cleanup_expired_requests();
                last_cleanup = Instant::now();
            }

            // Periodic stats reporting
            if last_stats_report.elapsed() > Duration::from_secs(STATS_REPORT_INTERVAL_SECS) {
                self.stats.report();
                last_stats_report = Instant::now();
            }
        }
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    esp_idf_svc::sys::link_patches();
    EspLogger::initialize_default();

    info!("Starting DNS Sink for ESP32");

    let peripherals = Peripherals::take()
        .ok_or("Failed to take peripherals")?;
    let sys_loop = EspSystemEventLoop::take()
        .ok_or("Failed to take system event loop")?;
    let nvs = EspDefaultNvsPartition::take()
        .ok_or("Failed to take NVS partition")?;

    let mut wifi = BlockingWifi::wrap(
        EspWifi::new(peripherals.modem, sys_loop.clone(), Some(nvs))?,
        sys_loop,
    )?;

    // Connect to WiFi with error handling
    connect_wifi(&mut wifi)?;

    // Create and run the DNS proxy
    let mut dns_proxy = DnsProxy::new()?;
    dns_proxy.run()?;

    Ok(())
}
