#[cfg(target_os = "espidf")]
use std::net::{IpAddr, SocketAddr, UdpSocket};
#[cfg(target_os = "espidf")]
use std::str::FromStr;

#[cfg(target_os = "espidf")]
use adsorb::{is_blocked_domain, resolve_sinkhole};
#[cfg(target_os = "espidf")]
use domain::base::Message;
#[cfg(target_os = "espidf")]
use esp_idf_svc::eventloop::EspSystemEventLoop;
#[cfg(target_os = "espidf")]
use esp_idf_svc::hal::prelude::Peripherals;
#[cfg(target_os = "espidf")]
use esp_idf_svc::log::EspLogger;
#[cfg(target_os = "espidf")]
use esp_idf_svc::nvs::EspDefaultNvsPartition;
#[cfg(target_os = "espidf")]
use esp_idf_svc::wifi::*;
#[cfg(target_os = "espidf")]
use log::info;

#[cfg(target_os = "espidf")]
const SSID: &str = "";
#[cfg(target_os = "espidf")]
const PASSWORD: &str = "";

#[cfg(target_os = "espidf")]
fn connect_wifi(wifi: &mut BlockingWifi<EspWifi<'static>>) {
    let wifi_configuration: Configuration = Configuration::Client(ClientConfiguration {
        ssid: SSID.try_into().unwrap(),
        bssid: None,
        auth_method: AuthMethod::WPA2Personal,
        password: PASSWORD.try_into().unwrap(),
        channel: None,
        ..Default::default()
    });

    wifi.set_configuration(&wifi_configuration).unwrap();

    wifi.start().unwrap();
    info!("Wifi started");

    wifi.connect().unwrap();
    info!("Wifi connected");

    wifi.wait_netif_up().unwrap();
    info!("Wifi netif up");
}

#[cfg(target_os = "espidf")]
struct Request {
    addr: SocketAddr,
    id: u16,
}

#[cfg(target_os = "espidf")]
fn handle_connection() {
    let buf_sz = 1024;

    let socket = UdpSocket::bind("0.0.0.0:53");

    let socket = match socket {
        Ok(socket) => socket,
        Err(_) => todo!(),
    };

    // TODO: From config? Now hardcoded NSA backed Cloudflare
    let upstream_socket_addr = SocketAddr::new(IpAddr::from_str("1.1.1.1").unwrap(), 53);

    let mut reqs: Vec<Request> = vec![];
    info!("Handling requests");
    loop {
        let mut buf = vec![0; buf_sz];
        let (size, recv_addr) = socket.recv_from(&mut buf).unwrap();
        buf.truncate(size);

        // Parse DNS message
        let message = match Message::from_octets(buf.clone()) {
            Ok(msg) => msg,
            Err(_) => continue,
        };

        if recv_addr == upstream_socket_addr {
            if let Some((index, request)) = reqs
                .iter()
                .enumerate()
                .find(|(_, req)| req.id == message.header().id())
            {
                socket.send_to(&buf, request.addr).unwrap();
                reqs.swap_remove(index);
            }
        } else {
            // Handle client DNS request
            let should_filter = message
                .question()
                .flatten()
                .any(|q| is_blocked_domain(&q.qname().to_string()));
            if should_filter {
                let answer = resolve_sinkhole(&message);
                socket.send_to(&answer, recv_addr).unwrap();
                if let Some(question) = message.first_question().ok().flatten() {
                    println!("{} filtered domain: {}", recv_addr.ip(), question.qname());
                }
            } else {
                if let Some(question) = message.first_question().ok().flatten() {
                    println!("{} requested domain: {}", recv_addr.ip(), question.qname());
                }

                reqs.push(Request {
                    addr: recv_addr,
                    id: message.header().id(),
                });
                socket.send_to(&buf, upstream_socket_addr).unwrap();
            }
        }
    }
}

#[cfg(target_os = "espidf")]
fn main() {
    esp_idf_svc::sys::link_patches();
    EspLogger::initialize_default();

    let peripherals = Peripherals::take().unwrap();
    let sys_loop = EspSystemEventLoop::take().unwrap();
    let nvs = EspDefaultNvsPartition::take().unwrap();

    let mut wifi = BlockingWifi::wrap(
        EspWifi::new(peripherals.modem, sys_loop.clone(), Some(nvs)).unwrap(),
        sys_loop,
    )
    .unwrap();

    connect_wifi(&mut wifi);

    handle_connection();
}

#[cfg(not(target_os = "espidf"))]
fn main() {
    // Keep host builds available for unit tests and CI.
    println!("adsorb runs on ESP-IDF targets only");
}
