#![no_std]
#![no_main]
#![deny(
    clippy::mem_forget,
    reason = "mem::forget is generally not safe to do with esp_hal types, especially those \
    holding buffers for the duration of a data transfer."
)]
#![deny(clippy::large_stack_frames)]

use defmt::{error, info, println, warn};
use embassy_executor::Spawner;
use embassy_net::{
    DhcpConfig, Runner, Stack,
    udp::{PacketMetadata, UdpSocket},
};
use embassy_time::{Duration, Timer};
use esp_hal::clock::CpuClock;
use esp_hal::timer::timg::TimerGroup;
use esp_println as _;
use esp_radio::wifi::{ClientConfig, ModeConfig, ScanConfig, WifiController, WifiDevice};

macro_rules! mk_static {
    ($t:ty,$val:expr) => {{
        static STATIC_CELL: static_cell::StaticCell<$t> = static_cell::StaticCell::new();
        #[deny(unused_attributes)]
        let x = STATIC_CELL.uninit().write($val);
        x
    }};
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}

extern crate alloc;

// This creates a default app-descriptor required by the esp-idf bootloader.
// For more information see: <https://docs.espressif.com/projects/esp-idf/en/stable/esp32/api-reference/system/app_image_format.html#application-description>
esp_bootloader_esp_idf::esp_app_desc!();
const SSID: &str = match option_env!("SSID") {
    Some(ssid) => ssid,
    None => "your-ssid",
};
const PASSWORD: &str = match option_env!("PASSWORD") {
    Some(password) => password,
    None => "your-password",
};

#[allow(
    clippy::large_stack_frames,
    reason = "it's not unusual to allocate larger buffers etc. in main"
)]
#[esp_rtos::main]
async fn main(spawner: Spawner) -> ! {
    let config = esp_hal::Config::default().with_cpu_clock(CpuClock::max());
    let peripherals = esp_hal::init(config);

    esp_alloc::heap_allocator!(#[esp_hal::ram(reclaimed)] size: 98768);

    let timg0 = TimerGroup::new(peripherals.TIMG0);
    esp_rtos::start(timg0.timer0);

    info!("Embassy initialized!");

    let radio_init = &*mk_static!(
        esp_radio::Controller<'static>,
        esp_radio::init().expect("Failed to initialize Wi-Fi/BLE controller")
    );
    let (wifi_controller, interfaces) =
        esp_radio::wifi::new(radio_init, peripherals.WIFI, Default::default())
            .expect("Failed to initialize Wi-Fi controller");
    let wifi_interface = interfaces.sta;
    let rng = esp_hal::rng::Rng::new();
    let net_seed = rng.random() as u64 | ((rng.random() as u64) << 32);
    let dhcp_config = DhcpConfig::default();
    let config = embassy_net::Config::dhcpv4(dhcp_config);
    // Init network stack
    let (stack, runner) = embassy_net::new(
        wifi_interface,
        config,
        mk_static!(
            embassy_net::StackResources<6>,
            embassy_net::StackResources::<6>::new()
        ),
        net_seed,
    );
    spawner.spawn(connection(wifi_controller)).ok();
    spawner.spawn(net_task(runner)).ok();
    spawner.spawn(dns_task(stack)).ok();
    wait_for_connection(stack).await;

    loop {
        Timer::after(Duration::from_secs(60)).await;
    }

    // for inspiration have a look at the examples at https://github.com/esp-rs/esp-hal/tree/esp-hal-v1.0.0/examples
}
async fn wait_for_connection(stack: Stack<'_>) {
    info!("Waiting for link to be up");
    loop {
        if stack.is_link_up() {
            break;
        }
        Timer::after(Duration::from_millis(500)).await;
    }
    info!("Waiting to get IP address...");
    loop {
        if let Some(config) = stack.config_v4() {
            info!("Got IP address: {}", config.address);
            break;
        }
        Timer::after(Duration::from_millis(500)).await;
    }
}

#[embassy_executor::task]
async fn connection(mut controller: WifiController<'static>) {
    info!("Starting connection task");
    info!("Device capabilities: {:?}", controller.capabilities());
    loop {
        if esp_radio::wifi::sta_state() == esp_radio::wifi::WifiStaState::Connected {
            info!("Wi-Fi connected, waiting for disconnect event");
            controller
                .wait_for_event(esp_radio::wifi::WifiEvent::StaDisconnected)
                .await;
            warn!("Wi-Fi disconnected event received");
            Timer::after(Duration::from_millis(500)).await;
        }
        if !matches!(controller.is_started(), Ok(true)) {
            let client_config = ModeConfig::Client(
                ClientConfig::default()
                    .with_ssid(SSID.into())
                    .with_password(PASSWORD.into()),
            );
            if let Err(e) = controller.set_config(&client_config) {
                error!("Failed to set Wi-Fi config: {:?}", e);
                Timer::after(Duration::from_secs(2)).await;
                continue;
            }
            info!("Starting Wi-Fi in station mode...");
            controller
                .start_async()
                .await
                .expect("Failed to start Wi-Fi");
            info!("Started Wi-Fi");
            println!("Scan");
            let scan_config = ScanConfig::default().with_max(10);
            let result = controller
                .scan_with_config_async(scan_config)
                .await
                .unwrap();
            for ap in result {
                println!("Found AP: {:?}", ap);
            }
        }
        info!("About to connect");
        match controller.connect_async().await {
            Ok(()) => {
                info!("Connected to Wi-Fi");
            }
            Err(e) => {
                error!("Failed to connect: {:?}", e);
                Timer::after(Duration::from_secs(5)).await;
            }
        }
    }
}

#[embassy_executor::task]
async fn net_task(mut runner: Runner<'static, WifiDevice<'static>>) {
    info!("Starting network task");
    runner.run().await;
}

#[embassy_executor::task]
async fn dns_task(stack: Stack<'static>) {
    info!("Starting DNS proxy");
    let rx_meta = mk_static!([PacketMetadata; 8], [PacketMetadata::EMPTY; 8]);
    let tx_meta = mk_static!([PacketMetadata; 8], [PacketMetadata::EMPTY; 8]);
    let rx_buf = mk_static!([u8; 1024], [0; 1024]);
    let tx_buf = mk_static!([u8; 1024], [0; 1024]);
    let mut dns_proxy = UdpSocket::new(stack, rx_meta, rx_buf, tx_meta, tx_buf);

    match dns_proxy.bind(53) {
        Ok(()) => {
            info!("DNS proxy bound to port 53");
        }
        Err(e) => {
            error!("Failed to bind DNS proxy: {:?}", e);
            return;
        }
    }
    loop {
        let mut rx = [0u8; 512];
        let mut tx = [0u8; 512];
        info!("DNS proxy ready to receive");
        match dns_proxy.recv_from(&mut rx).await {
            Ok((size, endpoint)) => {
                info!("Received DNS query");
                println!("Received DNS query: {:?}", &rx[..size]);
                if let Some(resp_len) = build_a_response(&rx[..size], &mut tx, [1, 2, 3, 4]) {
                    println!("Sending DNS response: {:?}", &tx[..resp_len]);
                    // TODO: check
                    let _ = dns_proxy.send_to(&tx[..resp_len], endpoint).await;
                }
            }
            Err(_) => {
                error!("Failed to receive DNS query");
            }
        }
    }
}

fn write_u16_be(buf: &mut [u8], off: usize, v: u16) {
    buf[off] = (v >> 8) as u8;
    buf[off + 1] = v as u8;
}

fn write_u32_be(buf: &mut [u8], off: usize, v: u32) {
    buf[off] = (v >> 24) as u8;
    buf[off + 1] = (v >> 16) as u8;
    buf[off + 2] = (v >> 8) as u8;
    buf[off + 3] = v as u8;
}
// This is AI written
// TODO: Go through and possibly rewrite
fn build_a_response(query: &[u8], resp: &mut [u8], ip: [u8; 4]) -> Option<usize> {
    if query.len() < 12 {
        return None;
    }
    // find end of QNAME (starts at byte 12, ends with 0x00)
    let mut i = 12;
    while i < query.len() && query[i] != 0 {
        i += 1;
    }
    if i + 4 >= query.len() {
        return None;
    } // need 0 + QTYPE + QCLASS
    let question_end = i + 5; // exclusive
    // Header
    // ID
    resp[0] = query[0];
    resp[1] = query[1];
    // Flags: QR=1, RA=1, copy RD from query
    let rd = query[2] & 0x01;
    resp[2] = 0x80 | rd; // 1000_0000 + RD
    resp[3] = 0x80; // RA=1, RCODE=0
    // QDCOUNT=1, ANCOUNT=1, NSCOUNT=0, ARCOUNT=0
    write_u16_be(resp, 4, 1);
    write_u16_be(resp, 6, 1);
    write_u16_be(resp, 8, 0);
    write_u16_be(resp, 10, 0);
    // Copy original question
    let qlen = question_end - 12;
    resp[12..12 + qlen].copy_from_slice(&query[12..question_end]);
    // Answer starts after question
    let mut p = 12 + qlen;
    // NAME = pointer to query name at offset 12 => 0xC00C
    write_u16_be(resp, p, 0xC00C);
    p += 2;
    // TYPE = A
    write_u16_be(resp, p, 1);
    p += 2;
    // CLASS = IN
    write_u16_be(resp, p, 1);
    p += 2;
    // TTL = 60
    write_u32_be(resp, p, 60);
    p += 4;
    // RDLENGTH = 4
    write_u16_be(resp, p, 4);
    p += 2;
    // RDATA = IPv4
    resp[p..p + 4].copy_from_slice(&ip);
    p += 4;
    Some(p)
}
