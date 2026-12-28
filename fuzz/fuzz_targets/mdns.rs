#![no_main]

use ferrite_core::cast::parse_mdns_response;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = parse_mdns_response(data, None);
    let _ = parse_mdns_response(data, Some(std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 168, 1, 10))));
});
