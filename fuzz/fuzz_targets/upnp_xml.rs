#![no_main]

use ferrite_core::cast::parse_upnp_device_xml;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let xml = String::from_utf8_lossy(data);
    let _ = parse_upnp_device_xml(
        "http://192.168.1.10:1400/desc.xml",
        &xml,
        Some("http://192.168.1.10:1400/dial.xml".to_string()),
    );
});
