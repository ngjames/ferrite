#![no_main]

use ferrite_media::{
    list_hls_resolutions_from_manifest, parse_hls_audio_renditions, parse_hls_manifest,
    parse_hls_subtitle_renditions,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let base = "http://192.168.1.20:8080/live/master.m3u8";
    let _ = parse_hls_manifest(base, &text);
    let _ = list_hls_resolutions_from_manifest(base, &text);
    let _ = parse_hls_audio_renditions(base, &text);
    let _ = parse_hls_subtitle_renditions(base, &text);
});
