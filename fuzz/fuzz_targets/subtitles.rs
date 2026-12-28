#![no_main]

use ferrite_media::parse_subtitles_auto;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let _ = parse_subtitles_auto(&text, 0);
});
