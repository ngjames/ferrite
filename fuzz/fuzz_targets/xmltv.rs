#![no_main]

use ferrite_core::{parse_xmltv_streaming, EpgChannelDef, EpgProgramme};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = parse_xmltv_streaming(
        data,
        |_c: EpgChannelDef| Ok::<(), String>(()),
        |_p: EpgProgramme| Ok::<(), String>(()),
    );
});
