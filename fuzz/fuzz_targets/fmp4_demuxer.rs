#![no_main]

use ferrite_media::{looks_like_fmp4, Fmp4Demuxer, PipelineEvent};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = looks_like_fmp4(data);
    let mut demuxer = Fmp4Demuxer::new();
    let mut events: Vec<PipelineEvent> = Vec::new();
    demuxer.push_bytes_into(data, &mut events);
    if data.len() > 16 {
        // Re-feed the tail to exercise mid-box resume logic.
        demuxer.push_bytes_into(&data[data.len() / 2..], &mut events);
    }
});
