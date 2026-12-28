#![no_main]

use ferrite_media::{FlvDemuxer, PipelineEvent};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut demuxer = FlvDemuxer::new();
    let mut events: Vec<PipelineEvent> = Vec::new();
    demuxer.push_bytes_into(data, &mut events);
});
