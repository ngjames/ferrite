#![no_main]

use ferrite_media::{DemuxPacket, MpegTsDemuxer};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut demuxer = MpegTsDemuxer::new();
    let mut packets: Vec<DemuxPacket> = Vec::new();
    demuxer.push_bytes_into(data, &mut packets);
    demuxer.flush_into(&mut packets);
});
