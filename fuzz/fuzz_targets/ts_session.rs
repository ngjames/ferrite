#![no_main]

use ferrite_media::{PipelineEvent, TsMediaSession};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut session = TsMediaSession::new("http://fuzz.example/live/index.m3u8", 1500.0);
    let mut events: Vec<PipelineEvent> = Vec::new();
    session.push_chunk_into(data, &mut events);
    session.push_chunk_into(data, &mut events);
    session.flush_into(&mut events);

    let mut udp_events: Vec<PipelineEvent> = Vec::new();
    let mut udp_session = TsMediaSession::new("udp://239.0.0.1:1234", 1500.0);
    udp_session.push_udp_datagram_into(data, &mut udp_events);
    udp_session.flush_into(&mut udp_events);
});
