#![no_main]

use ferrite_media::LiveRateController;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() < 17 {
        return;
    }
    let buffered_ms = f64::from_le_bytes(data[0..8].try_into().unwrap());
    let dt_secs = f64::from_le_bytes(data[8..16].try_into().unwrap());
    let steps = (data[16] % 8) as usize + 1;

    let mut ctrl = LiveRateController::new(1500.0);
    let min_rate = ctrl.min_rate;
    let max_rate = ctrl.max_rate;
    for _ in 0..steps {
        let rate = ctrl.compute_rate(buffered_ms, dt_secs);
        assert!(rate.is_finite(), "non-finite playback rate {rate}");
        assert!(
            rate >= min_rate && rate <= max_rate,
            "rate {rate} escaped [{min_rate}, {max_rate}]"
        );
    }
});
