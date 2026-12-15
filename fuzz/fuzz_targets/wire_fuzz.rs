#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = qfcore_session::fuzz_oracle::exercise_wire(data);
});
