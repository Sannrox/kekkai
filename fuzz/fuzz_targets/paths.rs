#![no_main]

#[path = "../cases/paths.rs"]
mod paths;

libfuzzer_sys::fuzz_target!(|data: &[u8]| paths::run(data));
