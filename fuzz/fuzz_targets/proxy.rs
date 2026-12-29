#![no_main]

use kekkai::AllowHost;

#[path = "../cases/proxy.rs"]
mod proxy;

libfuzzer_sys::fuzz_target!(|data: &[u8]| proxy::run(data));
