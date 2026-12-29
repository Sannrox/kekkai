//! Replays every checked-in fuzz input (`fuzz/corpus/<target>/regression-*`)
//! on stable, through the same code the fuzz targets run.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use kekkai::AllowHost;

#[path = "../../../fuzz/cases/paths.rs"]
mod paths;
#[path = "../../../fuzz/cases/proxy.rs"]
mod proxy;
#[path = "../../../fuzz/cases/settings.rs"]
mod settings;

#[test]
fn saved_fuzz_inputs_replay() {
    let corpus = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/corpus");
    let mut replayed = BTreeSet::new();
    for dir in fs::read_dir(corpus).unwrap().map(Result::unwrap) {
        if !dir.file_type().unwrap().is_dir() {
            continue;
        }
        let target = dir.file_name().into_string().unwrap();
        let run = match target.as_str() {
            "paths" => paths::run,
            "proxy" => proxy::run,
            "settings" => settings::run,
            _ => panic!("fuzz target {target} has no stable replay"),
        };
        for input in fs::read_dir(dir.path()).unwrap().map(Result::unwrap) {
            // A local fuzz run also leaves unnamed inputs here.
            let name = input.file_name().into_string().unwrap();
            if name.starts_with("regression-") {
                eprintln!("replay {target}/{name}");
                run(&fs::read(input.path()).unwrap());
                replayed.insert(target.clone());
            }
        }
    }
    for target in ["proxy", "settings"] {
        assert!(replayed.contains(target), "no saved input for {target}");
    }
}
