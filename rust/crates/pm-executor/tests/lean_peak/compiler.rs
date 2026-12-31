// Compiled as a standalone executable by the lean_peak integration test.
use std::{env, fs, process, thread, time::Duration};

fn touch(mib: usize) {
    let mut pages = vec![0_u8; mib << 20];
    for byte in pages.iter_mut().step_by(4096) {
        *byte = 1;
    }
    std::hint::black_box(&pages);
    // Release the allocation before the wait so VmRSS alone is insufficient.
}

fn main() {
    match env::args().nth(1).as_deref() {
        Some("env") => {
            touch(96);
            println!("{}", env::current_dir().unwrap().display());
            return;
        }
        Some("--version") => {
            touch(96);
            thread::sleep(Duration::from_millis(200));
            println!("Lean (version 4.36.0, test)");
            return;
        }
        _ => assert!(env::args().any(|arg| arg == "--stdin")),
    }

    touch(64);
    thread::sleep(Duration::from_millis(300));
    match fs::read_to_string("mode").unwrap().as_str() {
        "error" => {
            println!("<stdin>:1:1: error: synthetic diagnostic");
            process::exit(1);
        }
        "success" => {
            println!("'goal' depends on axioms: [propext]");
            println!("ProofMeshSelfcheckLean:4.36.0");
        }
        "hold" => thread::sleep(Duration::from_secs(8)),
        "overflow" => println!("{}", "x".repeat(100_000)),
        "exec" => {
            use std::os::unix::process::CommandExt;
            panic!("{}", process::Command::new("/bin/sleep").arg("0.3").exec());
        }
        "cancel" => {
            fs::write("ready", "").unwrap();
            thread::sleep(Duration::from_secs(8));
        }
        _ => unreachable!(),
    }
}
