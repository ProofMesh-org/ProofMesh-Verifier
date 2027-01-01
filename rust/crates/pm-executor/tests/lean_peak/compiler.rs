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

fn retry_allocation(first_mib: usize, second_mib: usize) -> (usize, bool) {
    let threads = env::var("LEAN_NUM_THREADS").unwrap();
    let args: Vec<_> = env::args().skip(1).collect();
    assert_eq!(args.last().map(String::as_str), Some("--stdin"));
    let mut counts = args.windows(2).filter(|pair| pair[0] == "-j");
    assert_eq!(counts.next().unwrap()[1], threads);
    assert!(counts.next().is_none());
    match threads.as_str() {
        "4" => (first_mib, true),
        "1" => (second_mib, false),
        _ => panic!("unexpected retry thread count: {}", threads),
    }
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

    let mode = fs::read_to_string("mode").unwrap();
    let (mib, exhausted) = match mode.as_str() {
        "retry-first" => retry_allocation(64, 32),
        "retry-second" => retry_allocation(32, 48),
        _ => (64, false),
    };
    touch(mib);
    thread::sleep(Duration::from_millis(300));
    if exhausted {
        eprintln!("failed to create thread: Resource temporarily unavailable");
        process::exit(1);
    }
    match mode.as_str() {
        "error" => {
            println!("<stdin>:1:1: error: synthetic diagnostic");
            process::exit(1);
        }
        "success" | "retry-first" | "retry-second" => {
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
