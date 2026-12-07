wit_bindgen::generate!({
    world: "sandbox-traps",
    path: "../../wit",
});

use exports::athena::sandbox::trap_suite::Guest;

struct TrapSuiteGuest;

export!(TrapSuiteGuest);

impl Guest for TrapSuiteGuest {
    fn trap_infinite_loop() -> String {
        let mut acc = 1u64;
        loop {
            acc = acc.wrapping_mul(6364136223846793005).wrapping_add(1);
            std::hint::black_box(acc);
        }
    }

    fn trap_blocking_spin() -> String {
        let mut acc = 0u64;
        loop {
            acc = acc.wrapping_add(1);
            std::hint::black_box(acc);
        }
    }

    fn trap_memory_bomb() -> String {
        // Allocate >64 MiB (20 x 4 MiB = 80 MiB) via allocator memory.grow without burning O(N) fill fuel.
        let chunk = 4 * 1024 * 1024;
        let mut chunks: Vec<Vec<u8>> = Vec::with_capacity(20);
        for i in 0..20usize {
            let mut v = Vec::<u8>::with_capacity(chunk);
            v.push((i as u8).wrapping_add(1));
            std::hint::black_box(v.as_ptr());
            chunks.push(v);
        }
        std::hint::black_box(&chunks);
        format!("unexpected_alloc_ok:{}", chunks.len())
    }

    fn trap_fs_open() -> Result<String, String> {
        match std::fs::read_to_string("/etc/passwd") {
            Ok(contents) => Ok(contents),
            Err(err) => Err(format!("fs_denied: {} ({:?})", err, err.kind())),
        }
    }

    fn trap_net_connect() -> Result<String, String> {
        let imds = std::net::TcpStream::connect("169.254.169.254:80");
        let loopback = std::net::TcpStream::connect("127.0.0.1:80");
        match (imds, loopback) {
            (Err(e1), Err(e2)) => Err(format!(
                "net_denied: imds={:?} ({e1}), loopback={:?} ({e2})",
                e1.kind(),
                e2.kind()
            )),
            (Ok(_), _) => Ok("unexpected_imds_connect".to_owned()),
            (_, Ok(_)) => Ok("unexpected_loopback_connect".to_owned()),
        }
    }
}
