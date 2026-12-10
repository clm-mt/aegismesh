//! One-shot helper: reads one JSON request on stdin, writes one JSON answer on stdout.
//! No network access, no listening socket. See the library docs for the format.
use std::io::Read;

fn main() {
    let mut s = String::new();
    let out = match std::io::stdin().take(1 << 20).read_to_string(&mut s) {
        Ok(_) => keywitness_verify::verify_json(&s),
        Err(e) => format!("{{\"ok\":false,\"error\":\"stdin: {e}\"}}"),
    };
    println!("{out}");
}
