// Throwaway flood client for the agent socket (results/ agent-api-flood). Not part of the product.
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant};

const SOCK: &str = "/run/zenvoy/zenvoyd.sock";
const STATUS: &[u8] = b"{\"id\":1,\"method\":\"status\"}\n";

fn classify(line: &str) -> &'static str {
    if line.contains("\"busy\"") { "busy" }
    else if line.contains("too_many_requests") { "too_many_requests" }
    else if line.contains("invalid_request") { "invalid_request" }
    else if line.contains("\"ok\":true") || line.contains("\"ok\": true") { "ok" }
    else { "other" }
}

fn read_reply(s: &mut BufReader<UnixStream>, secs: u64) -> &'static str {
    let _ = s.get_ref().set_read_timeout(Some(Duration::from_secs(secs)));
    let mut l = String::new();
    match s.read_line(&mut l) {
        Ok(0) => "closed_no_reply",
        Ok(_) => classify(&l),
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock || e.kind() == std::io::ErrorKind::TimedOut => "no_reply_timeout",
        Err(_) => "reset",
    }
}

fn tally(v: Vec<&'static str>) -> String {
    let mut m = std::collections::BTreeMap::new();
    for k in v { *m.entry(k).or_insert(0u32) += 1; }
    format!("{m:?}")
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let n: usize = a.get(2).and_then(|x| x.parse().ok()).unwrap_or(1);
    let m: u64 = a.get(3).and_then(|x| x.parse().ok()).unwrap_or(0);
    match a.get(1).map(String::as_str) {
        Some("status") => {
            let mut s = BufReader::new(UnixStream::connect(SOCK).expect("connect"));
            s.get_mut().write_all(STATUS).unwrap();
            println!("status: {}", read_reply(&mut s, 5));
        }
        // n connections at once, each sends status and is held open for m seconds.
        Some("conns") => {
            let bar = Arc::new(Barrier::new(n + 1));
            let hs: Vec<_> = (0..n).map(|_| { let bar = bar.clone(); thread::spawn(move || {
                let Ok(st) = UnixStream::connect(SOCK) else { bar.wait(); return "connect_failed" };
                let mut s = BufReader::new(st);
                let _ = s.get_mut().write_all(STATUS);
                let r = read_reply(&mut s, 5);
                bar.wait();
                thread::sleep(Duration::from_secs(m));
                r
            })}).collect();
            bar.wait();
            // While the slots are held, a further client is refused.
            let t0 = Instant::now();
            let mut p = BufReader::new(UnixStream::connect(SOCK).expect("probe connect"));
            let _ = p.get_mut().write_all(STATUS);
            println!("probe during hold: {} ({} ms)", read_reply(&mut p, 5), t0.elapsed().as_millis());
            println!("{n} connections, first reply each: {}", tally(hs.into_iter().map(|h| h.join().unwrap()).collect()));
        }
        // n requests back to back on one connection (m = blank lines mixed in per request).
        Some("rate") => {
            let mut s = BufReader::new(UnixStream::connect(SOCK).expect("connect"));
            let mut w = s.get_ref().try_clone().unwrap();
            let mut payload = Vec::new();
            for _ in 0..n { payload.extend_from_slice(STATUS); }
            let _ = w.write_all(&payload);
            let mut r = Vec::new();
            for _ in 0..n { let x = read_reply(&mut s, 5); r.push(x); if x == "closed_no_reply" || x == "reset" || x == "no_reply_timeout" { break; } }
            println!("{n} back-to-back on one connection, replies: {}", tally(r));
        }
        // c connections, each r requests back to back, all started together.
        Some("global") => {
            let r: usize = m as usize;
            let bar = Arc::new(Barrier::new(n));
            let hs: Vec<_> = (0..n).map(|_| { let bar = bar.clone(); thread::spawn(move || {
                let Ok(st) = UnixStream::connect(SOCK) else { return vec!["connect_failed"] };
                let mut s = BufReader::new(st);
                bar.wait();
                let mut payload = Vec::new();
                for _ in 0..r { payload.extend_from_slice(STATUS); }
                let _ = s.get_mut().write_all(&payload);
                let mut out = Vec::new();
                for _ in 0..r { let x = read_reply(&mut s, 5); out.push(x); if x != "ok" { break; } }
                out
            })}).collect();
            let all: Vec<&'static str> = hs.into_iter().flat_map(|h| h.join().unwrap()).collect();
            println!("{n} connections x {r} requests, replies: {}", tally(all));
        }
        // n blank lines on one connection.
        Some("blank") => {
            let mut s = BufReader::new(UnixStream::connect(SOCK).expect("connect"));
            let _ = s.get_mut().write_all(&b"\n".repeat(n));
            println!("{n} blank lines, then: {}", read_reply(&mut s, 5));
        }
        // c connections each send one line of m bytes (no JSON), all at once.
        Some("bigline") => {
            let bytes = m as usize;
            let bar = Arc::new(Barrier::new(n));
            let hs: Vec<_> = (0..n).map(|_| { let bar = bar.clone(); thread::spawn(move || {
                let Ok(st) = UnixStream::connect(SOCK) else { return "connect_failed" };
                let mut s = BufReader::new(st);
                bar.wait();
                let mut line = vec![b'a'; bytes];
                line.push(b'\n');
                let _ = s.get_mut().write_all(&line);
                read_reply(&mut s, 10)
            })}).collect();
            println!("{n} connections x one {bytes}-byte line, replies: {}", tally(hs.into_iter().map(|h| h.join().unwrap()).collect()));
        }
        // Connect, send nothing, report how long until the daemon closes (max m seconds).
        Some("idle") => {
            let mut st = UnixStream::connect(SOCK).expect("connect");
            let t0 = Instant::now();
            let _ = st.set_read_timeout(Some(Duration::from_secs(m)));
            let mut b = [0u8; 1];
            let r = st.read(&mut b);
            println!("idle connection: read={:?} after {:.1} s", r.map_err(|e| e.kind()), t0.elapsed().as_secs_f32());
        }
        // Open and drop n connections in a loop, sending nothing.
        Some("churn") => {
            let mut ok = 0u32; let mut fail = 0u32;
            let t0 = Instant::now();
            while t0.elapsed() < Duration::from_secs(m) {
                match UnixStream::connect(SOCK) { Ok(_) => ok += 1, Err(_) => fail += 1 }
            }
            println!("churn for {m} s: {ok} connects, {fail} connect errors");
        }
        _ => eprintln!("usage"),
    }
}
