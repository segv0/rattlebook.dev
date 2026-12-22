//! Robustness tests: real binaries parse, and hostile inputs never panic.
use elf_parser::{parse, parse_header, Error};
use std::fs;

/// A tiny deterministic PRNG (xorshift64*), so the tests need no dependencies.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545F4914F6CDD1D)
    }
}

fn sample_binary() -> Vec<u8> {
    for p in ["/bin/ls", "/usr/bin/ls", "/bin/sh"] {
        if let Ok(d) = fs::read(p) {
            return d;
        }
    }
    panic!("no system binary found to test against");
}

/// Exercise every accessor so mutations reach all code paths.
/// Returns true if the input parsed, so tests can check that mutations reach deep code.
fn touch_everything(data: &[u8]) -> bool {
    match parse(data) {
        Ok(elf) => {
            for s in &elf.sections {
                let _ = elf.section_name(s);
                let _ = elf.section_data(s);
            }
            true
        }
        Err(_) => false,
    }
}

#[test]
fn parses_a_real_binary() {
    let data = sample_binary();
    let elf = parse(&data).expect("system binary should parse");
    assert_eq!(elf.header.machine, 0x3e, "expected x86-64");
    assert!(!elf.segments.is_empty());
    let names: Vec<Vec<u8>> = elf
        .sections
        .iter()
        .filter_map(|s| elf.section_name(s).ok().map(|n| n.to_vec()))
        .collect();
    assert!(names.iter().any(|n| n.as_slice() == b".text"), "should find .text");
}

#[test]
fn rejects_obvious_garbage() {
    assert_eq!(parse_header(&[]).unwrap_err(), Error::Truncated);
    assert_eq!(parse_header(b"MZ\x90\x00").unwrap_err(), Error::BadMagic);
    let mut h = vec![0x7f, b'E', b'L', b'F', 1, 1];
    h.resize(64, 0);
    assert_eq!(parse_header(&h).unwrap_err(), Error::Not64Bit);
}

#[test]
fn every_truncation_is_handled() {
    let data = sample_binary();
    let limit = data.len().min(16 * 1024);
    for len in 0..=limit {
        touch_everything(&data[..len]);
    }
}

#[test]
fn random_mutations_never_panic() {
    let data = sample_binary();
    let mut rng = Rng(0x9E3779B97F4A7C15);
    let iterations = 200_000;
    let mut parsed = 0usize;
    let start = std::time::Instant::now();
    for _ in 0..iterations {
        let mut m = data.clone();
        let flips = 1 + (rng.next() % 8) as usize;
        for _ in 0..flips {
            // Bias toward the headers, where the interesting fields live.
            let span = if rng.next() % 4 == 0 { m.len() } else { m.len().min(4096) };
            let pos = (rng.next() as usize) % span;
            m[pos] = rng.next() as u8;
        }
        // Occasionally plant extreme values in offset and count fields.
        if rng.next() % 3 == 0 {
            let field = [32usize, 40, 56, 60, 62][(rng.next() % 5) as usize];
            for k in 0..8 {
                if field + k < m.len() {
                    m[field + k] = 0xff;
                }
            }
        }
        if touch_everything(&m) {
            parsed += 1;
        }
    }
    println!(
        "{iterations} mutated inputs in {:?}; {parsed} still parsed and went through every accessor",
        start.elapsed()
    );
    // Mutations must not all be rejected at the magic check, or the test proves little.
    assert!(parsed > iterations / 10, "too few mutated inputs reached deep code: {parsed}");
}
