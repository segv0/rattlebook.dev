//! Robustness tests: a handmade PE parses to exactly what we wrote, and hostile inputs never panic.
//! Set PE_CORPUS to a folder of real .exe and .dll files to mutate those too.
use pe_parser::{parse, Error, Symbol, MAX_LIBRARIES};
use std::{env, fs};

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

fn put(data: &mut [u8], at: usize, bytes: &[u8]) {
    data[at..at + bytes.len()].copy_from_slice(bytes);
}

const OPTIONAL: usize = 0x40 + 4 + 20;
const TEXT_RVA: u32 = 0x1000;
const IDATA_RVA: u32 = 0x2000;
const IDATA_AT: usize = 0x400;

/// The import directory's entry in the optional header.
fn import_entry(plus: bool) -> usize {
    OPTIONAL + if plus { 112 } else { 96 } + 8
}

/// A PE with two sections, which imports ExitProcess by name from one library and #17 from another.
fn sample(plus: bool) -> Vec<u8> {
    let mut d = vec![0u8; 0x600];
    put(&mut d, 0, b"MZ");
    put(&mut d, 0x3c, &0x40u32.to_le_bytes());
    put(&mut d, 0x40, b"PE\0\0");
    let optional_size: u16 = if plus { 240 } else { 224 };
    put(&mut d, 0x44, &(if plus { 0x8664u16 } else { 0x14c }).to_le_bytes());
    put(&mut d, 0x46, &2u16.to_le_bytes());
    put(&mut d, 0x48, &0x1234_5678u32.to_le_bytes());
    put(&mut d, 0x54, &optional_size.to_le_bytes());
    put(&mut d, 0x56, &0x0022u16.to_le_bytes());

    put(&mut d, OPTIONAL, &(if plus { 0x20bu16 } else { 0x10b }).to_le_bytes());
    put(&mut d, OPTIONAL + 16, &TEXT_RVA.to_le_bytes());
    if plus {
        put(&mut d, OPTIONAL + 24, &0x1_4000_0000u64.to_le_bytes());
    } else {
        put(&mut d, OPTIONAL + 28, &0x40_0000u32.to_le_bytes());
    }
    for (at, value) in [(32, 0x1000u32), (36, 0x200), (56, 0x3000), (60, 0x200), (64, 0xabcd)] {
        put(&mut d, OPTIONAL + at, &value.to_le_bytes());
    }
    put(&mut d, OPTIONAL + 68, &3u16.to_le_bytes());
    put(&mut d, OPTIONAL + 70, &0x8160u16.to_le_bytes());
    put(&mut d, import_entry(plus) - 12, &16u32.to_le_bytes());
    put(&mut d, import_entry(plus), &IDATA_RVA.to_le_bytes());
    put(&mut d, import_entry(plus) + 4, &60u32.to_le_bytes());

    let table = OPTIONAL + optional_size as usize;
    // An 8-byte name has no terminator.
    for (i, (name, rva, raw)) in [(&b".text"[..], TEXT_RVA, 0x200u32), (b".idata$8", IDATA_RVA, 0x400)].iter().enumerate() {
        let at = table + 40 * i;
        put(&mut d, at, name);
        put(&mut d, at + 8, &0x123u32.to_le_bytes());
        put(&mut d, at + 12, &rva.to_le_bytes());
        put(&mut d, at + 16, &0x200u32.to_le_bytes());
        put(&mut d, at + 20, &raw.to_le_bytes());
        put(&mut d, at + 36, &0x6000_0020u32.to_le_bytes());
    }
    d[0x200] = 0xc3;

    // Two descriptors and a zero one, then two entry lists, then the names.
    let descriptor = |d: &mut Vec<u8>, i: usize, lookup: u32, name: u32, addresses: u32| {
        put(d, IDATA_AT + 20 * i, &lookup.to_le_bytes());
        put(d, IDATA_AT + 20 * i + 12, &name.to_le_bytes());
        put(d, IDATA_AT + 20 * i + 16, &addresses.to_le_bytes());
    };
    descriptor(&mut d, 0, IDATA_RVA + 0x40, IDATA_RVA + 0x80, IDATA_RVA + 0x40);
    // No lookup table, so the parser has to fall back to the address table.
    descriptor(&mut d, 1, 0, IDATA_RVA + 0x90, IDATA_RVA + 0x60);
    put(&mut d, IDATA_AT + 0x40, &(IDATA_RVA + 0xa0).to_le_bytes());
    if plus {
        put(&mut d, IDATA_AT + 0x60, &(1u64 << 63 | 17).to_le_bytes());
    } else {
        put(&mut d, IDATA_AT + 0x60, &(1u32 << 31 | 17).to_le_bytes());
    }
    put(&mut d, IDATA_AT + 0x80, b"KERNEL32.dll\0");
    put(&mut d, IDATA_AT + 0x90, b"WS2_32.dll\0");
    put(&mut d, IDATA_AT + 0xa0, &0x0102u16.to_le_bytes());
    put(&mut d, IDATA_AT + 0xa2, b"ExitProcess\0");
    d
}

/// Exercise every accessor so mutations reach all code paths.
/// Returns whether the headers parsed, and whether the imports did too.
fn touch_everything(data: &[u8]) -> (bool, bool) {
    match parse(data) {
        Ok(pe) => {
            for s in &pe.sections {
                let _ = pe.section_data(s);
            }
            let _ = pe.file_offset(pe.header.entry);
            let _ = pe.file_offset(u32::MAX);
            (true, pe.imports().is_ok())
        }
        Err(_) => (false, false),
    }
}

fn mutate(original: &[u8], rng: &mut Rng) -> Vec<u8> {
    let mut m = original.to_vec();
    for _ in 0..1 + rng.next() % 8 {
        // Bias toward the headers, where the interesting fields live.
        let span = if rng.next() % 2 == 0 { m.len() } else { m.len().min(1024) };
        let at = (rng.next() as usize) % span;
        m[at] = rng.next() as u8;
    }
    // Occasionally plant an extreme value somewhere in the headers.
    if rng.next() % 3 == 0 && m.len() >= 1024 {
        let at = (rng.next() as usize) % 1000;
        let value = [0u32, 1, 0x7fff_ffff, 0x8000_0000, 0xffff_fffc, 0xffff_ffff][(rng.next() % 6) as usize];
        put(&mut m, at, &value.to_le_bytes());
    }
    m
}

#[test]
fn reads_exactly_what_the_sample_says() {
    for plus in [false, true] {
        let data = sample(plus);
        let pe = parse(&data).unwrap();
        let h = pe.header;
        assert_eq!(h.machine, if plus { 0x8664 } else { 0x14c });
        assert_eq!((h.is_64, h.timestamp, h.characteristics), (plus, 0x1234_5678, 0x22));
        assert_eq!(h.image_base, if plus { 0x1_4000_0000 } else { 0x40_0000 });
        assert_eq!((h.entry, h.section_alignment, h.file_alignment), (0x1000, 0x1000, 0x200));
        assert_eq!((h.image_size, h.headers_size, h.checksum), (0x3000, 0x200, 0xabcd));
        assert_eq!((h.subsystem, h.dll_characteristics), (3, 0x8160));
        assert_eq!(pe.directories.len(), 16);
        assert_eq!(pe.sections.len(), 2);
        assert_eq!(pe.sections[0].name, b".text");
        assert_eq!(pe.sections[1].name, b".idata$8");
        assert_eq!(pe.section_data(&pe.sections[0]).unwrap()[0], 0xc3);

        let imports = pe.imports().unwrap();
        assert_eq!(imports.len(), 2);
        assert_eq!(imports[0].name, b"KERNEL32.dll");
        assert_eq!(imports[0].symbols, [Symbol::Name { hint: 0x0102, name: b"ExitProcess" }]);
        assert_eq!(imports[1].name, b"WS2_32.dll");
        assert_eq!(imports[1].symbols, [Symbol::Ordinal(17)]);
    }
}

#[test]
fn rejects_malformed_headers() {
    assert_eq!(parse(&[]).unwrap_err(), Error::Truncated);
    assert_eq!(parse(b"\x7fELF").unwrap_err(), Error::BadDosMagic);
    for plus in [false, true] {
        let changed = |at: usize, bytes: &[u8]| {
            let mut d = sample(plus);
            put(&mut d, at, bytes);
            d
        };
        assert_eq!(parse(&changed(0x40, b"NE")).unwrap_err(), Error::BadPeSignature);
        assert_eq!(parse(&changed(0x3c, &[0xff; 4])).unwrap_err(), Error::Truncated);
        assert_eq!(parse(&changed(OPTIONAL, &[0x07, 0x01])).unwrap_err(), Error::BadOptionalMagic);
        assert_eq!(parse(&changed(0x46, &[0xff; 2])).unwrap_err(), Error::TooMany);
        assert_eq!(parse(&changed(0x54, &[8, 0])).unwrap_err(), Error::BadHeader);
    }
}

#[test]
fn rejects_malformed_imports() {
    for plus in [false, true] {
        let imports = |at: usize, bytes: &[u8]| {
            let mut d = sample(plus);
            put(&mut d, at, bytes);
            parse(&d).unwrap().imports().map(|found| found.len())
        };
        assert_eq!(imports(import_entry(plus), &[0; 4]), Ok(0));
        assert_eq!(imports(import_entry(plus), &[0xff; 4]), Err(Error::UnmappedAddress));
        // The first library's name.
        assert_eq!(imports(IDATA_AT + 12, &0x9000_0000u32.to_le_bytes()), Err(Error::UnmappedAddress));
    }
    // Endless libraries and names, in a section that is large enough for the limits to matter.
    let mut d = sample(true);
    let table = OPTIONAL + 240 + 40;
    let size = 20 * (MAX_LIBRARIES as u32 + 10);
    put(&mut d, table + 16, &size.to_le_bytes());
    let mut many = d.clone();
    many.resize(IDATA_AT + size as usize, 0);
    let first: Vec<u8> = many[IDATA_AT..IDATA_AT + 20].to_vec();
    // These overwrite the names and entries, so point the copies at ones in .text.
    put(&mut many, 0x300, b"a.dll\0");
    let mut entry = first;
    put(&mut entry, 0, &(TEXT_RVA + 0x180).to_le_bytes());
    put(&mut entry, 12, &(TEXT_RVA + 0x100).to_le_bytes());
    for i in 0..size as usize / 20 {
        put(&mut many, IDATA_AT + 20 * i, &entry);
    }
    assert_eq!(parse(&many).unwrap().imports(), Err(Error::TooMany));

    d.truncate(IDATA_AT + 0x80);
    d.resize(IDATA_AT + size as usize, b'A');
    assert_eq!(parse(&d).unwrap().imports(), Err(Error::BadName));
}

#[test]
fn every_truncation_is_handled() {
    for plus in [false, true] {
        let data = sample(plus);
        for len in 0..=data.len() {
            touch_everything(&data[..len]);
        }
    }
}

#[test]
fn random_mutations_never_panic() {
    let mut rng = Rng(0x9E3779B97F4A7C15);
    let (iterations, mut parsed, mut imported) = (500_000, 0, 0);
    let samples = [sample(false), sample(true)];
    for i in 0..iterations {
        let (headers, imports) = touch_everything(&mutate(&samples[i % 2], &mut rng));
        parsed += headers as usize;
        imported += imports as usize;
    }
    println!("{iterations} mutated samples: {parsed} had valid headers, {imported} of them valid imports");
    // Mutations must not all be rejected early, or the test proves little.
    assert!(parsed > iterations / 10 && imported > iterations / 10);
}

#[test]
fn real_files_and_their_mutations_never_panic() {
    let Ok(folder) = env::var("PE_CORPUS") else {
        println!("PE_CORPUS is not set, so no real file was tested");
        return;
    };
    let mut rng = Rng(0xD1B54A32D192ED03);
    let (mut files, mut mutants, mut parsed) = (0, 0, 0);
    for entry in fs::read_dir(folder).unwrap() {
        let data = fs::read(entry.unwrap().path()).unwrap();
        assert_eq!(touch_everything(&data), (true, true), "a real file should parse");
        files += 1;
        // Copying a large file for each mutation would take most of the time.
        if data.len() > 1 << 20 {
            continue;
        }
        for _ in 0..1000 {
            parsed += touch_everything(&mutate(&data, &mut rng)).0 as usize;
            mutants += 1;
        }
    }
    println!("{files} real files, {mutants} mutated ones, of which {parsed} had valid headers");
    assert!(files > 0, "PE_CORPUS is empty");
}
