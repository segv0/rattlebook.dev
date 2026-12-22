//! `elfinfo`: print an ELF64 file's header, segments and sections (a tiny `readelf`).
use std::env;
use std::fs;
use std::process;

use elf_parser::{parse, Error};

fn segment_kind(k: u32) -> &'static str {
    match k {
        0 => "NULL",
        1 => "LOAD",
        2 => "DYNAMIC",
        3 => "INTERP",
        4 => "NOTE",
        6 => "PHDR",
        7 => "TLS",
        0x6474e550 => "GNU_EH_FRAME",
        0x6474e551 => "GNU_STACK",
        0x6474e552 => "GNU_RELRO",
        0x6474e553 => "GNU_PROPERTY",
        _ => "OTHER",
    }
}

fn flags(f: u32) -> String {
    let mut s = String::new();
    s.push(if f & 4 != 0 { 'R' } else { '-' });
    s.push(if f & 2 != 0 { 'W' } else { '-' });
    s.push(if f & 1 != 0 { 'X' } else { '-' });
    s
}

fn main() {
    let path = match env::args().nth(1) {
        Some(p) => p,
        None => {
            eprintln!("usage: elfinfo <file>");
            process::exit(2);
        }
    };
    let data = match fs::read(&path) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("cannot read {path}: {e}");
            process::exit(1);
        }
    };
    let elf = match parse(&data) {
        Ok(e) => e,
        Err(err) => {
            let why = match err {
                Error::Truncated => "truncated",
                Error::BadMagic => "not an ELF file",
                Error::Not64Bit => "not 64-bit",
                Error::NotLittleEndian => "not little-endian",
                Error::BadHeader => "inconsistent header",
                Error::Overflow => "offset overflow",
                Error::TooMany => "too many headers",
            };
            eprintln!("{path}: {why}");
            process::exit(1);
        }
    };

    let h = &elf.header;
    println!("Entry point:   {:#x}", h.entry);
    println!("Machine:       {:#x}", h.machine);
    println!("Type:          {}", h.kind);
    println!("Segments:      {}", elf.segments.len());
    println!("Sections:      {}", elf.sections.len());
    println!();
    println!("Segments:");
    for s in &elf.segments {
        println!(
            "  {:<13} {}  off {:#08x}  vaddr {:#012x}  filesz {:#08x}  memsz {:#08x}",
            segment_kind(s.kind),
            flags(s.flags),
            s.offset,
            s.vaddr,
            s.file_size,
            s.mem_size
        );
    }
    println!();
    println!("Sections:");
    for s in &elf.sections {
        let name = match elf.section_name(s) {
            Ok(n) => String::from_utf8_lossy(n).into_owned(),
            Err(_) => String::from("<bad name>"),
        };
        println!("  {:<24} addr {:#012x}  off {:#08x}  size {:#08x}", name, s.addr, s.offset, s.size);
    }
}
