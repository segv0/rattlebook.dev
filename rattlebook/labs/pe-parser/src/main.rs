//! `peinfo`: print a PE file's headers, sections and imports.
//! With `--dump`, print them in a fixed form that `tools/compare_pefile.py` compares with pefile's answers.
use std::env;
use std::fs;
use std::process;

use pe_parser::{parse, Error, Library, Pe, Symbol};

fn reason(error: Error) -> &'static str {
    match error {
        Error::Truncated => "truncated",
        Error::BadDosMagic => "not an MZ file",
        Error::BadPeSignature => "no PE signature",
        Error::BadOptionalMagic => "neither PE32 nor PE32+",
        Error::BadHeader => "inconsistent header",
        Error::Overflow => "offset overflow",
        Error::TooMany => "too many sections or imports",
        Error::UnmappedAddress => "address outside the file",
        Error::BadName => "unterminated name",
    }
}

fn machine(m: u16) -> &'static str {
    match m {
        0x14c => "x86",
        0x8664 => "x86-64",
        0x1c0 | 0x1c4 => "ARM",
        0xaa64 => "ARM64",
        _ => "other",
    }
}

/// Escapes everything but printable ASCII, since a hostile name could hold terminal control codes.
fn text(bytes: &[u8]) -> String {
    let mut s = String::new();
    for b in bytes {
        if *b >= 0x20 && *b < 0x7f && *b != b'\\' {
            s.push(*b as char);
        } else {
            s.push_str(&format!("\\x{:02x}", *b));
        }
    }
    s
}

fn dump(pe: &Pe<'_>, imports: &Vec<Library<'_>>) {
    let h = &pe.header;
    println!("machine {:#x}", h.machine);
    println!("timestamp {:#x}", h.timestamp);
    println!("characteristics {:#x}", h.characteristics);
    println!("pe32plus {}", h.is_64);
    println!("entry {:#x}", h.entry);
    println!("image_base {:#x}", h.image_base);
    println!("section_alignment {:#x}", h.section_alignment);
    println!("file_alignment {:#x}", h.file_alignment);
    println!("image_size {:#x}", h.image_size);
    println!("headers_size {:#x}", h.headers_size);
    println!("checksum {:#x}", h.checksum);
    println!("subsystem {:#x}", h.subsystem);
    println!("dll_characteristics {:#x}", h.dll_characteristics);
    for d in &pe.directories {
        println!("directory {:#x} {:#x}", d.rva, d.size);
    }
    for s in &pe.sections {
        println!(
            "section {} {:#x} {:#x} {:#x} {:#x} {:#x}",
            text(s.name),
            s.virtual_size,
            s.rva,
            s.raw_size,
            s.raw_offset,
            s.characteristics
        );
    }
    for l in imports {
        println!("library {}", text(l.name));
        for s in &l.symbols {
            match s {
                Symbol::Ordinal(n) => println!("ordinal {}", n),
                Symbol::Name { hint, name } => println!("name {} {}", hint, text(name)),
            }
        }
    }
}

fn show(pe: &Pe<'_>, imports: &Vec<Library<'_>>) {
    let h = &pe.header;
    println!("Format:        {}", if h.is_64 { "PE32+" } else { "PE32" });
    println!("Machine:       {} ({:#x})", machine(h.machine), h.machine);
    println!("Kind:          {}", if h.characteristics & 0x2000 != 0 { "DLL" } else { "EXE" });
    println!("Image base:    {:#x}", h.image_base);
    println!("Entry point:   {:#x} (relative)", h.entry);
    println!();
    println!("Sections:");
    for s in &pe.sections {
        println!(
            "  {:<8}  addr {:#010x}  size {:#010x}  off {:#010x}  filesz {:#010x}",
            text(s.name),
            s.rva,
            s.virtual_size,
            s.raw_offset,
            s.raw_size
        );
    }
    println!();
    println!("Imports:");
    for l in imports {
        println!("  {} ({})", text(l.name), l.symbols.len());
        for s in &l.symbols {
            match s {
                Symbol::Ordinal(n) => println!("    #{}", n),
                Symbol::Name { hint: _, name } => println!("    {}", text(name)),
            }
        }
    }
}

fn main() {
    let path = match env::args().nth(1) {
        Some(p) => p,
        None => {
            eprintln!("usage: peinfo <file> [--dump]");
            process::exit(2);
        }
    };
    let dumping = match env::args().nth(2) {
        Some(option) => option == "--dump",
        None => false,
    };
    let data = match fs::read(&path) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("cannot read {path}: {e}");
            process::exit(1);
        }
    };
    let pe = match parse(&data) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{path}: {}", reason(e));
            process::exit(1);
        }
    };
    let imports = match pe.imports() {
        Ok(i) => i,
        Err(e) => {
            eprintln!("{path}: import table: {}", reason(e));
            process::exit(1);
        }
    };
    if dumping {
        dump(&pe, &imports);
    } else {
        show(&pe, &imports);
    }
}
