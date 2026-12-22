//! A small ELF64 (little-endian) parser written for the Rattle Rust dialect.
//!
//! Design rules, chosen so the same file can later be built by Rattle:
//! - no `unsafe`, no `union`, no `static mut`, no procedural macros, no dependencies;
//! - every read goes through `Reader`, which uses `get` and checked arithmetic,
//!   so malformed input returns `Err` instead of panicking;
//! - integers are decoded by hand (shifts), not with `from_le_bytes`,
//!   to depend on as little of the standard library as possible.
//!
//! Status: tested with rustc against real binaries and mutated inputs.
//! Not yet built or proven with Rattle.

/// Why parsing failed. Every malformed input maps to one of these.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// A read ran past the end of the input.
    Truncated,
    /// The file does not start with `\x7fELF`.
    BadMagic,
    /// Not a 64-bit ELF file.
    Not64Bit,
    /// Not little-endian.
    NotLittleEndian,
    /// The header's own size fields are inconsistent.
    BadHeader,
    /// An offset or size overflowed when added or multiplied.
    Overflow,
    /// More program or section headers than this parser accepts.
    TooMany,
}

/// Upper bound on header counts, so a hostile file can't make us allocate without limit.
pub const MAX_HEADERS: usize = 4096;

/// Bounds-checked little-endian reader over a byte slice.
struct Reader<'a> {
    data: &'a [u8],
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Reader<'a> {
        Reader { data }
    }

    fn byte(&self, at: usize) -> Result<u8, Error> {
        match self.data.get(at) {
            Some(b) => Ok(*b),
            None => Err(Error::Truncated),
        }
    }

    fn uint(&self, at: usize, width: usize) -> Result<u64, Error> {
        let mut value: u64 = 0;
        let mut i: usize = 0;
        while i < width {
            let pos = match at.checked_add(i) {
                Some(p) => p,
                None => return Err(Error::Overflow),
            };
            let b = self.byte(pos)? as u64;
            value |= b << (8 * i as u32);
            i += 1;
        }
        Ok(value)
    }

    fn u16(&self, at: usize) -> Result<u16, Error> {
        Ok(self.uint(at, 2)? as u16)
    }

    fn u32(&self, at: usize) -> Result<u32, Error> {
        Ok(self.uint(at, 4)? as u32)
    }

    fn u64(&self, at: usize) -> Result<u64, Error> {
        self.uint(at, 8)
    }

    /// The bytes in `[start, start + len)`, or an error if any are missing.
    fn slice(&self, start: usize, len: usize) -> Result<&'a [u8], Error> {
        let end = match start.checked_add(len) {
            Some(e) => e,
            None => return Err(Error::Overflow),
        };
        match self.data.get(start..end) {
            Some(s) => Ok(s),
            None => Err(Error::Truncated),
        }
    }
}

fn to_usize(v: u64) -> Result<usize, Error> {
    if v > usize::MAX as u64 {
        Err(Error::Overflow)
    } else {
        Ok(v as usize)
    }
}

fn mul(a: usize, b: usize) -> Result<usize, Error> {
    match a.checked_mul(b) {
        Some(v) => Ok(v),
        None => Err(Error::Overflow),
    }
}

fn add(a: usize, b: usize) -> Result<usize, Error> {
    match a.checked_add(b) {
        Some(v) => Ok(v),
        None => Err(Error::Overflow),
    }
}

/// The ELF file header (the fields an analyst usually needs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub os_abi: u8,
    pub kind: u16,
    pub machine: u16,
    pub entry: u64,
    pub ph_offset: u64,
    pub sh_offset: u64,
    pub flags: u32,
    pub ph_entry_size: u16,
    pub ph_count: u16,
    pub sh_entry_size: u16,
    pub sh_count: u16,
    pub sh_string_index: u16,
}

/// One program header (a segment the loader maps).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Segment {
    pub kind: u32,
    pub flags: u32,
    pub offset: u64,
    pub vaddr: u64,
    pub file_size: u64,
    pub mem_size: u64,
    pub align: u64,
}

/// One section header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Section {
    pub name_offset: u32,
    pub kind: u32,
    pub flags: u64,
    pub addr: u64,
    pub offset: u64,
    pub size: u64,
    pub link: u32,
    pub info: u32,
    pub align: u64,
    pub entry_size: u64,
}

/// A parsed ELF file that borrows the input bytes.
#[derive(Debug)]
pub struct Elf<'a> {
    pub header: Header,
    pub segments: Vec<Segment>,
    pub sections: Vec<Section>,
    data: &'a [u8],
}

const EHDR_SIZE: usize = 64;
const PHDR_SIZE: usize = 56;
const SHDR_SIZE: usize = 64;

/// Parse the 64-byte ELF header.
pub fn parse_header(data: &[u8]) -> Result<Header, Error> {
    let r = Reader::new(data);
    let magic = r.slice(0, 4)?;
    if magic != [0x7f, b'E', b'L', b'F'] {
        return Err(Error::BadMagic);
    }
    if r.byte(4)? != 2 {
        return Err(Error::Not64Bit);
    }
    if r.byte(5)? != 1 {
        return Err(Error::NotLittleEndian);
    }
    let header = Header {
        os_abi: r.byte(7)?,
        kind: r.u16(16)?,
        machine: r.u16(18)?,
        entry: r.u64(24)?,
        ph_offset: r.u64(32)?,
        sh_offset: r.u64(40)?,
        flags: r.u32(48)?,
        ph_entry_size: r.u16(54)?,
        ph_count: r.u16(56)?,
        sh_entry_size: r.u16(58)?,
        sh_count: r.u16(60)?,
        sh_string_index: r.u16(62)?,
    };
    if r.u16(52)? as usize != EHDR_SIZE {
        return Err(Error::BadHeader);
    }
    if header.ph_count != 0 && header.ph_entry_size as usize != PHDR_SIZE {
        return Err(Error::BadHeader);
    }
    if header.sh_count != 0 && header.sh_entry_size as usize != SHDR_SIZE {
        return Err(Error::BadHeader);
    }
    Ok(header)
}

/// Parse a whole ELF64 little-endian file. Never panics; malformed input returns `Err`.
pub fn parse(data: &[u8]) -> Result<Elf<'_>, Error> {
    let header = parse_header(data)?;
    let r = Reader::new(data);

    let ph_count = header.ph_count as usize;
    let sh_count = header.sh_count as usize;
    if ph_count > MAX_HEADERS || sh_count > MAX_HEADERS {
        return Err(Error::TooMany);
    }

    // Check the whole table is present before allocating for it.
    let ph_base = to_usize(header.ph_offset)?;
    r.slice(ph_base, mul(ph_count, PHDR_SIZE)?)?;
    let mut segments: Vec<Segment> = Vec::with_capacity(ph_count);
    let mut i: usize = 0;
    while i < ph_count {
        let at = add(ph_base, mul(i, PHDR_SIZE)?)?;
        segments.push(Segment {
            kind: r.u32(at)?,
            flags: r.u32(add(at, 4)?)?,
            offset: r.u64(add(at, 8)?)?,
            vaddr: r.u64(add(at, 16)?)?,
            file_size: r.u64(add(at, 32)?)?,
            mem_size: r.u64(add(at, 40)?)?,
            align: r.u64(add(at, 48)?)?,
        });
        i += 1;
    }

    let sh_base = to_usize(header.sh_offset)?;
    r.slice(sh_base, mul(sh_count, SHDR_SIZE)?)?;
    let mut sections: Vec<Section> = Vec::with_capacity(sh_count);
    let mut j: usize = 0;
    while j < sh_count {
        let at = add(sh_base, mul(j, SHDR_SIZE)?)?;
        sections.push(Section {
            name_offset: r.u32(at)?,
            kind: r.u32(add(at, 4)?)?,
            flags: r.u64(add(at, 8)?)?,
            addr: r.u64(add(at, 16)?)?,
            offset: r.u64(add(at, 24)?)?,
            size: r.u64(add(at, 32)?)?,
            link: r.u32(add(at, 40)?)?,
            info: r.u32(add(at, 44)?)?,
            align: r.u64(add(at, 48)?)?,
            entry_size: r.u64(add(at, 56)?)?,
        });
        j += 1;
    }

    Ok(Elf { header, segments, sections, data })
}

/// Section types that occupy no bytes in the file.
pub const SHT_NOBITS: u32 = 8;

impl<'a> Elf<'a> {
    /// The raw bytes of a section, or `Err` if they lie outside the file.
    /// `SHT_NOBITS` sections (like `.bss`) have no file bytes and return an empty slice.
    pub fn section_data(&self, s: &Section) -> Result<&'a [u8], Error> {
        if s.kind == SHT_NOBITS {
            return Ok(&[]);
        }
        Reader::new(self.data).slice(to_usize(s.offset)?, to_usize(s.size)?)
    }

    /// A section's name as raw bytes, looked up in the section-name string table.
    /// Returns `Err` for any out-of-range index or offset, or a missing terminator.
    pub fn section_name(&self, s: &Section) -> Result<&'a [u8], Error> {
        let table = match self.sections.get(self.header.sh_string_index as usize) {
            Some(t) => *t,
            None => return Err(Error::BadHeader),
        };
        let strings = self.section_data(&table)?;
        let start = s.name_offset as usize;
        let rest = match strings.get(start..) {
            Some(r) => r,
            None => return Err(Error::Truncated),
        };
        let mut len: usize = 0;
        while len < rest.len() {
            if rest.get(len) == Some(&0) {
                return match rest.get(..len) {
                    Some(name) => Ok(name),
                    None => Err(Error::Truncated),
                };
            }
            len += 1;
        }
        Err(Error::Truncated)
    }
}
