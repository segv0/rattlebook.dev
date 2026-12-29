//! A small PE/COFF parser (Windows .exe and .dll) written for the Rattle Rust dialect.
//!
//! Design rules, chosen so the same file can later be built by Rattle:
//! - no `unsafe`, no `union`, no `static mut`, no procedural macros, no dependencies;
//! - every read goes through `Reader`, which uses `get` and checked arithmetic,
//!   so malformed input returns `Err` instead of panicking;
//! - every loop has a fixed upper bound;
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
    /// The file does not start with `MZ`.
    BadDosMagic,
    /// There is no `PE\0\0` where the DOS header points.
    BadPeSignature,
    /// The optional header is neither PE32 nor PE32+.
    BadOptionalMagic,
    /// The header's own size fields are inconsistent.
    BadHeader,
    /// An offset or size overflowed when added or multiplied.
    Overflow,
    /// More sections, libraries or imports than this parser accepts.
    TooMany,
    /// An address that no section's file bytes cover.
    UnmappedAddress,
    /// A name with no terminator within `MAX_NAME` bytes.
    BadName,
}

/// Upper bounds, so a hostile file can't make us loop or allocate without limit.
pub const MAX_SECTIONS: usize = 256;
pub const MAX_LIBRARIES: usize = 4096;
/// Counted over all of a file's libraries together.
pub const MAX_IMPORTS: usize = 65536;
pub const MAX_NAME: usize = 4096;
/// The format defines 16 data directories. A larger count in the file is ignored, as Windows does.
pub const MAX_DIRECTORIES: usize = 16;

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
            let b = self.byte(add(at, i)?)? as u64;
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
        let end = add(start, len)?;
        match self.data.get(start..end) {
            Some(s) => Ok(s),
            None => Err(Error::Truncated),
        }
    }

    /// The bytes from `start` up to the next NUL, which has to come within `MAX_NAME` bytes.
    fn name(&self, start: usize) -> Result<&'a [u8], Error> {
        let mut len: usize = 0;
        while len < MAX_NAME {
            if self.byte(add(start, len)?)? == 0 {
                return self.slice(start, len);
            }
            len += 1;
        }
        Err(Error::BadName)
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

/// `a + b` for addresses, which are 32 bits wide in both PE32 and PE32+.
fn add_rva(a: u32, b: u32) -> Result<u32, Error> {
    match a.checked_add(b) {
        Some(v) => Ok(v),
        None => Err(Error::Overflow),
    }
}

/// The COFF header and the optional header's fields that an analyst usually needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub machine: u16,
    pub section_count: u16,
    pub timestamp: u32,
    pub characteristics: u16,
    /// True for PE32+, whose image base and import entries have 64 bits.
    pub is_64: bool,
    /// Relative to the image base.
    pub entry: u32,
    pub image_base: u64,
    pub section_alignment: u32,
    pub file_alignment: u32,
    pub image_size: u32,
    pub headers_size: u32,
    pub checksum: u32,
    pub subsystem: u16,
    pub dll_characteristics: u16,
}

/// Where one of the image's tables is. An absent table has a zero address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Directory {
    pub rva: u32,
    pub size: u32,
}

/// The index of the import table in `Pe::directories`.
pub const IMPORT_DIRECTORY: usize = 1;

/// One section header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Section<'a> {
    /// Up to 8 bytes, without the NULs that pad it.
    pub name: &'a [u8],
    pub virtual_size: u32,
    pub rva: u32,
    pub raw_size: u32,
    pub raw_offset: u32,
    pub characteristics: u32,
}

/// What an import refers to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Symbol<'a> {
    Ordinal(u16),
    Name { hint: u16, name: &'a [u8] },
}

/// One DLL and what the image imports from it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Library<'a> {
    pub name: &'a [u8],
    pub symbols: Vec<Symbol<'a>>,
}

/// A parsed PE file that borrows the input bytes.
#[derive(Debug)]
pub struct Pe<'a> {
    pub header: Header,
    pub directories: Vec<Directory>,
    pub sections: Vec<Section<'a>>,
    data: &'a [u8],
}

const COFF_SIZE: usize = 20;
const SECTION_SIZE: usize = 40;
const DIRECTORY_SIZE: usize = 8;
const DESCRIPTOR_SIZE: u32 = 20;

/// Parse the headers and section table. Never panics; malformed input returns `Err`.
pub fn parse(data: &[u8]) -> Result<Pe<'_>, Error> {
    let r = Reader::new(data);
    if r.byte(0)? != b'M' || r.byte(1)? != b'Z' {
        return Err(Error::BadDosMagic);
    }
    let pe = r.u32(0x3c)? as usize;
    if r.u32(pe)? != 0x0000_4550 {
        return Err(Error::BadPeSignature);
    }

    let coff = add(pe, 4)?;
    let optional = add(coff, COFF_SIZE)?;
    let optional_size = r.u16(add(coff, 16)?)? as usize;
    let is_64 = match r.u16(optional)? {
        0x10b => false,
        0x20b => true,
        _ => return Err(Error::BadOptionalMagic),
    };
    // Where the data directories start. PE32+ has a wider image base and stack and heap sizes.
    let directories_at: usize = if is_64 { 112 } else { 96 };
    if optional_size < directories_at {
        return Err(Error::BadHeader);
    }

    let header = Header {
        machine: r.u16(coff)?,
        section_count: r.u16(add(coff, 2)?)?,
        timestamp: r.u32(add(coff, 4)?)?,
        characteristics: r.u16(add(coff, 18)?)?,
        is_64,
        entry: r.u32(add(optional, 16)?)?,
        image_base: if is_64 {
            r.u64(add(optional, 24)?)?
        } else {
            r.u32(add(optional, 28)?)? as u64
        },
        section_alignment: r.u32(add(optional, 32)?)?,
        file_alignment: r.u32(add(optional, 36)?)?,
        image_size: r.u32(add(optional, 56)?)?,
        headers_size: r.u32(add(optional, 60)?)?,
        checksum: r.u32(add(optional, 64)?)?,
        subsystem: r.u16(add(optional, 68)?)?,
        dll_characteristics: r.u16(add(optional, 70)?)?,
    };

    let declared = r.u32(add(optional, directories_at - 4)?)? as usize;
    let directory_count = if declared > MAX_DIRECTORIES { MAX_DIRECTORIES } else { declared };
    if add(directories_at, mul(directory_count, DIRECTORY_SIZE)?)? > optional_size {
        return Err(Error::BadHeader);
    }
    let mut directories: Vec<Directory> = Vec::with_capacity(directory_count);
    let mut i: usize = 0;
    while i < directory_count {
        let at = add(add(optional, directories_at)?, mul(i, DIRECTORY_SIZE)?)?;
        directories.push(Directory { rva: r.u32(at)?, size: r.u32(add(at, 4)?)? });
        i += 1;
    }

    let section_count = header.section_count as usize;
    if section_count > MAX_SECTIONS {
        return Err(Error::TooMany);
    }
    // Check the whole table is present before allocating for it.
    let table = add(optional, optional_size)?;
    r.slice(table, mul(section_count, SECTION_SIZE)?)?;
    let mut sections: Vec<Section<'_>> = Vec::with_capacity(section_count);
    let mut j: usize = 0;
    while j < section_count {
        let at = add(table, mul(j, SECTION_SIZE)?)?;
        let mut len: usize = 0;
        while len < 8 && r.byte(add(at, len)?)? != 0 {
            len += 1;
        }
        sections.push(Section {
            name: r.slice(at, len)?,
            virtual_size: r.u32(add(at, 8)?)?,
            rva: r.u32(add(at, 12)?)?,
            raw_size: r.u32(add(at, 16)?)?,
            raw_offset: r.u32(add(at, 20)?)?,
            characteristics: r.u32(add(at, 36)?)?,
        });
        j += 1;
    }

    Ok(Pe { header, directories, sections, data })
}

impl<'a> Pe<'a> {
    /// The file offset of a relative virtual address, or `Err` if no bytes of the file are loaded there.
    pub fn file_offset(&self, rva: u32) -> Result<usize, Error> {
        for s in &self.sections {
            if rva >= s.rva && rva - s.rva < s.raw_size {
                // Windows reads sections from whole 512-byte sectors, unless the file's alignment is smaller.
                let start = if self.header.file_alignment < 512 {
                    s.raw_offset
                } else {
                    s.raw_offset - s.raw_offset % 512
                };
                return add(start as usize, (rva - s.rva) as usize);
            }
        }
        // The headers are loaded at the image base.
        if rva < self.header.headers_size {
            return Ok(rva as usize);
        }
        Err(Error::UnmappedAddress)
    }

    /// A section's bytes in the file, or `Err` if they lie outside it.
    pub fn section_data(&self, s: &Section<'_>) -> Result<&'a [u8], Error> {
        if s.raw_size == 0 {
            return Ok(&[]);
        }
        Reader::new(self.data).slice(s.raw_offset as usize, s.raw_size as usize)
    }

    /// The import table. A file with none gives an empty list. Delay-loaded imports are not included.
    pub fn imports(&self) -> Result<Vec<Library<'a>>, Error> {
        let mut libraries: Vec<Library<'a>> = Vec::new();
        let table = match self.directories.get(IMPORT_DIRECTORY) {
            Some(d) => d.rva,
            None => return Ok(libraries),
        };
        if table == 0 {
            return Ok(libraries);
        }

        let r = Reader::new(self.data);
        let mut total: usize = 0;
        let mut at = table;
        let mut i: usize = 0;
        while i < MAX_LIBRARIES {
            let descriptor = self.file_offset(at)?;
            let lookup = r.u32(descriptor)?;
            let name = r.u32(add(descriptor, 12)?)?;
            let addresses = r.u32(add(descriptor, 16)?)?;
            // Windows stops at the first entry without a name or an address table.
            if name == 0 || addresses == 0 {
                return Ok(libraries);
            }
            // Some old linkers write no lookup table. In the file, the address table then has the same entries.
            let entries = if lookup != 0 { lookup } else { addresses };
            let symbols = self.symbols(entries, MAX_IMPORTS - total)?;
            total += symbols.len();
            libraries.push(Library { name: r.name(self.file_offset(name)?)?, symbols });
            at = add_rva(at, DESCRIPTOR_SIZE)?;
            i += 1;
        }
        Err(Error::TooMany)
    }

    /// Reads one library's entries, up to the zero that ends them.
    fn symbols(&self, entries: u32, limit: usize) -> Result<Vec<Symbol<'a>>, Error> {
        let r = Reader::new(self.data);
        let width: u32 = if self.header.is_64 { 8 } else { 4 };
        let mut symbols: Vec<Symbol<'a>> = Vec::new();
        let mut at = entries;
        let mut i: usize = 0;
        while i <= limit {
            let offset = self.file_offset(at)?;
            let entry = r.uint(offset, width as usize)?;
            if entry == 0 {
                return Ok(symbols);
            }
            if i == limit {
                return Err(Error::TooMany);
            }
            // The top bit says that this is an ordinal.
            if entry >> (8 * width - 1) != 0 {
                symbols.push(Symbol::Ordinal(entry as u16));
            } else {
                let hint = self.file_offset((entry & 0x7fff_ffff) as u32)?;
                symbols.push(Symbol::Name { hint: r.u16(hint)?, name: r.name(add(hint, 2)?)? });
            }
            at = add_rva(at, width)?;
            i += 1;
        }
        Err(Error::TooMany)
    }
}
