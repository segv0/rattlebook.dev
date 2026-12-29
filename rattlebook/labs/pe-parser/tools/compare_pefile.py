"""Compares `peinfo FILE --dump` with pefile's answers, for each file in a folder.

    pip install pefile
    python3 tools/compare_pefile.py target/release/peinfo FOLDER
"""

import collections
import pathlib
import subprocess
import sys

import pefile


def text(raw):
    return "".join(chr(b) if 0x20 <= b < 0x7F and b != 0x5C else f"\\x{b:02x}" for b in raw)


def dump(path):
    pe = pefile.PE(str(path), fast_load=True)
    pe.parse_data_directories(directories=[1])
    coff, optional = pe.FILE_HEADER, pe.OPTIONAL_HEADER
    lines = [
        f"machine {coff.Machine:#x}",
        f"timestamp {coff.TimeDateStamp:#x}",
        f"characteristics {coff.Characteristics:#x}",
        f"pe32plus {'true' if optional.Magic == 0x20B else 'false'}",
        f"entry {optional.AddressOfEntryPoint:#x}",
        f"image_base {optional.ImageBase:#x}",
        f"section_alignment {optional.SectionAlignment:#x}",
        f"file_alignment {optional.FileAlignment:#x}",
        f"image_size {optional.SizeOfImage:#x}",
        f"headers_size {optional.SizeOfHeaders:#x}",
        f"checksum {optional.CheckSum:#x}",
        f"subsystem {optional.Subsystem:#x}",
        f"dll_characteristics {optional.DllCharacteristics:#x}",
    ]
    lines += [f"directory {d.VirtualAddress:#x} {d.Size:#x}" for d in optional.DATA_DIRECTORY]
    for s in pe.sections:
        name = text(s.Name.split(b"\0")[0])
        lines.append(
            f"section {name} {s.Misc_VirtualSize:#x} {s.VirtualAddress:#x} "
            f"{s.SizeOfRawData:#x} {s.PointerToRawData:#x} {s.Characteristics:#x}"
        )
    for library in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
        lines.append(f"library {text(library.dll)}")
        for it in library.imports:
            lines.append(f"ordinal {it.ordinal}" if it.import_by_ordinal else f"name {it.hint} {text(it.name)}")
    return lines


def main():
    program, folder = sys.argv[1:]
    counts, different = collections.Counter(), 0
    for path in sorted(pathlib.Path(folder).iterdir()):
        expected = dump(path)
        run = subprocess.run([program, str(path), "--dump"], capture_output=True, text=True)
        counts["files"] += 1
        counts[expected[0]] += 1
        counts["libraries"] += sum(line.startswith("library ") for line in expected)
        counts["functions"] += sum(line.startswith(("name ", "ordinal ")) for line in expected)
        counts["functions by ordinal"] += sum(line.startswith("ordinal ") for line in expected)
        found = run.stdout.splitlines()
        if run.returncode or found != expected:
            different += 1
            first = next((pair for pair in zip(expected, found) if pair[0] != pair[1]), "one is longer")
            print(f"DIFFERENT {path.name}: {run.stderr.strip()} {first}")
    print(dict(counts), "different:", different)
    sys.exit(different != 0 or not counts["files"])


main()
