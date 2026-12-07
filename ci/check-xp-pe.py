"""Check the PE loader target of a Windows XP (x86) release executable."""

import struct
import sys
from pathlib import Path


def check(data):
    if len(data) < 64 or data[:2] != b"MZ":
        raise ValueError("missing DOS header")
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    optional = pe + 24
    if data[pe:pe + 4] != b"PE\0\0" or len(data) < optional:
        raise ValueError("missing PE header")
    machine = struct.unpack_from("<H", data, pe + 4)[0]
    size = struct.unpack_from("<H", data, pe + 20)[0]
    if size < 52 or len(data) < optional + size:
        raise ValueError("truncated PE optional header")
    magic = struct.unpack_from("<H", data, optional)[0]
    version = struct.unpack_from("<HH", data, optional + 48)
    if (machine, magic, version) != (0x14C, 0x10B, (5, 1)):
        raise ValueError(f"expected i386 PE32 subsystem 5.1, found machine "
                         f"{machine:#x}, magic {magic:#x}, subsystem {version[0]}.{version[1]}")


if __name__ == "__main__":
    try:
        check(Path(sys.argv[1]).read_bytes())
    except (OSError, ValueError) as error:
        sys.exit(str(error))
