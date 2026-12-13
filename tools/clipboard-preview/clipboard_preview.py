"""Local, opt-in clipboard format previews. No operating-system or network I/O."""
import struct
import unicodedata
import zlib

MAX_PNG = 4 * 1024 * 1024
MAX_PIXELS = 1024 * 1024
MAX_CHUNKS = 512
MAX_FILES = 32
MAX_FILE = 16 * 1024 * 1024
MAX_BATCH = 32 * 1024 * 1024
_SIG = b"\x89PNG\r\n\x1a\n"
_DEV = {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"} | {
    prefix + n for prefix in ("COM", "LPT") for n in "123456789¹²³"
}


def _permission(enabled):
    if enabled is not True:
        raise PermissionError("Local preview requires explicit opt-in")


def image_preview(png, *, enabled=False):
    """Summarize an explicit in-memory, minimal 8-bit RGBA PNG; never return pixels."""
    _permission(enabled)
    if type(png) is not bytes or len(png) > MAX_PNG or not png.startswith(_SIG):
        raise ValueError("Expected a bounded PNG byte string")
    i, count, width, height, compressed = len(_SIG), 0, 0, 0, bytearray()
    while i + 12 <= len(png) and count < MAX_CHUNKS:
        length, kind = struct.unpack_from(">I4s", png, i)
        start = i + 8
        end = start + length
        if end + 4 > len(png) or zlib.crc32(png[i+4:end]) != int.from_bytes(png[end:end+4], "big"):
            raise ValueError("Invalid PNG chunk bounds or checksum")
        payload = png[start:end]
        i, count = end + 4, count + 1
        if count == 1 and kind == b"IHDR" and length == 13:
            width, height, depth, colour, comp, filt, interlace = struct.unpack(">IIBBBBB", payload)
            if not width or not height or width * height > MAX_PIXELS or (
                    depth, colour, comp, filt, interlace) != (8, 6, 0, 0, 0):
                raise ValueError("Unsupported dimensions or PNG encoding")
        elif width and kind == b"IDAT":
            compressed.extend(payload)
        elif width and kind == b"IEND" and not length and i == len(png) and compressed:
            stride = 1 + width * 4
            expected = height * stride
            decoder = zlib.decompressobj()
            try:
                decoded = decoder.decompress(compressed, expected + 1)
            except zlib.error as exc:
                raise ValueError("Invalid image data") from exc
            if (len(decoded) != expected or not decoder.eof or decoder.unused_data or
                    decoder.unconsumed_tail or any(decoded[j] > 4 for j in range(0, expected, stride))):
                raise ValueError("Invalid scanline layout")
            return {"format": "image/png", "width": width, "height": height, "size": len(png)}
        else:
            # Deliberately narrow: no embedded text, profiles, animation, or palettes.
            raise ValueError("Unsupported PNG chunk or order")
    raise ValueError("Incomplete image or chunk limit exceeded")


def file_list_preview(items, *, enabled=False):
    """Accept explicit (display basename, declared size) pairs, not paths or file handles."""
    _permission(enabled)
    if type(items) not in (list, tuple) or not 1 <= len(items) <= MAX_FILES:
        raise ValueError("Invalid number of items")
    files, seen, total = [], set(), 0
    for item in items:
        if type(item) not in (tuple, list) or len(item) != 2:
            raise ValueError("Expected (display name, size)")
        name, size = item
        if type(name) is not str or not 0 < len(name) <= 255:
            raise ValueError("Invalid display name")
        name = unicodedata.normalize("NFC", name)
        if (name in {".", ".."} or name.startswith((".", " ")) or name.endswith((".", " ")) or
                any(not (c.isalnum() or c in " _-.()") for c in name) or
                name.split(".", 1)[0].rstrip().upper() in _DEV or len(name.encode("utf-8")) > 255):
            raise ValueError("Expected a portable, plain display basename")
        key = unicodedata.normalize("NFKC", name).casefold()
        if any(c in key for c in '/\\:') or key.split(".", 1)[0].rstrip().upper() in _DEV or key in seen:
            raise ValueError("Ambiguous display name")
        if type(size) is not int or not 0 <= size <= MAX_FILE or total + size > MAX_BATCH:
            raise ValueError("Invalid declared size")
        files.append({"display_name": name, "declared_size": size})
        seen.add(key)
        total += size
    return {"format": "local/file-list-preview", "count": len(files), "declared_bytes": total, "files": files}
