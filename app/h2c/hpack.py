"""HPACK (RFC 7541) header block codec used by the h2c workbench.

The project deliberately restricts the accepted wire encoding:

* only the 61 static-table entries and a bounded dynamic table are used;
* indexed representation indices are limited to static-table entries 1..7
  when used from the static table (see ``STATIC_INDEX_LIMIT``);
* Huffman encoding is forbidden for header field strings;
* dynamic-table size updates must fit the current table size.

The decoder still performs full multi-stream dynamic-table bookkeeping so a
malformed or re-ordered capture can be reported precisely.
"""

from __future__ import annotations

from dataclasses import dataclass

#: Static table defined by RFC 7541 Appendix A.
STATIC_TABLE = [
    (":authority", ""),
    (":method", "GET"),
    (":method", "POST"),
    (":path", "/"),
    (":path", "/index.html"),
    (":scheme", "http"),
    (":scheme", "https"),
    (":status", "200"),
    (":status", "204"),
    (":status", "206"),
    (":status", "304"),
    (":status", "400"),
    (":status", "404"),
    (":status", "500"),
    ("accept-charset", ""),
    ("accept-encoding", "gzip, deflate"),
    ("accept-language", ""),
    ("accept-ranges", ""),
    ("accept", ""),
    ("access-control-allow-origin", ""),
    ("age", ""),
    ("allow", ""),
    ("authorization", ""),
    ("cache-control", ""),
    ("content-disposition", ""),
    ("content-encoding", ""),
    ("content-language", ""),
    ("content-length", ""),
    ("content-location", ""),
    ("content-range", ""),
    ("content-type", ""),
    ("cookie", ""),
    ("date", ""),
    ("etag", ""),
    ("expect", ""),
    ("expires", ""),
    ("from", ""),
    ("host", ""),
    ("if-match", ""),
    ("if-modified-since", ""),
    ("if-none-match", ""),
    ("if-range", ""),
    ("if-unmodified-since", ""),
    ("last-modified", ""),
    ("link", ""),
    ("location", ""),
    ("max-forwards", ""),
    ("proxy-authenticate", ""),
    ("proxy-authorization", ""),
    ("range", ""),
    ("referer", ""),
    ("refresh", ""),
    ("retry-after", ""),
    ("server", ""),
    ("set-cookie", ""),
    ("strict-transport-security", ""),
    ("transfer-encoding", ""),
    ("user-agent", ""),
    ("vary", ""),
    ("via", ""),
    ("www-authenticate", ""),
]

#: Static entries 1..7 are the pseudo-header entries this workbench emits.
STATIC_INDEX_LIMIT = 7

#: Architectural maximum (RFC 7541 §4.2).
MAX_TABLE_SIZE = 4096


class HpackError(ValueError):
    """Raised for malformed or policy-forbidden HPACK input."""


def encode_integer(value: int, prefix_bits: int, lead: int) -> bytes:
    """Encode ``value`` as an HPACK integer with the given prefix width."""
    if value < 0:
        raise HpackError("negative integer cannot be encoded")
    max_prefix = (1 << prefix_bits) - 1
    if value < max_prefix:
        return bytes([lead | value])
    out = bytearray([lead | max_prefix])
    value -= max_prefix
    while value >= 128:
        out.append((value % 128) | 0x80)
        value //= 128
    out.append(value)
    return bytes(out)


def decode_integer(buf: bytes, offset: int, prefix_bits: int) -> tuple[int, int]:
    """Decode an integer; return ``(value, next_offset)``."""
    if offset >= len(buf):
        raise HpackError("integer truncated inside header block")
    mask = (1 << prefix_bits) - 1
    value = buf[offset] & mask
    pos = offset + 1
    if value < mask:
        return value, pos
    shift = 0
    while True:
        if pos >= len(buf):
            raise HpackError("integer continuation truncated inside header block")
        byte = buf[pos]
        pos += 1
        value += (byte & 0x7F) << shift
        if not byte & 0x80:
            break
        shift += 7
        if shift > 28:
            raise HpackError("integer too large inside header block")
    return value, pos


def encode_string(text: str) -> bytes:
    """Encode a literal string without Huffman (high bit always clear)."""
    raw = text.encode("utf-8")
    return encode_integer(len(raw), 7, 0) + raw


def decode_string(buf: bytes, offset: int) -> tuple[str, int]:
    if offset >= len(buf):
        raise HpackError("string length truncated inside header block")
    huffman = bool(buf[offset] & 0x80)
    if huffman:
        raise HpackError("huffman-encoded header field is forbidden")
    length, pos = decode_integer(buf, offset, 7)
    end = pos + length
    if end > len(buf):
        raise HpackError("header string runs past end of header block")
    return buf[pos:end].decode("utf-8", errors="replace"), end


@dataclass
class DynamicTable:
    """RFC 7541 dynamic table with a bounded declared size."""

    max_size: int = MAX_TABLE_SIZE
    entries: list[tuple[str, str]] | None = None
    size: int = 0

    def __post_init__(self) -> None:
        if self.entries is None:
            self.entries = []

    @staticmethod
    def entry_size(name: str, value: str) -> int:
        return len(name.encode("utf-8")) + len(value.encode("utf-8")) + 32

    def _evict_to(self, target_size: int) -> None:
        while self.entries and self.size > target_size:
            name, value = self.entries.pop()
            self.size -= self.entry_size(name, value)

    def set_max_size(self, new_size: int) -> None:
        if new_size < 0 or new_size > MAX_TABLE_SIZE:
            raise HpackError("dynamic table size out of range")
        self.max_size = new_size
        self._evict_to(new_size)

    def add(self, name: str, value: str) -> None:
        entry_size = self.entry_size(name, value)
        if entry_size > self.max_size:
            # RFC 7541 §4.4: an entry larger than the table evicts everything.
            self.entries = []
            self.size = 0
            return
        self._evict_to(self.max_size - entry_size)
        self.entries.insert(0, (name, value))
        self.size += entry_size

    def get_dynamic(self, index: int) -> tuple[str, str]:
        if index < 1 or index > len(self.entries):
            raise HpackError("dynamic table index out of range")
        return self.entries[index - 1]


class Decoder:
    """Stateful header-block decoder sharing one dynamic table per connection."""

    def __init__(self, max_dynamic_size: int = MAX_TABLE_SIZE) -> None:
        self.table = DynamicTable(max_size=max_dynamic_size)

    def lookup(self, index: int) -> tuple[str, str]:
        if 1 <= index <= len(STATIC_TABLE):
            if index > STATIC_INDEX_LIMIT:
                raise HpackError(
                    f"static-table index {index} exceeds allowed limit "
                    f"1..{STATIC_INDEX_LIMIT}"
                )
            return STATIC_TABLE[index - 1]
        dynamic_index = index - len(STATIC_TABLE)
        if dynamic_index >= 1:
            return self.table.get_dynamic(dynamic_index)
        raise HpackError("HPACK index 0 is invalid in indexed representation")

    def decode(self, block: bytes) -> list[tuple[str, str]]:
        headers: list[tuple[str, str]] = []
        pos = 0
        n = len(block)
        while pos < n:
            byte = block[pos]
            if byte & 0x80:  # indexed header field
                index, pos = decode_integer(block, pos, 7)
                name, value = self.lookup(index)
                headers.append((name, value))
            elif byte & 0x40:  # literal with incremental indexing
                index, pos = decode_integer(block, pos, 6)
                if index:
                    name, _ = self.lookup(index)
                else:
                    name, pos = decode_string(block, pos)
                value, pos = decode_string(block, pos)
                self.table.add(name, value)
                headers.append((name, value))
            elif byte & 0x20:  # dynamic table size update
                new_size, pos = decode_integer(block, pos, 5)
                self.table.set_max_size(new_size)
            else:  # literal without indexing / never-indexed
                index, pos = decode_integer(block, pos, 4)
                if index:
                    name, _ = self.lookup(index)
                else:
                    name, pos = decode_string(block, pos)
                value, pos = decode_string(block, pos)
                headers.append((name, value))
        return headers


class Encoder:
    """Restricted encoder: no Huffman, bounded dynamic table, static 1..7."""

    def __init__(self, table_size: int = MAX_TABLE_SIZE) -> None:
        self.table = DynamicTable(max_size=min(table_size, MAX_TABLE_SIZE))
        self._dynamic: dict[tuple[str, str], int] = {}

    def _static_match(self, name: str, value: str) -> int | None:
        for i in (1, 2, 3, 4, 5, 6, 7):
            if STATIC_TABLE[i - 1] == (name, value):
                return i
        return None

    @staticmethod
    def _static_name_index(name: str) -> int | None:
        for i in (1, 2, 3, 4, 5, 6, 7):
            if STATIC_TABLE[i - 1][0] == name:
                return i
        return None

    def encode(self, headers: list[tuple[str, str]]) -> bytes:
        out = bytearray()
        for name, value in headers:
            static_index = self._static_match(name, value)
            if static_index is not None:
                out += encode_integer(static_index, 7, 0x80)
                continue
            key = (name, value)
            if key in self._dynamic:
                dynamic_index = self._dynamic[key]
                absolute = len(STATIC_TABLE) + dynamic_index
                out += encode_integer(absolute, 7, 0x80)
                continue
            entry_size = DynamicTable.entry_size(name, value)
            if entry_size <= self.table.max_size:
                name_index = self._static_name_index(name)
                if name_index is not None:
                    out += encode_integer(name_index, 6, 0x40)
                else:
                    out.append(0x40)
                    out += encode_string(name)
                out += encode_string(value)
                self.table.add(name, value)
                self._rebuild_index()
            else:  # too large for the dynamic table: never index
                name_index = self._static_name_index(name)
                if name_index is not None:
                    out += encode_integer(name_index, 4, 0x00)
                else:
                    out.append(0x00)
                    out += encode_string(name)
                out += encode_string(value)
        return bytes(out)

    def _rebuild_index(self) -> None:
        self._dynamic = {
            entry: i for i, entry in enumerate(self.table.entries, start=1)
        }
