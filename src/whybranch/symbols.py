"""Universal zero-dependency symbol map & binary symbol enrichment engine.

Supports loading symbols from 6 real-world sources without external packages:
  1. WhyBranch / IDA / Ghidra / Binary Ninja JSON symbol maps (including struct field annotations)
  2. x64dbg database JSON exports (`.dd64` / `.dd32`)
  3. MSVC / lld-link `.map` files
  4. GNU `nm` / `/proc/kallsyms` text symbol tables (`.nm`, `.sym`, `.syms`)
  5. Native Windows PE `.exe` / `.dll` Export Tables (pure Python `struct`)
  6. Native Linux/Unix ELF `.symtab` / `.dynsym` tables (pure Python `struct`)
"""

from __future__ import annotations

import bisect
import json
import re
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from whybranch.models import Trace


@dataclass(slots=True)
class SymbolEntry:
    """A resolved function or label symbol."""

    address: int  # RVA (when module-relative) or absolute address
    name: str
    size: int = 0
    module: str = ""  # Empty means applies to default/any module
    is_rva: bool = True


@dataclass
class SymbolTable:
    """Fast O(log N) address-to-symbol & struct-offset lookup table."""

    entries: list[SymbolEntry] = field(default_factory=list)
    struct_fields: dict[str, str] = field(default_factory=dict)  # e.g. "+0x44" or "[rcx+0x44]" -> "Item.is_ready"
    sources: list[str] = field(default_factory=list)
    _by_mod: dict[str, tuple[list[int], list[SymbolEntry]]] = field(default_factory=dict, repr=False)
    _indexed: bool = False

    def add(self, entry: SymbolEntry) -> None:
        self.entries.append(entry)
        self._indexed = False

    def merge(self, other: SymbolTable) -> None:
        self.entries.extend(other.entries)
        self.struct_fields.update(other.struct_fields)
        self.sources.extend(other.sources)
        self._indexed = False

    def _ensure_index(self) -> None:
        if self._indexed:
            return
        grouped: dict[str, list[SymbolEntry]] = {}
        for e in self.entries:
            key = e.module.lower()
            grouped.setdefault(key, []).append(e)
        self._by_mod = {}
        for mod_key, lst in grouped.items():
            lst.sort(key=lambda x: x.address)
            addrs = [x.address for x in lst]
            self._by_mod[mod_key] = (addrs, lst)
        self._indexed = True

    def lookup(self, *, address: int, offset: int | None, module: str = "") -> str:
        """Resolve an instruction's (module, offset/address) to `func+0xoff` or empty string."""
        self._ensure_index()
        mod_l = module.lower()
        candidates_keys = [mod_l, ""] if mod_l else [""]

        for mkey in candidates_keys:
            bucket = self._by_mod.get(mkey)
            if not bucket:
                continue
            addrs, entries = bucket
            # Try RVA offset first, then raw address
            for query, want_rva in ((offset, True), (address, False)):
                if query is None or query == 0:
                    continue
                idx = bisect.bisect_right(addrs, query) - 1
                if idx < 0:
                    continue
                sym = entries[idx]
                if want_rva and not sym.is_rva and offset is not None:
                    # Only match if address space matches
                    continue
                delta = query - sym.address
                max_span = sym.size if sym.size > 0 else 0x4000
                if 0 <= delta < max_span:
                    return f"{sym.name}+0x{delta:x}" if delta > 0 else sym.name
        return ""

    def annotate_expr(self, expr: str) -> str:
        """Annotate a memory expression like '[rcx+0x44]' with a known struct field name if present."""
        if not self.struct_fields or not expr:
            return expr
        key_l = expr.strip().lower()
        # Exact expression match (`[rcx+0x44]`)
        for k, field_name in self.struct_fields.items():
            kl = k.strip().lower()
            if kl == key_l:
                return f"{expr} /* {field_name} */"
        # Offset-suffix match (`+0x44` inside `[rcx+0x44]`)
        m = re.search(r"(\+\s*0x[0-9a-fA-F]+|\+\s*\d+)\s*\]", key_l)
        if m:
            off_raw = m.group(1).replace(" ", "")
            try:
                off_hex = f"+0x{int(off_raw[1:], 0):x}"
            except ValueError:
                off_hex = off_raw
            for k, field_name in self.struct_fields.items():
                kl = k.strip().lower().replace(" ", "")
                if kl == off_hex or kl == off_raw:
                    return f"{expr} /* {field_name} */"
        return expr

    def summary(self) -> dict[str, Any]:
        return {
            "symbol_count": len(self.entries),
            "struct_field_count": len(self.struct_fields),
            "sources": self.sources,
            "modules": sorted({e.module for e in self.entries if e.module}),
            "sample_symbols": [
                {"name": e.name, "address": f"0x{e.address:x}", "module": e.module, "size": e.size}
                for e in self.entries[:15]
            ],
            "struct_fields": dict(self.struct_fields),
        }


def _parse_int(val: Any, default: int = 0) -> int:
    if val is None:
        return default
    if isinstance(val, int):
        return val
    s = str(val).strip()
    if not s:
        return default
    try:
        if s.lower().startswith(("0x", "-0x")):
            return int(s, 16)
        return int(s, 16) if any(c in s.lower() for c in "abcdef") else int(s, 10)
    except ValueError:
        try:
            return int(s, 16)
        except ValueError:
            return default


def _ingest_structlens_struct(tbl: SymbolTable, st: dict[str, Any], default_mod: str) -> None:
    """Extract semantic field offsets and VTable method symbols from a StructLens struct dict."""
    sname = str(st.get("name", "Struct")).strip() or "Struct"
    for f in st.get("fields") or []:
        if not isinstance(f, dict):
            continue
        fname = str(f.get("name", "")).strip()
        if not fname or fname.startswith("pad_"):
            continue
        off = _parse_int(f.get("offset_int", f.get("offset", 0)))
        ftype = str(f.get("type", "")).strip()
        masks = f.get("observed_bitmasks") or []
        label = f"{sname}.{fname}"
        if ftype:
            label = f"{label}: {ftype}"
        if masks:
            label = f"{label} [masks={','.join(str(m) for m in masks[:3])}]"
        off_key = f"+0x{off:x}"
        # Don't overwrite a richer or earlier root struct binding unless unset
        if off_key not in tbl.struct_fields:
            tbl.struct_fields[off_key] = label

    for vt in st.get("vtables") or []:
        if not isinstance(vt, dict):
            continue
        for m in vt.get("methods") or []:
            if not isinstance(m, dict):
                continue
            mname = str(m.get("name") or m.get("symbol_name") or m.get("inferred_name") or "").strip()
            if not mname:
                continue
            full_name = f"{sname}::{mname}"
            mod_off = str(m.get("module_offset", "")).strip()
            if "+" in mod_off:
                mp, op = mod_off.split("+", 1)
                tbl.add(SymbolEntry(address=_parse_int(op), name=full_name, module=mp.strip(), is_rva=True))
            elif m.get("address") is not None:
                addr = _parse_int(m["address"])
                if addr:
                    tbl.add(SymbolEntry(address=addr, name=full_name, module=default_mod, is_rva=False))


def _parse_json_symbols(data: Any, default_mod: str = "") -> SymbolTable:
    tbl = SymbolTable()
    if isinstance(data, dict):
        mod = str(data.get("module", default_mod))

        # 1. StructLens ObjectGraph (`"structs": [...]`) or single ReconstructedStruct (`"fields": [...]`)
        if isinstance(data.get("structs"), list):
            # Walk in reverse so root struct (last in topological order) gets priority on field offsets
            for st in reversed(data["structs"]):
                if isinstance(st, dict):
                    _ingest_structlens_struct(tbl, st, mod)
        elif isinstance(data.get("fields"), list) and "name" in data:
            _ingest_structlens_struct(tbl, data, mod)

        # 2. StructLens capture bundle (`"format": "structlens-capture-v1"`, `"symbols": {"0x...": "name"}`)
        if data.get("format") == "structlens-capture-v1" and isinstance(data.get("symbols"), dict):
            for addr_s, sym_name in data["symbols"].items():
                addr = _parse_int(addr_s)
                if addr:
                    tbl.add(SymbolEntry(address=addr, name=str(sym_name), module=mod, is_rva=(addr < 0x10000000)))

        # 3. Struct fields map (`"structs": {"+0x44": "ItemState.is_ready"}` or `"fields": {...}`)
        for fk in ("structs", "fields", "struct_fields"):
            fdict = data.get(fk)
            if isinstance(fdict, dict):
                for k, v in fdict.items():
                    tbl.struct_fields[str(k)] = str(v)

        # 4. x64dbg .dd64 / .dd32 format (`labels`: [{"module": ..., "address": "0x...", "text": "..."}])
        if isinstance(data.get("labels"), list):
            for lbl in data["labels"]:
                if not isinstance(lbl, dict):
                    continue
                name = str(lbl.get("text", lbl.get("name", ""))).strip()
                if not name:
                    continue
                addr = _parse_int(lbl.get("address", lbl.get("rva", 0)))
                lmod = str(lbl.get("module", mod))
                tbl.add(SymbolEntry(address=addr, name=name, module=lmod, is_rva=True))

        # 5. Standard functions/symbols list
        for lk in ("functions", "symbols"):
            flist = data.get(lk)
            if isinstance(flist, list):
                for item in flist:
                    if not isinstance(item, dict):
                        continue
                    name = str(item.get("name", item.get("symbol", ""))).strip()
                    if not name:
                        continue
                    is_rva = "rva" in item or "offset" in item or bool(item.get("is_rva", True))
                    raw_addr = item.get("rva", item.get("offset", item.get("address", item.get("addr", 0))))
                    addr = _parse_int(raw_addr)
                    size = _parse_int(item.get("size", 0))
                    imod = str(item.get("module", mod))
                    tbl.add(SymbolEntry(address=addr, name=name, size=size, module=imod, is_rva=is_rva))

        # 6. Flat dict fallback: `{"0x105c": "verify_crc", "parser.exe+0x1200": "err_handler"}`
        if not tbl.entries and not tbl.struct_fields:
            for k, v in data.items():
                if not isinstance(v, str):
                    continue
                if "+" in k:
                    m_part, off_part = k.split("+", 1)
                    tbl.add(SymbolEntry(address=_parse_int(off_part), name=v, module=m_part.strip(), is_rva=True))
                else:
                    addr = _parse_int(k)
                    tbl.add(SymbolEntry(address=addr, name=v, module=mod, is_rva=(addr < 0x10000000)))
    elif isinstance(data, list):
        for item in data:
            if not isinstance(item, dict):
                continue
            if isinstance(item.get("fields"), list) and "name" in item:
                _ingest_structlens_struct(tbl, item, default_mod)
                continue
            name = str(item.get("name", item.get("symbol", ""))).strip()
            if not name:
                continue
            addr = _parse_int(item.get("rva", item.get("offset", item.get("address", item.get("addr", 0)))))
            size = _parse_int(item.get("size", 0))
            imod = str(item.get("module", default_mod))
            is_rva = "rva" in item or "offset" in item or addr < 0x10000000
            tbl.add(SymbolEntry(address=addr, name=name, size=size, module=imod, is_rva=is_rva))
    return tbl


# MSVC / lld-link .map line: ` 0001:00001930       can_use_item               0000000140002930 f   item.obj`
_MSVC_MAP_RE = re.compile(
    r"^\s*[0-9a-fA-F]{4}:[0-9a-fA-F]{8}\s+(?P<name>\S+)\s+(?P<rva_base>[0-9a-fA-F]{8,16})\b"
)
_MSVC_PREF_BASE_RE = re.compile(r"Preferred load address is\s+([0-9a-fA-F]+)", re.IGNORECASE)

# GNU nm / kallsyms line: `000000000000105c T parse_header` or `00005555555551a0 0000000000000040 T check_feature`
_NM_LINE_RE = re.compile(
    r"^(?P<addr>[0-9a-fA-F]{4,16})(?:\s+(?P<size>[0-9a-fA-F]{1,16}))?\s+[tTwWdDbBrRnNaA]\s+(?P<name>\S+)"
)


def _parse_text_symbols(text: str, default_mod: str = "") -> SymbolTable:
    tbl = SymbolTable()
    pref_base = 0
    m_base = _MSVC_PREF_BASE_RE.search(text)
    if m_base:
        pref_base = int(m_base.group(1), 16)

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        mm = _MSVC_MAP_RE.match(raw_line)
        if mm:
            addr = int(mm.group("rva_base"), 16)
            name = mm.group("name")
            if pref_base and addr >= pref_base:
                tbl.add(SymbolEntry(address=addr - pref_base, name=name, module=default_mod, is_rva=True))
            else:
                tbl.add(SymbolEntry(address=addr, name=name, module=default_mod, is_rva=False))
            continue

        mn = _NM_LINE_RE.match(line)
        if mn:
            addr = int(mn.group("addr"), 16)
            size = int(mn.group("size"), 16) if mn.group("size") else 0
            name = mn.group("name")
            tbl.add(SymbolEntry(address=addr, name=name, size=size, module=default_mod, is_rva=(addr < 0x10000000)))
            continue
    return tbl


def _read_cstr(data: bytes, offset: int) -> str:
    if offset < 0 or offset >= len(data):
        return ""
    end = data.find(b"\x00", offset)
    if end == -1:
        end = min(len(data), offset + 256)
    return data[offset:end].decode("utf-8", errors="replace")


def _parse_pe_exports(data: bytes, mod_name: str) -> SymbolTable:
    """Parse Windows PE32 / PE32+ Export Directory Table using pure Python struct."""
    tbl = SymbolTable()
    if len(data) < 0x40 or data[:2] != b"MZ":
        return tbl
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_off + 24 > len(data) or data[pe_off : pe_off + 4] != b"PE\x00\x00":
        return tbl

    num_sections = struct.unpack_from("<H", data, pe_off + 6)[0]
    opt_size = struct.unpack_from("<H", data, pe_off + 20)[0]
    opt_off = pe_off + 24
    if opt_off + 2 > len(data):
        return tbl
    magic = struct.unpack_from("<H", data, opt_off)[0]
    if magic == 0x20B:  # PE32+
        exp_dir_off = opt_off + 112
    elif magic == 0x10B:  # PE32
        exp_dir_off = opt_off + 96
    else:
        return tbl

    if exp_dir_off + 8 > len(data):
        return tbl
    exp_rva, exp_size = struct.unpack_from("<II", data, exp_dir_off)
    if exp_rva == 0 or exp_size == 0:
        return tbl

    # Read section headers to convert RVA -> raw file offset
    sec_off = opt_off + opt_size
    sections: list[tuple[int, int, int]] = []  # (vaddr, vsize, raw_ptr)
    for i in range(num_sections):
        so = sec_off + i * 40
        if so + 40 > len(data):
            break
        vsize, vaddr, raw_size, raw_ptr = struct.unpack_from("<IIII", data, so + 8)
        sections.append((vaddr, max(vsize, raw_size), raw_ptr))

    def rva_to_off(rva: int) -> int:
        for va, sz, rp in sections:
            if va <= rva < va + sz:
                return rp + (rva - va)
        return -1

    dir_file_off = rva_to_off(exp_rva)
    if dir_file_off < 0 or dir_file_off + 40 > len(data):
        return tbl

    num_names = struct.unpack_from("<I", data, dir_file_off + 24)[0]
    addr_funcs_rva = struct.unpack_from("<I", data, dir_file_off + 28)[0]
    addr_names_rva = struct.unpack_from("<I", data, dir_file_off + 32)[0]
    addr_ords_rva = struct.unpack_from("<I", data, dir_file_off + 36)[0]

    funcs_off = rva_to_off(addr_funcs_rva)
    names_off = rva_to_off(addr_names_rva)
    ords_off = rva_to_off(addr_ords_rva)
    if funcs_off < 0 or names_off < 0 or ords_off < 0:
        return tbl

    for i in range(min(num_names, 100_000)):
        if names_off + i * 4 + 4 > len(data) or ords_off + i * 2 + 2 > len(data):
            break
        name_rva = struct.unpack_from("<I", data, names_off + i * 4)[0]
        ordinal = struct.unpack_from("<H", data, ords_off + i * 2)[0]
        if funcs_off + ordinal * 4 + 4 > len(data):
            break
        func_rva = struct.unpack_from("<I", data, funcs_off + ordinal * 4)[0]
        name_off = rva_to_off(name_rva)
        if name_off >= 0:
            fname = _read_cstr(data, name_off)
            if fname:
                tbl.add(SymbolEntry(address=func_rva, name=fname, module=mod_name, is_rva=True))
    return tbl


def _parse_elf_symbols(data: bytes, mod_name: str) -> SymbolTable:
    """Parse ELF32 / ELF64 little-endian .symtab and .dynsym sections using pure Python struct."""
    tbl = SymbolTable()
    if len(data) < 64 or data[:4] != b"\x7fELF":
        return tbl
    ei_class = data[4]  # 1 = 32-bit, 2 = 64-bit
    ei_data = data[5]   # 1 = little-endian, 2 = big-endian
    endian = "<" if ei_data == 1 else ">"

    if ei_class == 2:  # ELF64
        e_shoff = struct.unpack_from(f"{endian}Q", data, 40)[0]
        e_shentsize, e_shnum = struct.unpack_from(f"{endian}HH", data, 58)
        sh_fmt = f"{endian}IIQQQQIIQQ"
        sym_fmt = f"{endian}IBBHQQ"
        sym_size_default = 24
    elif ei_class == 1:  # ELF32
        e_shoff = struct.unpack_from(f"{endian}I", data, 32)[0]
        e_shentsize, e_shnum = struct.unpack_from(f"{endian}HH", data, 46)
        sh_fmt = f"{endian}IIIIIIIIII"
        sym_fmt = f"{endian}IIIBBH"
        sym_size_default = 16
    else:
        return tbl

    if e_shoff == 0 or e_shnum == 0 or e_shoff + e_shentsize * e_shnum > len(data):
        return tbl

    sections = []
    for i in range(e_shnum):
        so = e_shoff + i * e_shentsize
        fields = struct.unpack_from(sh_fmt, data, so)
        # fields: (sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_info, sh_addralign, sh_entsize)
        sections.append(fields)

    for sh in sections:
        sh_type, sh_offset, sh_size, sh_link, sh_entsize = sh[1], sh[4], sh[5], sh[6], sh[9]
        if sh_type not in (2, 11):  # SHT_SYMTAB=2, SHT_DYNSYM=11
            continue
        if sh_link >= len(sections):
            continue
        str_sec = sections[sh_link]
        str_off, str_size = str_sec[4], str_sec[5]
        strtab = data[str_off : str_off + str_size]
        entsize = sh_entsize or sym_size_default
        count = sh_size // entsize
        for k in range(count):
            eo = sh_offset + k * entsize
            if eo + entsize > len(data):
                break
            if ei_class == 2:
                st_name, st_info, _st_other, st_shndx, st_value, st_size = struct.unpack_from(sym_fmt, data, eo)
            else:
                st_name, st_value, st_size, st_info, _st_other, st_shndx = struct.unpack_from(sym_fmt, data, eo)
            if st_shndx == 0 or st_value == 0 or st_name == 0:
                continue
            sym_type = st_info & 0x0F
            if sym_type not in (0, 2):  # STT_NOTYPE=0, STT_FUNC=2
                continue
            name = _read_cstr(strtab, st_name)
            if name:
                tbl.add(
                    SymbolEntry(
                        address=st_value,
                        name=name,
                        size=st_size,
                        module=mod_name,
                        is_rva=(st_value < 0x10000000),
                    )
                )
    return tbl


_C_STRUCT_BLOCK_RE = re.compile(
    r"(?:typedef\s+)?struct\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{([^}]*)\}",
    re.S,
)
_C_FIELD_WITH_OFFSET_COMMENT_RE = re.compile(
    r"^\s*([A-Za-z0-9_:<>*\s]+?)\s+([A-Za-z_][A-Za-z0-9_]*)(?:\s*\[\s*(\d+)\s*\])?\s*;\s*//\s*(?:0x)?([0-9a-fA-F]+)\b"
)
_C_PLAIN_FIELD_RE = re.compile(
    r"^\s*(?:const\s+)?([A-Za-z0-9_:<>*\s]+?)\s+([A-Za-z_][A-Za-z0-9_]*)(?:\s*\[\s*(\d+)\s*\])?\s*;"
)
_C_TYPE_SIZES: dict[str, tuple[int, int]] = {
    "bool": (1, 1), "char": (1, 1), "int8_t": (1, 1), "uint8_t": (1, 1), "byte": (1, 1),
    "short": (2, 2), "int16_t": (2, 2), "uint16_t": (2, 2),
    "int": (4, 4), "unsigned int": (4, 4), "int32_t": (4, 4), "uint32_t": (4, 4), "float": (4, 4), "dword": (4, 4),
    "int64_t": (8, 8), "uint64_t": (8, 8), "double": (8, 8), "size_t": (8, 8), "uintptr_t": (8, 8), "qword": (8, 8),
    "vec2": (8, 4), "vec3": (12, 4), "vec4": (16, 4), "mat4x4": (64, 4),
}


def _parse_c_header_structs(text: str) -> SymbolTable:
    """Parse StructLens C++20 headers (with `// 0x0018` offsets) or plain C structs into field offset annotations."""
    tbl = SymbolTable()
    for sm in _C_STRUCT_BLOCK_RE.finditer(text):
        sname = sm.group(1)
        if sname.endswith("_VTable"):
            continue
        body = sm.group(2)
        cur_off = 0
        for raw_line in body.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("//") or line.startswith("/*"):
                continue
            mc = _C_FIELD_WITH_OFFSET_COMMENT_RE.match(line)
            if mc:
                ftype = " ".join(mc.group(1).split())
                fname = mc.group(2)
                off = int(mc.group(4), 16)
                if not fname.startswith("pad_"):
                    tbl.struct_fields.setdefault(f"+0x{off:x}", f"{sname}.{fname}: {ftype}")
                cur_off = off
                continue

            mp = _C_PLAIN_FIELD_RE.match(line)
            if mp:
                ftype = " ".join(mp.group(1).split())
                fname = mp.group(2)
                arr_n = int(mp.group(3)) if mp.group(3) else 1
                if "*" in ftype:
                    sz, align = 8, 8
                else:
                    sz, align = _C_TYPE_SIZES.get(ftype.lower(), (4, 4))
                cur_off = (cur_off + align - 1) & ~(align - 1)
                if not fname.startswith("pad_"):
                    tbl.struct_fields.setdefault(f"+0x{cur_off:x}", f"{sname}.{fname}: {ftype}")
                cur_off += sz * arr_n
    return tbl


def load_symbols(paths: list[str | Path]) -> SymbolTable:
    """Load and merge one or more symbol sources (JSON, StructLens, C/C++ headers, x64dbg .dd64, .map, nm, PE, ELF)."""
    merged = SymbolTable()
    for p_in in paths:
        p = Path(p_in)
        if not p.exists():
            raise FileNotFoundError(f"Symbol source not found: {p}")
        raw = p.read_bytes()
        mod_guess = p.name if p.suffix.lower() in (".exe", ".dll", ".so", ".elf", ".dylib") else ""

        if raw[:2] == b"MZ":
            sub = _parse_pe_exports(raw, mod_guess)
        elif raw[:4] == b"\x7fELF":
            sub = _parse_elf_symbols(raw, mod_guess)
        else:
            text = raw.decode("utf-8", errors="replace")
            stripped = text.lstrip()
            if stripped.startswith("{") or stripped.startswith("["):
                sub = _parse_json_symbols(json.loads(stripped), default_mod=mod_guess)
            elif p.suffix.lower() in (".h", ".hpp", ".hh", ".hxx") or "struct " in text:
                sub = _parse_c_header_structs(text)
                if not sub.struct_fields:
                    sub = _parse_text_symbols(text, default_mod=mod_guess)
            else:
                sub = _parse_text_symbols(text, default_mod=mod_guess)
        sub.sources.append(str(p))
        merged.merge(sub)
    return merged


def enrich_trace_with_symbols(trace: Trace, table: SymbolTable) -> int:
    """Enrich a Trace's events with function symbols and struct-field memory annotations.

    Returns the number of events enriched.
    """
    if not table.entries and not table.struct_fields:
        return 0

    enriched = 0
    for ev in trace.events:
        if ev.is_source:
            continue
        changed = False
        if not ev.symbol:
            resolved = table.lookup(address=ev.address, offset=ev.offset, module=ev.module)
            if resolved:
                ev.symbol = resolved
                if ev.event_kind == "bb" and ev.disasm.startswith("basic_block "):
                    ev.disasm = f"basic_block {resolved} ({ev.operands})"
                changed = True
        if table.struct_fields:
            for mem in ev.mem_reads + ev.mem_writes:
                if mem.expr and "/*" not in mem.expr:
                    ann = table.annotate_expr(mem.expr)
                    if ann != mem.expr:
                        mem.expr = ann
                        changed = True
        if changed:
            enriched += 1
    return enriched
