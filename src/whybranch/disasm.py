"""Architecture-aware instruction classifier, operand extractor, and optional Capstone bridge.

Zero external dependencies are required. If `capstone` is installed, raw machine-code
bytes (e.g. from x64dbg binary traces) can also be disassembled automatically.
"""

from __future__ import annotations

import re
from typing import Any

# --- x86 / x86-64 conditional jump mnemonics ---
X86_COND_BRANCHES = frozenset({
    "je", "jne", "jz", "jnz",
    "jg", "jge", "jl", "jle", "jnle", "jnl", "jnge", "jng",
    "ja", "jae", "jb", "jbe", "jnbe", "jnb", "jnae", "jna",
    "js", "jns", "jo", "jno", "jp", "jpe", "jnp", "jpo",
    "jc", "jnc", "jcxz", "jecxz", "jrcxz",
    "loop", "loope", "loopne", "loopz", "loopnz",
})

X86_UNCOND_BRANCHES = frozenset({"jmp", "call", "ret", "retn", "retf", "iret", "iretq", "syscall", "sysret"})

X86_COMPARE_MNEMONICS = frozenset({
    "cmp", "test", "ucomiss", "ucomisd", "comiss", "comisd",
    "cmpxchg", "bt", "bts", "btr", "btc", "ptest", "vptest",
    "sub", "sbb", "add", "and", "or", "xor", "dec", "inc", "neg",
})

X86_STRONG_COMPARE = frozenset({
    "cmp", "test", "ucomiss", "ucomisd", "comiss", "comisd", "bt", "ptest", "vptest",
})

# --- ARM / ARM64 conditional branch & compare mnemonics ---
ARM_COND_BRANCHES = frozenset({
    "beq", "bne", "bcs", "bhs", "bcc", "blo", "bmi", "bpl",
    "bvs", "bvc", "bhi", "bls", "bge", "blt", "bgt", "ble",
    "b.eq", "b.ne", "b.cs", "b.hs", "b.cc", "b.lo", "b.mi", "b.pl",
    "b.vs", "b.vc", "b.hi", "b.ls", "b.ge", "b.lt", "b.gt", "b.le",
    "cbz", "cbnz", "tbz", "tbnz",
})

ARM_COMPARE_MNEMONICS = frozenset({
    "cmp", "cmn", "tst", "teq", "fcmp", "fcmpe",
    "subs", "adds", "ands", "bics", "ccmp", "ccmn",
})

# --- RISC-V conditional branches ---
RISCV_COND_BRANCHES = frozenset({
    "beq", "bne", "blt", "bge", "bltu", "bgeu",
    "beqz", "bnez", "blez", "bgez", "bltz", "bgtz",
    "c.beqz", "c.bnez",
})

ALL_COND_BRANCHES = X86_COND_BRANCHES | ARM_COND_BRANCHES | RISCV_COND_BRANCHES
ALL_COMPARE_MNEMONICS = X86_COMPARE_MNEMONICS | ARM_COMPARE_MNEMONICS
ALL_STRONG_COMPARE = X86_STRONG_COMPARE | {"cmp", "cmn", "tst", "fcmp", "fcmpe", "subs", "ands", "ccmp"}

# Map sub-registers to canonical 64-bit parent register for state correlation & back-slicing
X86_REG_CANONICAL: dict[str, str] = {}
_X86_FAMILIES = [
    ("rax", ("rax", "eax", "ax", "al", "ah")),
    ("rbx", ("rbx", "ebx", "bx", "bl", "bh")),
    ("rcx", ("rcx", "ecx", "cx", "cl", "ch")),
    ("rdx", ("rdx", "edx", "dx", "dl", "dh")),
    ("rsi", ("rsi", "esi", "si", "sil")),
    ("rdi", ("rdi", "edi", "di", "dil")),
    ("rbp", ("rbp", "ebp", "bp", "bpl")),
    ("rsp", ("rsp", "esp", "sp", "spl")),
    ("rip", ("rip", "eip", "ip")),
    ("rflags", ("rflags", "eflags", "flags")),
]
for _canon, _aliases in _X86_FAMILIES:
    for _a in _aliases:
        X86_REG_CANONICAL[_a] = _canon
for _i in range(8, 16):
    _canon = f"r{_i}"
    for _suf in ("", "d", "w", "b"):
        X86_REG_CANONICAL[f"r{_i}{_suf}"] = _canon
for _i in range(0, 32):
    X86_REG_CANONICAL[f"xmm{_i}"] = f"xmm{_i}"
    X86_REG_CANONICAL[f"ymm{_i}"] = f"xmm{_i}"

ARM64_REG_CANONICAL: dict[str, str] = {"sp": "sp", "lr": "x30", "fp": "x29", "pc": "pc", "nzcv": "nzcv"}
for _i in range(0, 31):
    ARM64_REG_CANONICAL[f"x{_i}"] = f"x{_i}"
    ARM64_REG_CANONICAL[f"w{_i}"] = f"x{_i}"

ALL_REG_NAMES = set(X86_REG_CANONICAL.keys()) | set(ARM64_REG_CANONICAL.keys())

# x86-64 RFLAGS bit definitions
RFLAGS_BITS = {
    "CF": 0,
    "PF": 2,
    "AF": 4,
    "ZF": 6,
    "SF": 7,
    "OF": 11,
}

# Branch condition semantics for clear English explanation
BRANCH_COND_DESC: dict[str, str] = {
    "je": "equal (ZF=1)",
    "jz": "zero (ZF=1)",
    "jne": "not equal (ZF=0)",
    "jnz": "non-zero (ZF=0)",
    "jg": "signed greater (ZF=0 & SF=OF)",
    "jnle": "signed greater (ZF=0 & SF=OF)",
    "jge": "signed greater-or-equal (SF=OF)",
    "jnl": "signed greater-or-equal (SF=OF)",
    "jl": "signed less (SF!=OF)",
    "jnge": "signed less (SF!=OF)",
    "jle": "signed less-or-equal (ZF=1 | SF!=OF)",
    "jng": "signed less-or-equal (ZF=1 | SF!=OF)",
    "ja": "unsigned above (CF=0 & ZF=0)",
    "jae": "unsigned above-or-equal (CF=0)",
    "jb": "unsigned below (CF=1)",
    "jbe": "unsigned below-or-equal (CF=1 | ZF=1)",
    "js": "negative/sign set (SF=1)",
    "jns": "non-negative (SF=0)",
    "b.eq": "equal (Z=1)",
    "b.ne": "not equal (Z=0)",
    "b.gt": "signed greater",
    "b.ge": "signed greater-or-equal",
    "b.lt": "signed less",
    "b.le": "signed less-or-equal",
    "cbz": "register is zero",
    "cbnz": "register is non-zero",
    "tbz": "test bit is zero",
    "tbnz": "test bit is non-zero",
}

_MEM_BRACKET_RE = re.compile(r"\[([^\]]+)\]")
_IDENT_RE = re.compile(r"\b([a-zA-Z_][a-zA-Z0-9_.]*)\b")
_HEX_TARGET_RE = re.compile(r"(?:0x)?([0-9a-fA-F]{4,16})\b")
_PYTHON_BRANCH_RE = re.compile(r"^\s*(if|elif|while|for|match|case|except|assert)\b")

_PYTHON_KEYWORDS = frozenset({
    "False", "None", "True", "and", "as", "assert", "async", "await", "break",
    "class", "continue", "def", "del", "elif", "else", "except", "finally",
    "for", "from", "global", "if", "import", "in", "is", "lambda", "nonlocal",
    "not", "or", "pass", "raise", "return", "try", "while", "with", "yield",
    "len", "int", "str", "float", "bool", "list", "dict", "set", "tuple",
    "isinstance", "hasattr", "getattr", "range", "print", "any", "all",
})


def split_disasm(disasm: str) -> tuple[str, str]:
    """Split a disassembly string like 'cmp byte ptr [rcx+0x44], 1' into (mnemonic, operands)."""
    text = disasm.strip()
    if not text:
        return "", ""
    # Strip trailing comments (`; ...` or `# ...`)
    for sep in (";", "#"):
        if sep in text and not text.startswith(("if ", "elif ", "while ", "return ")):
            text = text.split(sep, 1)[0].strip()
    parts = text.split(None, 1)
    mnemonic = parts[0].lower()
    operands = parts[1].strip() if len(parts) > 1 else ""
    return mnemonic, operands


def is_conditional_branch(mnemonic: str, disasm: str = "") -> bool:
    m = mnemonic.lower().strip()
    if m in ALL_COND_BRANCHES:
        return True
    if m in ("line", "branch", "") and disasm:
        return bool(_PYTHON_BRANCH_RE.match(disasm))
    return False


def is_compare_or_test(mnemonic: str, strong_only: bool = False) -> bool:
    m = mnemonic.lower().strip()
    if strong_only:
        return m in ALL_STRONG_COMPARE
    return m in ALL_COMPARE_MNEMONICS


def is_call_instruction(mnemonic: str) -> bool:
    return mnemonic.lower().strip() in {"call", "bl", "blr", "jal", "jalr"}


def is_return_instruction(mnemonic: str) -> bool:
    return mnemonic.lower().strip() in {"ret", "retn", "retf", "retq", "bx", "eret"}


def canonical_reg(reg: str, arch: str = "x86_64") -> str:
    r = reg.lower().strip().lstrip("%$")
    if arch.startswith("arm") or arch == "aarch64":
        return ARM64_REG_CANONICAL.get(r, r)
    return X86_REG_CANONICAL.get(r, ARM64_REG_CANONICAL.get(r, r))


def extract_registers_from_operands(operands: str, arch: str = "x86_64") -> list[str]:
    """Extract canonical register names referenced in an instruction's operands."""
    found: list[str] = []
    seen: set[str] = set()
    for match in _IDENT_RE.finditer(operands.lower()):
        tok = match.group(1)
        if tok in ("byte", "word", "dword", "qword", "xmmword", "ptr", "offset", "short", "near", "far"):
            continue
        if tok in ALL_REG_NAMES:
            canon = canonical_reg(tok, arch)
            if canon not in seen:
                seen.add(canon)
                found.append(canon)
    return found


def extract_mem_expressions(operands: str) -> list[str]:
    """Extract memory bracket expressions like '[rcx+0x44]' from instruction operands."""
    return [f"[{m.group(1).strip()}]" for m in _MEM_BRACKET_RE.finditer(operands)]


def extract_dest_register(mnemonic: str, operands: str, arch: str = "x86_64") -> str | None:
    """Return canonical destination register written by an instruction (Intel / ARM syntax)."""
    m = mnemonic.lower().strip()
    if m in ALL_COND_BRANCHES or m in X86_UNCOND_BRANCHES or m in ALL_STRONG_COMPARE:
        return None
    if not operands:
        return None
    first_op = operands.split(",", 1)[0].strip()
    if "[" in first_op:
        return None  # Memory destination (store)
    tok = first_op.lower().strip().lstrip("%$")
    if tok in ALL_REG_NAMES:
        return canonical_reg(tok, arch)
    return None


def extract_source_identifiers(code_line: str) -> list[str]:
    """Extract variable identifiers from a Python/C source condition line."""
    found: list[str] = []
    seen: set[str] = set()
    for match in _IDENT_RE.finditer(code_line):
        ident = match.group(1)
        root = ident.split(".", 1)[0]
        if root in _PYTHON_KEYWORDS or ident in _PYTHON_KEYWORDS:
            continue
        if ident not in seen:
            seen.add(ident)
            found.append(ident)
        if root != ident and root not in seen:
            seen.add(root)
            found.append(root)
    return found


def parse_branch_target_address(operands: str) -> int | None:
    """Best-effort parse of a jump target address from branch operands."""
    m = _HEX_TARGET_RE.search(operands)
    if not m:
        return None
    try:
        return int(m.group(1), 16)
    except ValueError:
        return None


def classify_branch_outcome(
    branch_addr: int,
    branch_operands: str,
    branch_raw_bytes: str,
    next_addr: int,
    branch_mnemonic: str = "",
) -> str:
    """Determine whether a branch jumped (taken) or fell through (not taken)."""
    if branch_addr == 0 or next_addr == 0:
        return ""
    target = parse_branch_target_address(branch_operands)
    if target is not None and next_addr == target:
        return "jumped"
    # Estimate instruction length from raw_bytes if available
    if branch_raw_bytes:
        clean_hex = branch_raw_bytes.replace(" ", "")
        insn_len = len(clean_hex) // 2
        if insn_len > 0 and next_addr == branch_addr + insn_len:
            return "fell through"
        if insn_len > 0:
            return "jumped"
    delta = next_addr - branch_addr
    # Typical x86 conditional jump length is 2..6 bytes; ARM64 is 4 bytes
    if 1 <= delta <= 8:
        return "fell through"
    return "jumped"


def decode_rflags(value: int) -> dict[str, int]:
    """Decode key x86 RFLAGS/EFLAGS bits."""
    return {name: (value >> bit) & 1 for name, bit in RFLAGS_BITS.items()}


def try_disassemble_bytes(raw_bytes: bytes, address: int, arch: str = "x86_64") -> tuple[str, str]:
    """Optionally disassemble raw bytes using Capstone if installed; else empty strings."""
    if not raw_bytes:
        return "", ""
    try:
        import capstone  # type: ignore[import-not-found]
    except Exception:
        return "", ""

    arch_key = arch.lower()
    if arch_key in ("x86_64", "amd64", "x64"):
        cs_arch, cs_mode = capstone.CS_ARCH_X86, capstone.CS_MODE_64
    elif arch_key in ("x86", "i386", "x32"):
        cs_arch, cs_mode = capstone.CS_ARCH_X86, capstone.CS_MODE_32
    elif arch_key in ("arm64", "aarch64"):
        cs_arch, cs_mode = capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM
    else:
        return "", ""

    try:
        md = capstone.Cs(cs_arch, cs_mode)
        for insn in md.disasm(raw_bytes, address, count=1):
            return insn.mnemonic, insn.op_str
    except Exception:
        return "", ""
    return "", ""


def infer_arch_from_regs(regs: dict[str, Any]) -> str:
    """Guess CPU architecture from register names."""
    keys = {k.lower() for k in regs}
    if keys & {"rip", "rax", "rcx", "rdx", "rsp", "r8", "r9"}:
        return "x86_64"
    if keys & {"eip", "eax", "ecx", "edx", "esp"}:
        return "x86"
    if keys & {"x0", "x1", "x29", "x30", "nzcv", "cpsr"}:
        return "arm64"
    return "unknown"
