import lief
from dataclasses import dataclass
from typing import List


# =========================
# Patch definition
# =========================
@dataclass
class Patch:
    name: str
    stage: str
    offset: int
    bytes: List[int]


# =========================
# Load binary
# =========================
BINARY_PATH = "libnative-lib.so"
OUTPUT_PATH = "libnative-lib_patched.so"

binary = lief.parse(BINARY_PATH)


# =========================
# Patch table
# =========================
PATCHES = [
    # --- INIT STAGE ---
    Patch(
        name="TracePID bypass",
        stage="INIT",
        offset=0x4B846,
        bytes=[0x45, 0x30, 0xDB, 0x90],  # xor r11b, r11b ; nop
    ),
    Patch(
        name="gum-js-loop bypass",
        stage="INIT",
        offset=0x6C238,
        bytes=[0x89, 0xC8, 0x90],  # mov eax, ecx ; nop
    ),
    Patch(
        name="gmain bypass",
        stage="INIT",
        offset=0x71A53,
        bytes=[0x89, 0xC8, 0x90],
    ),
    Patch(
        name="linjector bypass",
        stage="INIT",
        offset=0x92C5C,
        bytes=[0x89, 0xC8, 0x90],
    ),
    Patch(
        name="frida_agent_main bypass",
        stage="INIT",
        offset=0x1028FE,
        bytes=[0x89, 0xC8, 0x90],
    ),

    # --- ANTI-ROOT ---
    Patch(
        name="Anti-root bypass #1",
        stage="INIT",
        offset=0x174FC2,
        bytes=[0x41, 0xB2, 0x00, 0x90],  # mov r10b, 0 ; nop
    ),
    Patch(
        name="Anti-root bypass #2",
        stage="INIT",
        offset=0x1752D5,
        bytes=[0x90, 0x90, 0x90, 0x90],  # nop sled
    ),
    Patch(
        name="Anti-root bypass #3",
        stage="INIT",
        offset=0x1755F4,
        bytes=[0x90, 0x90, 0x90, 0x90],
    ),

    # --- UI / SELF-INTEGRITY ---
    Patch(
        name="Self-integrity check bypass #1",
        stage="UI",
        offset=0x11F197,
        bytes=[0x48, 0x89, 0xCA, 0x90, 0x90, 0x90, 0x90],  # mov rdx, rcx ; nops
    ),

    # --- BUTTON CLICK ---
    Patch(
        name="TracePID bypass",
        stage="BUTTON",
        offset=0x1A41C5,
        bytes=[0x45, 0x31, 0xD2, 0x90],  # xor r10b, r10b ; nop
    ),
    Patch(
        name="Self-integrity check bypass #2",
        stage="BUTTON",
        offset=0x1C766E,
        bytes=[0x48, 0x89, 0xCA, 0x90, 0x90, 0x90, 0x90],
    ),
    Patch(
        name="gum-js-loop bypass",
        stage="BUTTON",
        offset=0x21B4AE,
        bytes=[0x89, 0xC8, 0x90],
    ),
    Patch(
        name="gmain bypass",
        stage="BUTTON",
        offset=0x226489,
        bytes=[0x89, 0xC8, 0x90],
    ),
    Patch(
        name="linjector bypass",
        stage="BUTTON",
        offset=0x1DEC32,
        bytes=[0x89, 0xC8, 0x90],
    ),
]


# =========================
# Apply patches
# =========================
for patch in PATCHES:
    binary.patch_address(patch.offset, patch.bytes)


# =========================
# Save patched binary
# =========================
binary.write(OUTPUT_PATH)


# =========================
# Report
# =========================
print("Successfully applied all patches:\n")

for patch in PATCHES:
    print(f"[+] [{patch.stage}] {patch.name} at {hex(patch.offset)}")
