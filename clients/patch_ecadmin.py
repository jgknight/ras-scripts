#!/usr/bin/env python3
"""
Binary patcher for ecAdmin.exe — fixes two bugs:

Bug #1 (VA 0x0046bf66): Change byte 0x0D → 0x0B
  - Simple one-byte change, file offset 0x6BF66

Bug #2 (VA 0x0046cbe0 / FUN_0046cbe0): hostname:port passed as hostname,
       hardcoded port 5190 instead of parsing from the string
  - The Connect routine receives "host:port" as a BSTR and passes the
    entire string to Winsock.Connect as the RemoteHost, while using
    hardcoded port 5190 (0x1446).
  - Fix: Intercept at the "mov eax, 0x1446" instruction (VA 0x0046CD91).
    Load the BSTR from the already-constructed VARIANT at [ecx+0x18],
    scan for ':' (wide 0x003A), truncate the BSTR at that position,
    parse the numeric port from after the colon, and return it in eax.
    If no colon is found, return the default port 5190 unchanged.
"""

import struct
import sys
import os
import shutil

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

EXE = "ecAdmin.exe"
BACKUP = "ecAdmin.exe.bak"

# Bug #1: VA 0x0046bf66 → file offset 0x6BF66 (1:1 mapping, both start at 0x1000)
PATCH1_FILE_OFFSET = 0x6BF66
PATCH1_OLD_BYTE = 0x0D
PATCH1_NEW_BYTE = 0x0B

# Bug #2: Code cave
# .text section: VA=0x1000, file-offset=0x1000, VirtualSize=0x9FBFC
# Extend VirtualSize to 0xA0000 to map the file's zero-padding as executable.
# Cave at file offset 0xA0BFC (VA 0x004A0BFC).

TEXT_VIRTUALSIZE_OFFSET = 0x1C0     # VirtualSize field within .text section header
TEXT_VIRTUALSIZE_OLD = 0x9FBFC
TEXT_VIRTUALSIZE_NEW = 0xA0000

CAVE_FILE_OFFSET = 0xA0BFC
CAVE_VA = 0x00400000 + CAVE_FILE_OFFSET  # = 0x004A0BFC

# Intercept location: the "mov eax, 0x1446" at VA 0x0046CD91
#   Original: B8 46 14 00 00  (mov eax, 0x1446 = port 5190)
#   Patched:  E9 <rel32>      (5-byte near JMP to cave)
PATCH2_VA = 0x0046CD91
PATCH2_FILE_OFFSET = PATCH2_VA - 0x00400000  # = 0x6CD91
PATCH2_RETURN_VA = 0x0046CD96  # resume here — does mov [ecx+4],edx; mov [ecx+8],eax

DEFAULT_PORT = 5190            # 0x1446 — fallback if no colon in hostname

# ---------------------------------------------------------------------------
# Code cave assembly (x86 32-bit)
# ---------------------------------------------------------------------------

def assemble_cave(cave_va, return_va):
    """
    Build the code cave bytes.

    On entry at VA 0x0046CD91 (our intercepted instruction):
      - ecx = address of VARIANT 1 (the port VARIANT, about to get its lVal)
      - VARIANT 2 (hostname VARIANT) is at ecx + 0x10
      - VARIANT2.bstrVal is at [ecx + 0x18]
      - edx = value from [ebp-0xB4], needed at return_va for mov [ecx+4], edx
      - eax = 2 (vbInteger), about to be overwritten — we don't need it

    The cave must:
      1. Load the BSTR pointer from VARIANT2.bstrVal = [ecx + 0x18]
      2. Scan the BSTR (UTF-16LE) for ':'
         - If found: truncate BSTR at colon, parse port from chars after ':'
         - If not found: leave BSTR alone, use default port 5190
      3. Return the port number in eax
      4. Preserve edx (used by the instruction at return_va)
      5. Preserve ecx (points to VARIANT 1)
      6. Jump back to return_va (0x0046CD96)
    """

    def rel8(target, source):
        """Compute 8-bit relative offset from source+2 to target"""
        d = target - (source + 2)
        if not (-128 <= d <= 127):
            raise ValueError(f"8-bit relative offset out of range: {d}")
        return d & 0xFF

    def rel32(target, source):
        """Compute 32-bit relative offset from source+5 to target"""
        return (target - (source + 5)) & 0xFFFFFFFF

    code = bytearray()

    # === Save registers we'll clobber ===
    # ecx must be preserved (VARIANT 1 pointer, used after return)
    # edx must be preserved (used at return_va for mov [ecx+4], edx)
    # We'll use esi (scan pointer) and ebx (port accumulator)
    code += bytes([0x52])              # push edx     (offset 0x00)
    code += bytes([0x56])              # push esi     (offset 0x01)
    code += bytes([0x53])              # push ebx     (offset 0x02)

    # === Load BSTR from VARIANT2.bstrVal ===
    # VARIANT2 is at ecx+0x10, bstrVal is at offset 8 within VARIANT
    code += bytes([0x8B, 0x81, 0x18, 0x00, 0x00, 0x00])  # mov eax, [ecx+0x18] (offset 0x03)
    bstr_load_end = len(code)  # offset 0x09

    # === Check for NULL BSTR ===
    code += bytes([0x85, 0xC0])        # test eax, eax  (offset 0x09)
    je_null_offset = len(code)         # offset 0x0B — placeholder
    code += bytes([0x0F, 0x84, 0x00, 0x00, 0x00, 0x00])  # je .use_default (6 bytes, patch later)

    # === Save BSTR pointer for later truncation, init scan ===
    code += bytes([0x50])              # push eax — save BSTR ptr  (offset 0x11)
    code += bytes([0x89, 0xC6])        # mov esi, eax — scan ptr   (offset 0x12)
    code += bytes([0x31, 0xDB])        # xor ebx, ebx — port = 0   (offset 0x14)

    # === .scan_loop: scan BSTR for ':' ===
    scan_loop = len(code)              # offset 0x16
    # movzx edx, word [esi]
    code += bytes([0x0F, 0xB7, 0x16])  # offset 0x16 (3 bytes)
    # test dx, dx
    code += bytes([0x66, 0x85, 0xD2])  # offset 0x19 (3 bytes)
    # je .no_colon
    je_no_colon_offset = len(code)     # offset 0x1C — placeholder
    code += bytes([0x0F, 0x84, 0x00, 0x00, 0x00, 0x00])  # je .no_colon (6 bytes, patch later)
    # cmp dx, 0x003A (wide ':')
    code += bytes([0x66, 0x81, 0xFA, 0x3A, 0x00])  # offset 0x22 (5 bytes)
    # je .found_colon
    je_found_offset = len(code)        # offset 0x27 — placeholder
    code += bytes([0x74, 0x00])        # je .found_colon (2 bytes, patch later)
    # add esi, 2
    code += bytes([0x83, 0xC6, 0x02])  # offset 0x29 (3 bytes)
    # jmp .scan_loop
    code += bytes([0xEB, rel8(scan_loop, len(code))])  # offset 0x2C (2 bytes)

    # === .found_colon: esi points to ':' ===
    found_colon = len(code)            # offset 0x2E
    # Push colon address for later truncation
    code += bytes([0x56])              # push esi — save colon addr  (offset 0x2E)
    # Advance past ':'
    code += bytes([0x83, 0xC6, 0x02])  # add esi, 2                (offset 0x2F)
    # Fall through to .parse_loop

    # === .parse_loop: parse port digits after ':' ===
    parse_loop = len(code)             # offset 0x32
    # movzx edx, word [esi]
    code += bytes([0x0F, 0xB7, 0x16])  # offset 0x32 (3 bytes)
    # test dx, dx → null? done parsing
    code += bytes([0x66, 0x85, 0xD2])  # offset 0x35 (3 bytes)
    # je .port_done
    je_port_done_1_offset = len(code)  # offset 0x38 — placeholder
    code += bytes([0x74, 0x00])        # je .port_done (2 bytes, patch later)
    # cmp dx, '0'
    code += bytes([0x66, 0x83, 0xFA, 0x30])  # offset 0x3A (4 bytes)
    # jb .port_done
    jb_port_done_offset = len(code)    # offset 0x3E — placeholder
    code += bytes([0x72, 0x00])        # jb .port_done (2 bytes, patch later)
    # cmp dx, '9'
    code += bytes([0x66, 0x83, 0xFA, 0x39])  # offset 0x40 (4 bytes)
    # ja .port_done
    ja_port_done_offset = len(code)    # offset 0x44 — placeholder
    code += bytes([0x77, 0x00])        # ja .port_done (2 bytes, patch later)
    # Convert char to digit value: dx -= '0'
    code += bytes([0x66, 0x83, 0xEA, 0x30])  # sub dx, 0x30  (offset 0x46, 4 bytes)
    # ebx = ebx * 10 + dx
    #   ebx*10 = ebx*8 + ebx*2
    code += bytes([0x89, 0xD8])        # mov eax, ebx       (offset 0x4A, 2 bytes)
    code += bytes([0xD1, 0xE3])        # shl ebx, 1  *2     (offset 0x4C, 2 bytes)
    code += bytes([0xC1, 0xE0, 0x03])  # shl eax, 3  *8     (offset 0x4E, 3 bytes)
    code += bytes([0x01, 0xC3])        # add ebx, eax  *10  (offset 0x51, 2 bytes)
    code += bytes([0x0F, 0xB7, 0xD2])  # movzx edx, dx      (offset 0x53, 3 bytes)
    code += bytes([0x01, 0xD3])        # add ebx, edx  +d   (offset 0x56, 2 bytes)
    # Next char
    code += bytes([0x83, 0xC6, 0x02])  # add esi, 2         (offset 0x58, 3 bytes)
    # jmp .parse_loop
    code += bytes([0xEB, rel8(parse_loop, len(code))])  # offset 0x5B (2 bytes)

    # === .port_done: ebx = parsed port, truncate BSTR at colon ===
    port_done = len(code)              # offset 0x5D
    # Pop colon address
    code += bytes([0x5E])              # pop esi — esi = colon addr  (offset 0x5D)
    # Pop BSTR base pointer
    code += bytes([0x58])              # pop eax — eax = BSTR ptr    (offset 0x5E)
    # Calculate colon byte offset from BSTR start
    code += bytes([0x29, 0xC6])        # sub esi, eax                (offset 0x5F)
    # Update BSTR length prefix: [eax-4] = esi
    code += bytes([0x89, 0x70, 0xFC])  # mov [eax-4], esi            (offset 0x61)
    # Write null terminator at colon: word [eax+esi] = 0
    code += bytes([0x66, 0xC7, 0x04, 0x30, 0x00, 0x00])  # mov word [eax+esi], 0  (offset 0x64)
    # Return parsed port in eax
    code += bytes([0x89, 0xD8])        # mov eax, ebx                (offset 0x6A)
    # Jump to common return
    jmp_to_return_offset = len(code)   # offset 0x6C — placeholder
    code += bytes([0xEB, 0x00])        # jmp .return (2 bytes, patch later)

    # === .no_colon: BSTR has no colon, use default port ===
    no_colon = len(code)               # offset 0x6E
    # Discard saved BSTR pointer
    code += bytes([0x58])              # pop eax — discard           (offset 0x6E)
    # Fall through to .use_default

    # === .use_default: return hardcoded port 5190 ===
    use_default = len(code)            # offset 0x6F
    code += bytes([0xB8])              # mov eax, <default_port>     (offset 0x6F)
    code += struct.pack('<I', DEFAULT_PORT)  # 0x1446                 (offset 0x70, 4 bytes)

    # === .return: restore regs, jump back ===
    ret_label = len(code)              # offset 0x74
    code += bytes([0x5B])              # pop ebx                     (offset 0x74)
    code += bytes([0x5E])              # pop esi                     (offset 0x75)
    code += bytes([0x5A])              # pop edx                     (offset 0x76)
    # eax = port number, ecx preserved, edx restored
    # Jump back to original code at return_va
    code += bytes([0xE9])              # jmp near                    (offset 0x77)
    code += struct.pack('<I', rel32(return_va, cave_va + 0x77))     # (offset 0x78, 4 bytes)

    # Total cave size
    cave_size = len(code)  # should be 0x7C = 124 bytes

    # === Patch all relative jumps ===

    # je .use_default (NULL BSTR check, 6-byte near JE)
    rel = rel32(use_default, je_null_offset)
    struct.pack_into('<i', code, je_null_offset + 2, rel)
    # Actually rel32 returns unsigned, but for JE we need it signed.
    # The JE rel32 encoding uses the same relative offset as JMP rel32.
    # Let me just pack it directly:
    code[je_null_offset + 2:je_null_offset + 6] = struct.pack('<i',
        use_default - (je_null_offset + 6))

    # je .no_colon (null terminator reached during scan, 6-byte near JE)
    code[je_no_colon_offset + 2:je_no_colon_offset + 6] = struct.pack('<i',
        no_colon - (je_no_colon_offset + 6))

    # je .found_colon (2-byte short)
    code[je_found_offset + 1] = rel8(found_colon, je_found_offset)

    # je .port_done (2-byte short, null terminator in port parse)
    code[je_port_done_1_offset + 1] = rel8(port_done, je_port_done_1_offset)

    # jb .port_done (2-byte short, non-digit < '0')
    code[jb_port_done_offset + 1] = rel8(port_done, jb_port_done_offset)

    # ja .port_done (2-byte short, non-digit > '9')
    code[ja_port_done_offset + 1] = rel8(port_done, ja_port_done_offset)

    # jmp .return (2-byte short, from .port_done to common return)
    code[jmp_to_return_offset + 1] = rel8(ret_label, jmp_to_return_offset)

    return bytes(code)


# ---------------------------------------------------------------------------
# Main patching logic
# ---------------------------------------------------------------------------

def patch():
    exe_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), EXE)
    bak_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), BACKUP)

    if not os.path.exists(exe_path):
        print(f"ERROR: {exe_path} not found")
        return 1

    with open(exe_path, "rb") as f:
        data = bytearray(f.read())

    print(f"Read {len(data)} bytes from {EXE}")

    # --- Pre-patch verification ---
    errors = []

    # Patch #1
    if data[PATCH1_FILE_OFFSET] != PATCH1_OLD_BYTE:
        errors.append(
            f"Patch #1: Expected 0x{PATCH1_OLD_BYTE:02X} at 0x{PATCH1_FILE_OFFSET:X}, "
            f"found 0x{data[PATCH1_FILE_OFFSET]:02X}"
        )

    # Patch #2: original bytes should be "B8 46 14 00 00" (mov eax, 0x1446)
    orig_bytes = bytes([0xB8, 0x46, 0x14, 0x00, 0x00])
    actual = bytes(data[PATCH2_FILE_OFFSET:PATCH2_FILE_OFFSET + 5])
    if actual != orig_bytes:
        errors.append(
            f"Patch #2: Expected original bytes {orig_bytes.hex(' ')} at "
            f"0x{PATCH2_FILE_OFFSET:X}, found {actual.hex(' ')}"
        )

    # .text VirtualSize
    vsize = struct.unpack_from('<I', data, TEXT_VIRTUALSIZE_OFFSET)[0]
    if vsize != TEXT_VIRTUALSIZE_OLD:
        errors.append(
            f"Patch #2: Expected .text VirtualSize 0x{TEXT_VIRTUALSIZE_OLD:X}, "
            f"found 0x{vsize:X}"
        )

    if errors:
        print("\nVerification FAILED — binary doesn't match expected content:")
        for e in errors:
            print(f"  • {e}")
        print("\nThe binary may already be patched or is a different version.")
        return 1

    print("Pre-patch verification passed.")

    # --- Create backup ---
    if not os.path.exists(bak_path):
        shutil.copy2(exe_path, bak_path)
        print(f"Backup created: {BACKUP}")
    else:
        print(f"Backup already exists: {BACKUP} (skipping)")

    # ===================================================================
    # Patch #1: 0x0D → 0x0B at 0x6BF66
    # ===================================================================
    data[PATCH1_FILE_OFFSET] = PATCH1_NEW_BYTE
    print(f"\nPatch #1 applied: 0x{PATCH1_OLD_BYTE:02X} → 0x{PATCH1_NEW_BYTE:02X} "
          f"at file offset 0x{PATCH1_FILE_OFFSET:X} "
          f"(VA 0x{0x400000 + PATCH1_FILE_OFFSET:08X})")

    # ===================================================================
    # Patch #2: Parse hostname:port, use dynamic port
    # ===================================================================

    # Step A: Extend .text VirtualSize so the cave is executable at runtime
    struct.pack_into('<I', data, TEXT_VIRTUALSIZE_OFFSET, TEXT_VIRTUALSIZE_NEW)
    print(f"\nPatch #2a: .text VirtualSize extended "
          f"0x{TEXT_VIRTUALSIZE_OLD:X} → 0x{TEXT_VIRTUALSIZE_NEW:X}")

    # Step B: Write code cave
    cave_code = assemble_cave(CAVE_VA, PATCH2_RETURN_VA)
    data[CAVE_FILE_OFFSET:CAVE_FILE_OFFSET + len(cave_code)] = cave_code
    print(f"\nPatch #2b: Code cave written at file offset 0x{CAVE_FILE_OFFSET:X} "
          f"(VA 0x{CAVE_VA:08X}), {len(cave_code)} bytes")

    # Step C: Redirect "mov eax, 0x1446" to the cave
    jmp_rel = (CAVE_VA - (PATCH2_VA + 5)) & 0xFFFFFFFF
    jmp_bytes = bytes([0xE9]) + struct.pack('<I', jmp_rel)
    data[PATCH2_FILE_OFFSET:PATCH2_FILE_OFFSET + 5] = jmp_bytes
    print(f"\nPatch #2c: JMP to cave at VA 0x{PATCH2_VA:08X} "
          f"(was 'mov eax, 0x1446')")

    # --- Write patched binary ---
    with open(exe_path, "wb") as f:
        f.write(data)

    print(f"\n{'='*60}")
    print(f"Patched {EXE} successfully!")
    print(f"Original backed up to {BACKUP}")
    print(f"{'='*60}")

    print(f"""
Patch Summary:
  Bug #1: 0x{PATCH1_OLD_BYTE:02X}→0x{PATCH1_NEW_BYTE:02X} at 0x{PATCH1_FILE_OFFSET:06X}
          (VA 0x{0x400000 + PATCH1_FILE_OFFSET:08X})

  Bug #2: Code cave at 0x{CAVE_FILE_OFFSET:06X} (VA 0x{CAVE_VA:08X}), {len(cave_code)} bytes
          Intercepts "mov eax, 0x1446" at VA 0x{PATCH2_VA:08X}
          Loads BSTR from VARIANT2.bstrVal [ecx+0x18]
          Scans for ':' → truncates hostname, parses port digits
          Returns parsed port in eax (default 5190 if no colon)
          Resumes at VA 0x{PATCH2_RETURN_VA:08X}
""")

    return 0


def verify():
    """Verify that patches were applied correctly."""
    exe_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), EXE)

    with open(exe_path, "rb") as f:
        data = f.read()

    ok = True

    # Patch #1
    b = data[PATCH1_FILE_OFFSET]
    if b == PATCH1_NEW_BYTE:
        print(f"✓ Patch #1: 0x{b:02X} at 0x{PATCH1_FILE_OFFSET:X}")
    else:
        print(f"✗ Patch #1 FAILED: expected 0x{PATCH1_NEW_BYTE:02X}, got 0x{b:02X}")
        ok = False

    # .text VirtualSize
    vsize = struct.unpack_from('<I', data, TEXT_VIRTUALSIZE_OFFSET)[0]
    if vsize == TEXT_VIRTUALSIZE_NEW:
        print(f"✓ Patch #2a: .text VirtualSize = 0x{vsize:X}")
    else:
        print(f"✗ Patch #2a FAILED: expected 0x{TEXT_VIRTUALSIZE_NEW:X}, got 0x{vsize:X}")
        ok = False

    # JMP at patch site
    if data[PATCH2_FILE_OFFSET] == 0xE9:
        rel = struct.unpack_from('<I', data, PATCH2_FILE_OFFSET + 1)[0]
        target = (PATCH2_VA + 5 + rel) & 0xFFFFFFFF
        print(f"✓ Patch #2c: JMP at 0x{PATCH2_FILE_OFFSET:X} → VA 0x{target:08X}")
        if target != CAVE_VA:
            print(f"  ⚠ WARNING: JMP target 0x{target:08X} != expected cave 0x{CAVE_VA:08X}")
    else:
        print(f"✗ Patch #2c FAILED: no JMP (0xE9) at 0x{PATCH2_FILE_OFFSET:X}")
        ok = False

    # Cave populated
    cave = data[CAVE_FILE_OFFSET:CAVE_FILE_OFFSET + 4]
    if cave != bytes(4):
        print(f"✓ Patch #2b: cave populated at 0x{CAVE_FILE_OFFSET:X}")
    else:
        print(f"✗ Patch #2b FAILED: cave is empty")
        ok = False

    return 0 if ok else 1


def disasm_cave(cave_va, return_va):
    """Print a human-readable disassembly of the cave code."""
    cave = assemble_cave(cave_va, return_va)

    print(f"Cave size: {len(cave)} bytes")
    print(f"Cave raw:  {cave.hex(' ')}")
    print()
    print(f"; --- Code cave at VA 0x{cave_va:08X} ---")
    print(f"; Intercepts:  mov eax, 0x1446  (hardcoded port 5190)")
    print(f"; Returns to:  VA 0x{return_va:08X}  (mov [ecx+4], edx)")
    print(f"; On entry: ecx = &VARIANT1 (port), edx = value for [ecx+4]")
    print(f";           VARIANT2 (hostname BSTR) is at [ecx+0x18]")
    print(f";")
    print(f"  push edx                   ; save edx (needed at return)")
    print(f"  push esi                   ; save esi")
    print(f"  push ebx                   ; save ebx")
    print(f"  mov eax, [ecx+0x18]        ; load BSTR from VARIANT2")
    print(f"  test eax, eax              ; NULL BSTR?")
    print(f"  je .use_default            ; if null, use port 5190")
    print(f"  push eax                   ; save BSTR ptr for truncation")
    print(f"  mov esi, eax               ; esi = scan pointer")
    print(f"  xor ebx, ebx               ; port accumulator = 0")
    print(f".scan_loop:")
    print(f"  movzx edx, word [esi]      ; load wide char")
    print(f"  test dx, dx                ; null terminator?")
    print(f"  je .no_colon               ; no colon found, use default")
    print(f"  cmp dx, 0x003A             ; is it ':'?")
    print(f"  je .found_colon")
    print(f"  add esi, 2                 ; next wide char")
    print(f"  jmp .scan_loop")
    print(f".found_colon:")
    print(f"  push esi                   ; save colon address")
    print(f"  add esi, 2                 ; advance past ':'")
    print(f".parse_loop:")
    print(f"  movzx edx, word [esi]      ; load wide char")
    print(f"  test dx, dx                ; null? done")
    print(f"  je .port_done")
    print(f"  cmp dx, '0'                ; < '0'?")
    print(f"  jb .port_done")
    print(f"  cmp dx, '9'                ; > '9'?")
    print(f"  ja .port_done")
    print(f"  sub dx, '0'                ; convert to digit value")
    print(f"  mov eax, ebx               ; ebx = ebx * 10 + dx")
    print(f"  shl ebx, 1                 ;   *2")
    print(f"  shl eax, 3                 ;   *8")
    print(f"  add ebx, eax               ;   *10")
    print(f"  movzx edx, dx              ; zero-extend digit")
    print(f"  add ebx, edx               ;   + digit")
    print(f"  add esi, 2                 ; next wide char")
    print(f"  jmp .parse_loop")
    print(f".port_done:")
    print(f"  pop esi                    ; esi = colon address")
    print(f"  pop eax                    ; eax = BSTR pointer")
    print(f"  sub esi, eax               ; esi = byte offset to colon")
    print(f"  mov [eax-4], esi           ; update BSTR length prefix")
    print(f"  mov word [eax+esi], 0      ; null-terminate at colon")
    print(f"  mov eax, ebx               ; return parsed port in eax")
    print(f"  jmp .return")
    print(f".no_colon:")
    print(f"  pop eax                    ; discard saved BSTR ptr")
    print(f".use_default:")
    print(f"  mov eax, {DEFAULT_PORT}            ; default port 5190 (0x1446)")
    print(f".return:")
    print(f"  pop ebx                    ; restore ebx")
    print(f"  pop esi                    ; restore esi")
    print(f"  pop edx                    ; restore edx")
    print(f"  jmp 0x{return_va:08X}             ; back to mov [ecx+4],edx")
    print()


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--verify":
        sys.exit(verify())
    elif len(sys.argv) > 1 and sys.argv[1] == "--dry-run":
        print("Dry run — computing cave assembly without modifying binary:\n")
        disasm_cave(CAVE_VA, PATCH2_RETURN_VA)
        print("No files modified.")
    else:
        sys.exit(patch())
