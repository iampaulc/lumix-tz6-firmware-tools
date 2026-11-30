# Panasonic Lumix DMC-TZ6 / DMC-ZS1 — Full Firmware Reverse Engineering, Decompilation & Modding Toolkit

Complete reverse engineering, decryption, re-signing, and full **Ghidra MN103S C decompilation (6,721 functions / ~298k lines of C)** for the **Panasonic Lumix DMC-TZ6 / DMC-ZS1** (Venus Engine IV, Panasonic MN103S / AM33, µITRON RTOS).

## Highlights

- **UPD Mode 2 Encryption Broken & Verified Bit-for-Bit**:
  - Stream cipher reversed: **MT19937** (Mersenne Twister) with plaintext bit-parity index skip.
  - Integrity hash verified: `MD5(Plaintext[0x200..EOF])` stored at `0x040..0x04F`.
  - Roundtrip verified: `encrypt(decrypt(TZ6__130.bin))` produces the exact same SHA-256 hash bit-for-bit.
- **Full C Decompilation Included** (`decompiled/tz6_program_all.c`):
  - `01_program.bin` mapped at its exact SDRAM execution base **`0x77900000`** (`mn10300:LE:32:default`).
  - **6,721 / 6,722 functions** decompiled cleanly (**99.96% clean**, ~297,900 lines of C) + searchable function index (`decompiled/functions_index.txt`).
- **All 10 Partitions Extracted** (`decrypted_partitions/`):
  - Bootloader, main program, 4 EEPROM partitions, history log, and OSD/UI text & font partitions.
- **Modding-Ready Findings**:
  - **~510 KB free code cave** (`0x4007A6..0x47FFFF`) at the end of `01_program.bin` and **no internal tail checksums**.
  - **Hidden factory/service entry points** located (`A:\TZ6.upd`, `A:\TZ6e.upd`, `\TZ6.AHX`, `A:\FIRMWARE.BIN`, `A:\ROMDATA.BIN`, `A:\SETUP.ADJ`).
  - **23,377 UTF-16LE UI strings** in `08_osdover.bin` (including `"THIS BATTERY CANNOT BE USED"` at `0x0B6518`, `MANUAL EXPOSURE`, `ISO LIMIT SET`).
  - `.RW2` / `.RAW` file-extension tables and 4 embedded JPEGs located in `01_program.bin`.

---

## Repository Structure

| Path | Description |
| :--- | :--- |
| `lumix_fw_tool.mjs` | **Universal** zero-dependency Node.js CLI for Panasonic Lumix UPD Mode 2 firmwares (verified on **DMC-TZ6** & **DMC-FZ45/FZ40**): `info`, `decrypt`, `encrypt` (`--version` + MD5), `unpack`, `repack`, `wrap-elf auto`, `scan` |
| `tz6_fw_tool.mjs` | Legacy TZ6-specific CLI (kept for backwards compatibility) |
| `tz6_mt19937_state.json` | 624-word MT19937 initial state for UPD Mode 2 keystream generation |
| `decompiled/tz6_program_all.c` | Full Ghidra C decompilation of `01_program.bin` (6,721 functions @ `0x77900000`) |
| `decompiled/functions_index.txt` | Address, size, and name index of all discovered functions |
| `decrypted_partitions/` | All 10 extracted partitions from v1.30 + `partitions.json` |
| `TZ6__120.bin` / `TZ6__120_DECRYPTED.bin` | Official & decrypted v1.20 firmware images |
| `TZ6__130.bin` / `TZ6__130_DECRYPTED.bin` | Official & decrypted v1.30 firmware images |
| `TZ6_MODDING_BLUEPRINT.md` | Master memory map, v1.20→v1.30 diff, XREFs, and modding targets |
| `TZ6_FIRMWARE_STRUCTURE.md` | Container header, partition table, and UPD Mode 2 cipher specification |
| `HANDOFF.md` | Quick-start guide to resume reverse engineering / modding on any PC |
| `ghidra_scripts/` | Java scripts (`ExportAllC.java`, `DecompileTargets.java`, `DumpMn103.java`) for Ghidra 12.x |

---

## UPD Mode 2 Cipher Specification

For each 32-bit word of the payload (`0x200` to EOF):
1. Keystream word: $K_i = \text{temper}(S_{\text{index}})$
2. Ciphertext word: $C_i = P_i \oplus K_i$
3. Index advance (depends on plaintext bit parity):
   $$\text{index} \leftarrow \text{index} + 1 + (\text{popcount}_{32}(P_i) \bmod 2)$$

The outer header (`0x000..0x1FF`) stores the model ID (`TZ6__130`), version, mode (`0x0002`), and `MD5(Plaintext[0x200..EOF])` at `0x040..0x04F`.

---

## CLI Tool Usage (`lumix_fw_tool.mjs` — Universal UPD Mode 2 Toolkit)

Requires [Node.js](https://nodejs.org/) v18+ (zero external dependencies, no external state JSON required — derives the MT19937 state directly from the Panasonic UPD Mode 2 16-byte master key, with optional `--key <32-hex>` override).

```bash
# Inspect firmware metadata & verify MD5
node lumix_fw_tool.mjs info TZ6__130.bin

# Decrypt firmware container
node lumix_fw_tool.mjs decrypt TZ6__130.bin TZ6__130_DECRYPTED.bin

# Quick X-ray scan (auto-detects SDRAM VMA, code cave, service files, RAW/AVCHD, OSD battery lockout)
node lumix_fw_tool.mjs scan TZ6__130_DECRYPTED.bin

# Unpack all 10 partitions
node lumix_fw_tool.mjs unpack TZ6__130_DECRYPTED.bin ./decrypted_partitions

# Repack modified partitions back into a decrypted image
node lumix_fw_tool.mjs repack TZ6__130_DECRYPTED.bin ./decrypted_partitions TZ6__MOD_DEC.bin

# Wrap 01_program.bin into an ELF32 for Ghidra (auto-detects exact SDRAM base 0x77900000)
node lumix_fw_tool.mjs wrap-elf decrypted_partitions/01_program.bin tz6_program.elf auto

# Re-encrypt & re-sign a modified firmware (auto-recalculates MD5 and updates BCD version to v1.40)
node lumix_fw_tool.mjs encrypt TZ6__MOD_DEC.bin TZ6__140.bin --version 1.40
```

---

## Ghidra Setup (Optional)

You can already browse the full C code in `decompiled/tz6_program_all.c` without installing Ghidra. To open it interactively:
1. Install **Ghidra 12.x** and the **GhidraMn10300** processor module (`mn10300:LE:32:default`).
2. Generate `tz6_program.elf` at base `0x77900000` using `wrap-elf` above and import it into Ghidra.
