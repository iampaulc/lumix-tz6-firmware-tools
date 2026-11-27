# Panasonic Lumix DMC-TZ6 — Master Reverse Engineering & Modding Blueprint

## 1. Memory Map & Execution Environment

- **CPU**: Panasonic MN103S / AM33 (`mn10300:LE:32:default`)
- **RTOS**: µITRON
- **Main Program (`decrypted_partitions/01_program.bin`)**:
  - **Flash address**: `0x00010000` (size `0x480000` = 4.5 MB)
  - **Exact SDRAM Load Address (VMA)**: **`0x77900000`** (confirmed via reset vector `0x77900018` at offset `0x0000` and exact 32-bit XREFs to `TZ6.upd`, `TZ6e.upd`, `TZ6.AHX`)
  - **Free Code Cave**: `0x4007A6..0x47FFFF` (~510 KB of `0xFF` padding at the end of `01_program.bin`) — ideal for injecting custom hooks/patches.
  - **Internal Checksums**: None at the tail of `00_boot.bin` or `01_program.bin` (outer header MD5 at `0x040..0x04F` is the primary integrity check).

## 2. Firmware v1.20 vs v1.30 Diff Analysis

| Partition | Size | Diffs (v1.20 → v1.30) | Notes |
| :--- | :--- | :--- | :--- |
| `boot` | 16 KB | **0 bytes** | Identical |
| `program` | 4.5 MB | Recompiled | Code/data shifted |
| `eep_ow_a` / `eep_ow_b` | 8 KB | **40 bytes** (`0x1860..0x18DE`) | Zeroed in v1.20, populated in v1.30 |
| `eep_fix` | 20 KB | **42 bytes** (`0x0B80..0x0BF6`) | Zeroed in v1.20, populated in v1.30 |
| `eep_adj`, `history`, `osdover`, `osddata` | — | **0 bytes** | 100% identical |

## 3. Discovered Subsystems & Modding Entry Points

### A. Model Identity Block (`01_program.bin`)
- `0x00FF00` (`0x7790FF00`): `Panasonic`
- `0x00FF10` (`0x7790FF10`): `DMC-TZ6`
- `0x00FF30` (`0x7790FF30`): `TZ6__`
- `0x00FF38` (`0x7790FF38`): `LUMIX`

### B. Hidden Factory / Service Entry Points (`01_program.bin`)
| File / Feature | String Offset (File) | RAM Address | Known Code XREFs (File Offset) |
| :--- | :--- | :--- | :--- |
| `A:\TZ6e.upd` | `0x223F0C` | `0x77B23F0C` | `0x0491EF` |
| `A:\TZ6.upd` | `0x223F18` | `0x77B23F18` | `0x049225` |
| `\TZ6.AHX` / `\TZ6E.AHX` | `0x231350` | `0x77B31350` | `0x048F93`, `0x049027`, `0x07B328` |
| `A:\SETUP.ADJ` / `B:\SETUP.ADJ` | `0x26FF86` | `0x77B6FF86` | Factory calibration script |
| `A:\ROMDATA.BIN` / `B:\ROMDATA.BIN` | `0x26FFA3` | `0x77B6FFA3` | Factory ROM dump/load |
| `A:\FIRMWARE.BIN` / `B:\FIRMWARE.BIN` | `0x26FFC2` | `0x77B6FFC2` | Direct firmware dump/load |
| EEPROM Dump Header | `0x223835` | `0x77B23835` | `###### EEPROM DATA INFORMATION ######` |

### C. RAW & Camera Capabilities
- `.RW2` (`0x27014A`, `0x271E9C`) and `.RAW` (`0x270150`, `0x271E96`) are present in the file-extension tables of `01_program.bin`.
- Embedded JPEGs in `01_program.bin`: `0x43E059` (798 B), `0x444ABD` (1212 B), `0x444BAD` (972 B), `0x448149` (86 B).

### D. OSD / UI & Battery Lockout (`08_osdover.bin` & `09_osddata.bin`)
- **`08_osdover.bin`**: Magic `0x12345678` + 32-bit pointer table (`0x780AXXXX`), **23,377 UTF-16LE UI strings** across all languages.
  - Battery lockout string `"THIS BATTERY CANNOT\nBE USED"` at offset **`0x0B6518`**.
  - Shared Lumix UI strings: `MANUAL EXPOSURE`, `ISO LIMIT SET`, `UNLIMITED`, `Multi-Aspect Recording`.
- **`09_osddata.bin`**: Unicode font glyph tables (`0x0000`: UTF-16LE `0..9 A..Z...`) and UI bitmaps.
