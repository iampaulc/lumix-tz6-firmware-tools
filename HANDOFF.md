# Session Handoff — Resume on Any PC / AI Agent

If you are continuing this project on a new computer or in a new AI conversation, just clone this repository and point the AI to this file (`HANDOFF.md`) + `TZ6_MODDING_BLUEPRINT.md`.

## What Is Already Done (100% Verified)
1. **Crypto Broken & Verified Bit-for-Bit**:
   - Panasonic UPD Mode 2 uses MT19937 with plaintext parity skip:
     `C_i = P_i ^ temper(W_idx)`, `idx += 1 + (popcount32(P_i) % 2)`.
   - Outer header MD5 at `0x040..0x04F` = `MD5(Plaintext[0x200..EOF])`.
   - Roundtrip verified: `encrypt(decrypt(TZ6__130.bin))` matches original SHA-256 bit-for-bit.
   - Tool: `tz6_fw_tool.mjs` (`info`, `decrypt`, `encrypt --bump-version`, `unpack`, `wrap-elf`) + `tz6_mt19937_state.json`.
2. **All Partitions Extracted**:
   - Located in `decrypted_partitions/` (v1.30), plus full decrypted v1.20 (`TZ6__120_DECRYPTED.bin`) and v1.30 (`TZ6__130_DECRYPTED.bin`).
   - User's physical DMC-TZ6 camera is currently on **v1.20** (so flashing a custom v1.30 or v1.40 image via SD card will trigger an upgrade).
3. **Full Ghidra 12.2 Decompilation Exported**:
   - `01_program.bin` wrapped as ELF32 at exact RAM base **`0x77900000`** (`mn10300:LE:32:default`).
   - All **6,722 functions** discovered and exported to plain C in `decompiled/tz6_program_all.c` + `decompiled/functions_index.txt` (usable on any PC without needing Ghidra installed!).
   - Ghidra scripts saved in `ghidra_scripts/` (`ExportAllC.java`, `DecompileTargets.java`) to recreate the Ghidra project on any machine if needed.

## How to Recreate the Ghidra Project on a New PC (Optional)
If you want the interactive Ghidra GUI on another PC:
1. Install Ghidra 12.x + `GhidraMn10300` processor module.
2. Wrap the binary:
   ```bash
   node tz6_fw_tool.mjs wrap-elf decrypted_partitions/01_program.bin tz6_program.elf 0x77900000
   ```
3. Import `tz6_program.elf` with language `mn10300:LE:32:default`.

## Suggested Next Steps for the Next Session
1. **Harmless First Flash Test**: Patch a single UI string or `DMC-TZ6` at `0x00FF10`, re-encrypt with `node tz6_fw_tool.mjs encrypt ... --bump-version`, and test flashing on the v1.20 camera.
2. **3rd-Party Battery Unlock**: Trace callers of `"THIS BATTERY CANNOT BE USED"` (`08_osdover.bin` @ `0x0B6518`) in `decompiled/tz6_program_all.c` and patch the check.
3. **Hidden Features (RAW / Manual / Video Limits / Service Mode)**: Inspect `decompiled/tz6_program_all.c` around `0x77948F93` (`\TZ6.AHX`), `0x779491EF` (`A:\TZ6e.upd`), `.RW2`/`.RAW`, and `MODEL_INFO`.
4. **UI Modernization**: Decode palette & font/icon bitmaps in `08_osdover.bin` and `09_osddata.bin`.
