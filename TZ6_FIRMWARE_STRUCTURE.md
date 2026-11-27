# Architecture & Déchiffrement Intégral du Firmware `TZ6__130.bin` (Panasonic Lumix DMC-TZ6)

## 1. Algorithme de Chiffrement Panasonic `UPD` Mode 2 (Cassé & Vérifié)

- **Générateur** : Mersenne Twister 32 bits (`MT19937`, état initial de 624 mots sauvegardé dans `tz6_mt19937_state.json`).
- **Règle de chiffrement / déchiffrement** sur chaque mot 32 bits Little-Endian `P` de `0x000200` à `0x9605FF` :
  ```c
  uint32_t C = P ^ temper(W[idx]);
  idx += 1 + (__builtin_popcount(P) & 1); // +2 si popcount(P) impair, +1 si pair !
  ```
- **Intégrité (`0x040..0x04F`)** : `MD5(Plaintext[0x200..EOF])`
  - `TZ6__120.bin` (v1.20) : `ee469a85b0736609872c6f8218722089` (VÉRIFIÉ 100 %)
  - `TZ6__130.bin` (v1.30) : `d1ba6dcd0c7ba8e7c15fad33e6566919` (VÉRIFIÉ 100 %)

## 2. Table des 10 Partitions Internes (`0x000400` – `0x0004F3`)

| # | Nom | Offset `.bin` | Taille | Adresse Flash | Rôle |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `00` | `boot` | `0x000600` | `16 Kio` (`0x004000`) | `0x00000000` | Bootloader MN103S & pilote Flash ECC |
| `01` | `program` | `0x004600` | `4.50 Mio` (`0x480000`) | `0x00010000` | RTOS µITRON & firmware principal DMC-TZ6 (version interne `@0x4E00`) |
| `02` | `storage` | `0x484600` | `0 o` | `0x00600000` | Base zone paramètres |
| `03` | `eep_ow_a` | `0x484600` | `8 Kio` (`0x002000`) | `0x00600000` | Overlay EEPROM banque A |
| `04` | `eep_ow_b` | `0x486600` | `8 Kio` (`0x002000`) | `0x00604000` | Overlay EEPROM banque B |
| `05` | `eep_adj` | `0x488600` | `12 Kio` (`0x003000`) | `0x00608000` | Calibration capteur/optique |
| `06` | `eep_fix` | `0x48B600` | `20 Kio` (`0x005000`) | `0x0060B000` | Constantes fixes EEPROM |
| `07` | `history` | `0x490600` | `64 Kio` (`0x010000`) | `0x00610000` | Journal d'erreurs système |
| `08` | `osdover` | `0x4A0600` | `2.25 Mio` (`0x240000`) | `0x00620000` | Graphismes OSD |
| `09` | `osddata` | `0x6E0600` | `2.50 Mio` (`0x280000`) | `0x00860000` | Textes multilingues UTF-16LE & icônes |

## 3. Commandes `tz6_fw_tool.mjs`

```powershell
node tz6_fw_tool.mjs info TZ6__130.bin
node tz6_fw_tool.mjs decrypt TZ6__130.bin TZ6__130_DECRYPTED.bin
node tz6_fw_tool.mjs unpack TZ6__130_DECRYPTED.bin decrypted_partitions
node tz6_fw_tool.mjs encrypt TZ6__130_DECRYPTED.bin TZ6__140.bin --version 1.40
node tz6_fw_tool.mjs wrap-elf decrypted_partitions/01_program.bin ghidra_work/tz6_program.elf 0x74800000
```
