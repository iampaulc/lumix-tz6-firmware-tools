#!/usr/bin/env node
/**
 * tz6_fw_tool.mjs — Boîte à outils complète Panasonic Lumix DMC-TZ6 / ZS1 (Déchiffrement, Extraction, Re-chiffrement & ELF Ghidra)
 *
 * Algorithme de chiffrement Panasonic UPD Mode 2 (cassé & vérifié bit-à-bit par MD5/SHA-256) :
 *   - Générateur : Mersenne Twister 32 bits (MT19937, N=624, M=397, MATRIX_A=0x9908b0df)
 *   - Loi d'avancement à pas variable (anti-cryptanalyse Panasonic) sur chaque mot 32 bits Little-Endian P :
 *       C = P ^ temper(W[idx]);
 *       idx += 1 + (popcount32(P) & 1);   // Saute 1 mot MT19937 supplémentaire si P a un nombre impair de bits à 1 !
 *   - Empreinte d'intégrité Header[0x040..0x04F] = MD5(Plaintext[0x200..EOF])
 *
 * Commandes :
 *   node tz6_fw_tool.mjs info <TZ6__130.bin>
 *   node tz6_fw_tool.mjs decrypt <TZ6__130.bin> <TZ6__130_DECRYPTED.bin>
 *   node tz6_fw_tool.mjs unpack <TZ6__130_DECRYPTED.bin> <decrypted_partitions>
 *   node tz6_fw_tool.mjs encrypt <TZ6__130_DECRYPTED.bin> <TZ6__140.bin> [--version 1.40]
 *   node tz6_fw_tool.mjs wrap-elf <01_program.bin> <program.elf> [0x74800000]
 */

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import zlib from 'node:zlib';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const STATE_PATH = path.join(__dirname, 'tz6_mt19937_state.json');

function temper(y) {
  y = y >>> 0;
  y ^= y >>> 11;
  y ^= ((y << 7) & 0x9d2c5680) >>> 0;
  y ^= ((y << 15) & 0xefc60000) >>> 0;
  y ^= y >>> 18;
  return y >>> 0;
}

function popcnt32(x) {
  x = x >>> 0;
  x = x - ((x >>> 1) & 0x55555555);
  x = (x & 0x33333333) + ((x >>> 2) & 0x33333333);
  return (((x + (x >>> 4)) & 0x0f0f0f0f) * 0x01010101) >>> 24;
}

function loadMtStream(maxWords = 3300000) {
  if (!fs.existsSync(STATE_PATH)) {
    throw new Error(`Fichier d'état MT19937 introuvable : ${STATE_PATH}`);
  }
  const seed624 = JSON.parse(fs.readFileSync(STATE_PATH, 'utf8'));
  const W = new Uint32Array(maxWords);
  for (let i = 0; i < 624; i++) W[i] = seed624[i] >>> 0;
  for (let k = 624; k < maxWords; k++) {
    const y = ((W[k - 624] & 0x80000000) | (W[k - 623] & 0x7fffffff)) >>> 0;
    W[k] = (W[k - 227] ^ (y >>> 1) ^ ((y & 1) ? 0x9908b0df : 0)) >>> 0;
  }
  return W;
}

function shannonEntropy(buf) {
  if (buf.length === 0) return 0;
  const counts = new Uint32Array(256);
  for (let i = 0; i < buf.length; i++) counts[buf[i]]++;
  let h = 0;
  for (let i = 0; i < 256; i++) {
    if (counts[i] > 0) {
      const p = counts[i] / buf.length;
      h -= p * Math.log2(p);
    }
  }
  return h;
}

function parseUpdHeader(buf) {
  const magic = buf.subarray(0x00, 0x04).toString('ascii');
  if (magic !== 'UPD\0') {
    throw new Error(`Signature magique invalide : attendu "UPD\\0", obtenu ${JSON.stringify(magic)}`);
  }
  const modelRaw = buf.subarray(0x0c, 0x1c);
  const z = modelRaw.indexOf(0);
  const fwVersionBcd = buf.readUInt16LE(0x1e);
  return {
    headerSize: buf.readUInt32LE(0x04),
    formatVerHex: '0x' + buf.readUInt32LE(0x08).toString(16).padStart(8, '0'),
    modelId: modelRaw.subarray(0, z === -1 ? 16 : z).toString('ascii'),
    platformCode: buf.readUInt16LE(0x1c),
    fwVersionBcd,
    fwVersionStr: `${(fwVersionBcd >> 8).toString(16)}.${(fwVersionBcd & 0xff).toString(16).padStart(2, '0')}`,
    securityMode: buf.readUInt32LE(0x2c),
    payloadOffset: buf.readUInt32LE(0x38),
    payloadLength: buf.readUInt32LE(0x3c),
    md5Expected: buf.subarray(0x40, 0x50).toString('hex'),
  };
}

function cmdInfo(filePath) {
  const buf = fs.readFileSync(filePath);
  const info = parseUpdHeader(buf);
  const sha256 = crypto.createHash('sha256').update(buf).digest('hex');
  const crc32 = (zlib.crc32(buf.subarray(0x200)) >>> 0).toString(16).padStart(8, '0');
  console.log('=== PANASONIC LUMIX DMC-TZ6 UPD INSPECTOR ===');
  console.log(`Fichier               : ${path.resolve(filePath)} (${buf.length} octets)`);
  console.log(`SHA-256               : ${sha256}`);
  console.log(`CRC-32 [0x200..EOF]   : 0x${crc32}`);
  console.log(`Modèle / Plateforme   : "${info.modelId}" (0x${info.platformCode.toString(16).padStart(4, '0')})`);
  console.log(`Version BCD           : v${info.fwVersionStr} (0x${info.fwVersionBcd.toString(16).padStart(4, '0')})`);
  console.log(`MD5 clair (@0x040)    : ${info.md5Expected}`);
  console.log(`Entropie [0x200..EOF] : ${shannonEntropy(buf.subarray(0x200)).toFixed(4)} bits/octet`);
}

function cmdDecrypt(inPath, outPath) {
  const enc = fs.readFileSync(inPath);
  const info = parseUpdHeader(enc);
  const nWords = (enc.length - 0x200) >>> 2;
  const W = loadMtStream(Math.ceil(nWords * 1.6));
  const out = Buffer.from(enc);

  let idx = 0;
  for (let i = 0; i < nWords; i++) {
    const c = enc.readUInt32LE(0x200 + i * 4);
    const p = (c ^ temper(W[idx])) >>> 0;
    out.writeUInt32LE(p, 0x200 + i * 4);
    idx += 1 + (popcnt32(p) & 1);
  }

  const md5Actual = crypto.createHash('md5').update(out.subarray(0x200)).digest('hex');
  const ok = md5Actual === info.md5Expected;
  fs.writeFileSync(outPath, out);
  console.log(`Image déchiffrée écrite : ${path.resolve(outPath)}`);
  console.log(`MD5 attendu (@0x040)    : ${info.md5Expected}`);
  console.log(`MD5 calculé sur clair   : ${md5Actual} -> ${ok ? 'INTEGRITE 100% VERIFIEE !' : 'ATTENTION: MISMATCH !'}`);
  if (!ok) process.exit(2);
}

function cmdEncrypt(inPlainPath, outEncPath, newVerStr = null) {
  const plain = Buffer.from(fs.readFileSync(inPlainPath));
  parseUpdHeader(plain);

  if (newVerStr) {
    const [maj, min] = newVerStr.split('.');
    const bcd = ((parseInt(maj, 16) & 0xff) << 8) | (parseInt(min.padEnd(2, '0'), 16) & 0xff);
    // Met à jour les 3 emplacements de version (en-tête externe 0x01E, en-tête interne 0x212, bloc program 0x4E00)
    plain.writeUInt16LE(bcd, 0x01e);
    plain.writeUInt16LE(bcd, 0x212);
    if (plain.length > 0x4e02) plain.writeUInt16LE(bcd, 0x4e00);
    console.log(`Version BCD mise à jour vers v${newVerStr} (0x${bcd.toString(16).padStart(4, '0')}) aux offsets 0x01E, 0x212 et 0x4E00.`);
  }

  // Recalcule le MD5 du payload clair [0x200..EOF] et l'inscrit à 0x040..0x04F
  const md5Plain = crypto.createHash('md5').update(plain.subarray(0x200)).digest();
  md5Plain.copy(plain, 0x040);

  const nWords = (plain.length - 0x200) >>> 2;
  const W = loadMtStream(Math.ceil(nWords * 1.6));
  const out = Buffer.from(plain);

  let idx = 0;
  for (let i = 0; i < nWords; i++) {
    const p = plain.readUInt32LE(0x200 + i * 4);
    const c = (p ^ temper(W[idx])) >>> 0;
    out.writeUInt32LE(c, 0x200 + i * 4);
    idx += 1 + (popcnt32(p) & 1);
  }

  fs.writeFileSync(outEncPath, out);
  const sha256 = crypto.createHash('sha256').update(out).digest('hex');
  console.log(`Firmware chiffré généré : ${path.resolve(outEncPath)}`);
  console.log(`MD5 inscrit (@0x040)    : ${md5Plain.toString('hex')}`);
  console.log(`SHA-256 final           : ${sha256}`);
}

function cmdUnpack(inPlainPath, outDir) {
  const f = fs.readFileSync(inPlainPath);
  const count = f.readUInt32LE(0x400);
  fs.mkdirSync(outDir, { recursive: true });
  const manifest = [];

  for (let i = 0; i < count; i++) {
    const base = 0x404 + i * 24;
    const nameRaw = f.subarray(base, base + 12);
    const z = nameRaw.indexOf(0);
    const name = nameRaw.subarray(0, z === -1 ? 12 : z).toString('ascii');
    const relOff = f.readUInt32LE(base + 12);
    const size = f.readUInt32LE(base + 16);
    const flashAddr = f.readUInt32LE(base + 20);
    const fileOff = 0x200 + relOff;
    const outFile = `${String(i).padStart(2, '0')}_${name}.bin`;
    if (size > 0) {
      fs.writeFileSync(path.join(outDir, outFile), f.subarray(fileOff, fileOff + size));
    }
    manifest.push({ index: i, name, fileOffsetHex: '0x' + fileOff.toString(16), size, flashAddrHex: '0x' + flashAddr.toString(16).padStart(8, '0'), file: size > 0 ? outFile : null });
    console.log(`  [${String(i).padStart(2, '0')}] ${name.padEnd(10)} offset=0x${fileOff.toString(16).padStart(6, '0')}  size=0x${size.toString(16).padStart(6, '0')}  flash=0x${flashAddr.toString(16).padStart(8, '0')}`);
  }
  fs.writeFileSync(path.join(outDir, 'partitions.json'), JSON.stringify(manifest, null, 2));
  console.log(`${count} partitions extraites dans : ${path.resolve(outDir)}`);
}

function cmdWrapElf(rawPath, outElfPath, baseHex = '0x74800000') {
  const rawCode = fs.readFileSync(rawPath);
  const baseAddr = Number(baseHex) >>> 0;
  const codeOffset = 0x1000;
  const shstrtab = Buffer.from('\0.text\0.sdram_bss\0.mmio\0.shstrtab\0', 'ascii');
  const shstrOffset = codeOffset + rawCode.length;
  const shdrOffset = (shstrOffset + shstrtab.length + 3) & ~3;
  const shdrCount = 5;
  const elf = Buffer.alloc(shdrOffset + shdrCount * 40, 0);

  elf.writeUInt8(0x7f, 0); elf.write('ELF', 1, 'ascii');
  elf.writeUInt8(1, 4); elf.writeUInt8(1, 5); elf.writeUInt8(1, 6);
  elf.writeUInt16LE(2, 16);  // ET_EXEC
  elf.writeUInt16LE(89, 18); // EM_MN10300
  elf.writeUInt32LE(1, 20);
  elf.writeUInt32LE(baseAddr, 24);
  elf.writeUInt32LE(52, 28);
  elf.writeUInt32LE(shdrOffset, 32);
  elf.writeUInt16LE(52, 40);
  elf.writeUInt16LE(32, 42);
  elf.writeUInt16LE(3, 44);
  elf.writeUInt16LE(40, 46);
  elf.writeUInt16LE(shdrCount, 48);
  elf.writeUInt16LE(4, 50);

  const phdrs = [
    [1, codeOffset, baseAddr, baseAddr, rawCode.length, rawCode.length, 5, 0x1000],
    [1, 0, 0x77900000, 0x77900000, 0, 0x00400000, 6, 0x1000],
    [1, 0, 0x9c000000, 0x9c000000, 0, 0x00100000, 6, 0x1000],
  ];
  phdrs.forEach((ph, idx) => ph.forEach((v, j) => elf.writeUInt32LE(v >>> 0, 52 + idx * 32 + j * 4)));

  rawCode.copy(elf, codeOffset);
  shstrtab.copy(elf, shstrOffset);

  const shdrs = [
    [1, 1, 6, baseAddr, codeOffset, rawCode.length, 4],
    [7, 8, 3, 0x77900000, shstrOffset, 0x00400000, 4],
    [18, 8, 3, 0x9c000000, shstrOffset, 0x00100000, 4],
    [24, 3, 0, 0, shstrOffset, shstrtab.length, 1],
  ];
  shdrs.forEach((sh, idx) => {
    const s = shdrOffset + (idx + 1) * 40;
    elf.writeUInt32LE(sh[0], s + 0);
    elf.writeUInt32LE(sh[1], s + 4);
    elf.writeUInt32LE(sh[2], s + 8);
    elf.writeUInt32LE(sh[3] >>> 0, s + 12);
    elf.writeUInt32LE(sh[4], s + 16);
    elf.writeUInt32LE(sh[5], s + 20);
    elf.writeUInt32LE(sh[6], s + 32);
  });

  fs.writeFileSync(outElfPath, elf);
  console.log(`ELF32 EM_MN10300 généré : ${path.resolve(outElfPath)} (base = 0x${baseAddr.toString(16)})`);
}

const [, , cmd = 'info', a1 = 'TZ6__130.bin', a2, a3, a4] = process.argv;
if (cmd === 'info') cmdInfo(a1);
else if (cmd === 'decrypt') cmdDecrypt(a1, a2 || a1.replace(/\.bin$/i, '_DECRYPTED.bin'));
else if (cmd === 'encrypt') {
  const verIdx = process.argv.indexOf('--version');
  const ver = verIdx !== -1 ? process.argv[verIdx + 1] : null;
  cmdEncrypt(a1, a2 || 'TZ6_CUSTOM.bin', ver);
} else if (cmd === 'unpack') cmdUnpack(a1, a2 || 'decrypted_partitions');
else if (cmd === 'wrap-elf') cmdWrapElf(a1, a2 || 'out.elf', a3 || '0x74800000');
else console.error('Usage: node tz6_fw_tool.mjs <info|decrypt|unpack|encrypt|wrap-elf> ...');
