// Generates crisp CyberWarden blue shield icons (32x32, 128x128, 256x256 PNG + Windows ICO) using pure Node.js.
import { mkdirSync, writeFileSync } from "node:fs";
import { deflateSync } from "node:zlib";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

// Destination icons folder expected by tauri.conf.json.
const here = dirname(fileURLToPath(import.meta.url));
const iconsDir = resolve(here, "..", "src-tauri", "icons");
mkdirSync(iconsDir, { recursive: true });

// Compute CRC-32 checksum required by PNG chunks.
function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c ^= buf[i];
    for (let k = 0; k < 8; k++) {
      c = (c >>> 1) ^ (0xedb88320 & -(c & 1));
    }
  }
  return (c ^ 0xffffffff) >>> 0;
}

// Wrap a PNG chunk with length, type, data, and CRC.
function pngChunk(type, data) {
  const typeBuf = Buffer.from(type, "ascii");
  const len = Buffer.alloc(4);
  len.writeUInt32BE(data.length, 0);
  const crcBuf = Buffer.alloc(4);
  crcBuf.writeUInt32BE(crc32(Buffer.concat([typeBuf, data])), 0);
  return Buffer.concat([len, typeBuf, data, crcBuf]);
}

// Render a rounded shield badge with a glowing teal check line as an RGBA PNG buffer.
function renderShieldPng(size) {
  const raw = Buffer.alloc((size * 4 + 1) * size);
  for (let y = 0; y < size; y++) {
    const rowStart = y * (size * 4 + 1);
    raw[rowStart] = 0; // PNG filter type 0 (None)
    for (let x = 0; x < size; x++) {
      const nx = (x + 0.5) / size; // 0..1
      const ny = (y + 0.5) / size; // 0..1
      const dx = Math.abs(nx - 0.5);

      // Shield silhouette: tapered bottom, gently curved top shoulders.
      let inShield = false;
      if (ny >= 0.12 && ny <= 0.88) {
        let halfW;
        if (ny < 0.24) {
          halfW = 0.34 * ((ny - 0.12) / 0.12 * 0.35 + 0.65);
        } else if (ny < 0.52) {
          halfW = 0.34;
        } else {
          const t = (ny - 0.52) / 0.36;
          halfW = 0.34 * Math.max(0, 1 - t * t);
        }
        if (dx <= halfW) inShield = true;
      }

      // Inner shield cutout for crisp border.
      let inInner = false;
      if (ny >= 0.19 && ny <= 0.80) {
        let halfW;
        if (ny < 0.28) {
          halfW = 0.26 * ((ny - 0.19) / 0.09 * 0.35 + 0.65);
        } else if (ny < 0.50) {
          halfW = 0.26;
        } else {
          const t = (ny - 0.50) / 0.30;
          halfW = 0.26 * Math.max(0, 1 - t * t);
        }
        if (dx <= halfW) inInner = true;
      }

      // Checkmark stroke inside the shield.
      const distSeg = (px, py, ax, ay, bx, by) => {
        const vx = bx - ax, vy = by - ay;
        const wx = px - ax, wy = py - ay;
        const t = Math.max(0, Math.min(1, (wx * vx + wy * vy) / (vx * vx + vy * vy)));
        return Math.hypot(px - (ax + t * vx), py - (ay + t * vy));
      };
      const dCheck = Math.min(
        distSeg(nx, ny, 0.36, 0.50, 0.46, 0.61),
        distSeg(nx, ny, 0.46, 0.61, 0.66, 0.39)
      );

      let r = 0, g = 0, b = 0, a = 0;
      if (inShield) {
        // Outer indigo-blue rim.
        r = 79; g = 70; b = 229; a = 255;
        if (inInner) {
          // Deep navy interior with subtle vertical gradient.
          r = Math.round(14 + ny * 18);
          g = Math.round(20 + ny * 24);
          b = Math.round(42 + ny * 34);
          a = 255;
        }
        if (dCheck < 0.052) {
          // Bright emerald-teal checkmark.
          r = 63; g = 201; b = 184; a = 255;
        }
      }

      const p = rowStart + 1 + x * 4;
      raw[p] = r;
      raw[p + 1] = g;
      raw[p + 2] = b;
      raw[p + 3] = a;
    }
  }

  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(size, 0);
  ihdr.writeUInt32BE(size, 4);
  ihdr[8] = 8; // 8-bit depth
  ihdr[9] = 6; // RGBA
  ihdr[10] = 0;
  ihdr[11] = 0;
  ihdr[12] = 0;

  return Buffer.concat([
    Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]),
    pngChunk("IHDR", ihdr),
    pngChunk("IDAT", deflateSync(raw)),
    pngChunk("IEND", Buffer.alloc(0)),
  ]);
}

// Wrap a 256x256 PNG inside a valid Windows .ico container (Vista+ PNG-in-ICO format).
function buildIcoFromPng(pngBuf) {
  const header = Buffer.alloc(6);
  header.writeUInt16LE(0, 0); // reserved
  header.writeUInt16LE(1, 2); // icon type
  header.writeUInt16LE(1, 4); // 1 image

  const entry = Buffer.alloc(16);
  entry[0] = 0; // 0 means 256px width
  entry[1] = 0; // 0 means 256px height
  entry[2] = 0;
  entry[3] = 0;
  entry.writeUInt16LE(1, 4); // color planes
  entry.writeUInt16LE(32, 6); // 32-bit RGBA
  entry.writeUInt32LE(pngBuf.length, 8);
  entry.writeUInt32LE(6 + 16, 12); // offset

  return Buffer.concat([header, entry, pngBuf]);
}

const png32 = renderShieldPng(32);
const png128 = renderShieldPng(128);
const png256 = renderShieldPng(256);

writeFileSync(resolve(iconsDir, "32x32.png"), png32);
writeFileSync(resolve(iconsDir, "128x128.png"), png128);
writeFileSync(resolve(iconsDir, "128x128@2x.png"), png256);
writeFileSync(resolve(iconsDir, "icon.ico"), buildIcoFromPng(png256));

console.log(`Generated CyberWarden icons in ${iconsDir}`);
