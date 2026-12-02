#!/usr/bin/env node
/**
 * Reproducible zero-dependency LATET Marble Bust app icon generator.
 *
 * Reads the committed transparent-background bust asset at
 * `apps/desktop/src/assets/latet-bust.png` and composites it centered with
 * restrained breathing room onto LATET's matte charcoal (#0B0B0D) rounded
 * squircle tile with a subtle top sheen and hairline #23232A border
 * (zero external binaries, zero network fetches, deterministic bytes).
 *
 * Outputs into `apps/desktop/src-tauri/icons/`:
 *   - 32x32.png         (32x32 RGBA)
 *   - 128x128.png       (128x128 RGBA)
 *   - 128x128@2x.png    (256x256 RGBA)
 *   - icon.png          (512x512 RGBA)
 *   - icon.ico          (multi-entry Windows ICO: 16, 32, 48, 64, 128, 256 PNG frames)
 */

import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');
const SOURCE_BUST_PNG = path.join(REPO_ROOT, 'apps', 'desktop', 'src', 'assets', 'latet-bust.png');
const ICONS_DIR = path.join(REPO_ROOT, 'apps', 'desktop', 'src-tauri', 'icons');

// Palette strictly aligned with apps/desktop/src/brand.ts + Sovereign Vault tile
const COLOR_TILE = [0x0b, 0x0b, 0x0d];       // #0B0B0D matte charcoal
const COLOR_TILE_TOP = [0x15, 0x15, 0x1a];   // subtle ambient top sheen inside tile
const COLOR_BORDER = [0x23, 0x23, 0x2a];     // #23232A hairline border

// ==================== PNG DECODER (8-bit RGBA, all 5 filter types) ====================

function paethPredictor(a, b, c) {
  const p = a + b - c;
  const pa = Math.abs(p - a);
  const pb = Math.abs(p - b);
  const pc = Math.abs(p - c);
  if (pa <= pb && pa <= pc) return a;
  if (pb <= pc) return b;
  return c;
}

function decodePngRgba(buf) {
  const sig = [137, 80, 78, 71, 13, 10, 26, 10];
  for (let i = 0; i < 8; i++) {
    if (buf[i] !== sig[i]) {
      throw new Error('Invalid PNG signature');
    }
  }

  let width = 0;
  let height = 0;
  let bitDepth = 0;
  let colorType = 0;
  const idatChunks = [];

  let offset = 8;
  while (offset + 8 <= buf.length) {
    const length = buf.readUInt32BE(offset);
    const type = buf.toString('ascii', offset + 4, offset + 8);
    const dataStart = offset + 8;
    const dataEnd = dataStart + length;
    if (dataEnd + 4 > buf.length) {
      throw new Error(`Truncated PNG chunk: ${type}`);
    }
    const data = buf.subarray(dataStart, dataEnd);
    if (type === 'IHDR') {
      width = data.readUInt32BE(0);
      height = data.readUInt32BE(4);
      bitDepth = data[8];
      colorType = data[9];
      if (bitDepth !== 8 || (colorType !== 6 && colorType !== 2)) {
        throw new Error(`Unsupported PNG format: bitDepth=${bitDepth}, colorType=${colorType}`);
      }
      if (data[12] !== 0) {
        throw new Error('Interlaced PNG is not supported');
      }
    } else if (type === 'IDAT') {
      idatChunks.push(data);
    } else if (type === 'IEND') {
      break;
    }
    offset = dataEnd + 4;
  }

  if (width <= 0 || height <= 0 || idatChunks.length === 0) {
    throw new Error('Missing IHDR or IDAT in source PNG');
  }

  const bpp = colorType === 6 ? 4 : 3;
  const stride = width * bpp;
  const inflated = zlib.inflateSync(Buffer.concat(idatChunks));
  if (inflated.length !== height * (stride + 1)) {
    throw new Error(`Unexpected inflated PNG size: ${inflated.length}`);
  }

  const raw = Buffer.alloc(height * stride);
  for (let y = 0; y < height; y++) {
    const filterType = inflated[y * (stride + 1)];
    const srcRow = y * (stride + 1) + 1;
    const dstRow = y * stride;
    for (let i = 0; i < stride; i++) {
      const xByte = inflated[srcRow + i];
      const a = i >= bpp ? raw[dstRow + i - bpp] : 0;
      const b = y > 0 ? raw[dstRow - stride + i] : 0;
      const c = y > 0 && i >= bpp ? raw[dstRow - stride + i - bpp] : 0;
      let recon;
      switch (filterType) {
        case 0: recon = xByte; break;
        case 1: recon = (xByte + a) & 0xff; break;
        case 2: recon = (xByte + b) & 0xff; break;
        case 3: recon = (xByte + ((a + b) >> 1)) & 0xff; break;
        case 4: recon = (xByte + paethPredictor(a, b, c)) & 0xff; break;
        default: throw new Error(`Unknown PNG filter type: ${filterType}`);
      }
      raw[dstRow + i] = recon;
    }
  }

  if (colorType === 6) {
    return { width, height, rgba: raw };
  }

  // Upgrade RGB to RGBA
  const rgba = Buffer.alloc(width * height * 4);
  for (let p = 0; p < width * height; p++) {
    rgba[p * 4 + 0] = raw[p * 3 + 0];
    rgba[p * 4 + 1] = raw[p * 3 + 1];
    rgba[p * 4 + 2] = raw[p * 3 + 2];
    rgba[p * 4 + 3] = 255;
  }
  return { width, height, rgba };
}

// ==================== LANCZOS-3 PREMULTIPLIED RESAMPLER ====================

function lanczos3(x) {
  if (x === 0) return 1;
  const ax = Math.abs(x);
  if (ax >= 3) return 0;
  const px = Math.PI * ax;
  return (Math.sin(px) / px) * (Math.sin(px / 3) / (px / 3));
}

function resampleRgbaPremul(src, dstW, dstH) {
  const { width: srcW, height: srcH, rgba } = src;
  const scaleX = srcW / dstW;
  const scaleY = srcH / dstH;

  // Pass 1: Horizontal (srcW x srcH -> dstW x srcH) in premultiplied RGBA
  const tmpR = new Float32Array(dstW * srcH);
  const tmpG = new Float32Array(dstW * srcH);
  const tmpB = new Float32Array(dstW * srcH);
  const tmpA = new Float32Array(dstW * srcH);

  const radX = 3 * Math.max(1, scaleX);
  const invScaleX = 1 / Math.max(1, scaleX);

  for (let y = 0; y < srcH; y++) {
    for (let dx = 0; dx < dstW; dx++) {
      const center = (dx + 0.5) * scaleX - 0.5;
      const xStart = Math.max(0, Math.floor(center - radX));
      const xEnd = Math.min(srcW - 1, Math.ceil(center + radX));
      let wSum = 0;
      let rSum = 0;
      let gSum = 0;
      let bSum = 0;
      let aSum = 0;
      for (let sx = xStart; sx <= xEnd; sx++) {
        const w = lanczos3((sx - center) * invScaleX);
        if (w === 0) continue;
        const o = (y * srcW + sx) * 4;
        const a = rgba[o + 3] / 255;
        wSum += w;
        aSum += w * a;
        rSum += w * rgba[o] * a;
        gSum += w * rgba[o + 1] * a;
        bSum += w * rgba[o + 2] * a;
      }
      const outIdx = y * dstW + dx;
      const inv = wSum !== 0 ? 1 / wSum : 0;
      tmpR[outIdx] = rSum * inv;
      tmpG[outIdx] = gSum * inv;
      tmpB[outIdx] = bSum * inv;
      tmpA[outIdx] = aSum * inv;
    }
  }

  // Pass 2: Vertical (dstW x srcH -> dstW x dstH)
  const out = Buffer.alloc(dstW * dstH * 4);
  const radY = 3 * Math.max(1, scaleY);
  const invScaleY = 1 / Math.max(1, scaleY);

  for (let dy = 0; dy < dstH; dy++) {
    const center = (dy + 0.5) * scaleY - 0.5;
    const yStart = Math.max(0, Math.floor(center - radY));
    const yEnd = Math.min(srcH - 1, Math.ceil(center + radY));
    for (let dx = 0; dx < dstW; dx++) {
      let wSum = 0;
      let rSum = 0;
      let gSum = 0;
      let bSum = 0;
      let aSum = 0;
      for (let sy = yStart; sy <= yEnd; sy++) {
        const w = lanczos3((sy - center) * invScaleY);
        if (w === 0) continue;
        const inIdx = sy * dstW + dx;
        wSum += w;
        aSum += w * tmpA[inIdx];
        rSum += w * tmpR[inIdx];
        gSum += w * tmpG[inIdx];
        bSum += w * tmpB[inIdx];
      }
      const inv = wSum !== 0 ? 1 / wSum : 0;
      const a = Math.max(0, Math.min(1, aSum * inv));
      const o = (dy * dstW + dx) * 4;
      if (a <= 1 / 510) {
        out[o] = 0;
        out[o + 1] = 0;
        out[o + 2] = 0;
        out[o + 3] = 0;
      } else {
        out[o] = Math.max(0, Math.min(255, Math.round((rSum * inv) / a)));
        out[o + 1] = Math.max(0, Math.min(255, Math.round((gSum * inv) / a)));
        out[o + 2] = Math.max(0, Math.min(255, Math.round((bSum * inv) / a)));
        out[o + 3] = Math.max(0, Math.min(255, Math.round(a * 255)));
      }
    }
  }
  return { width: dstW, height: dstH, rgba: out };
}

// ==================== TILE SDF & COMPOSITING ====================

function sdRoundedBox(x, y, cx, cy, hx, hy, r) {
  const qx = Math.abs(x - cx) - (hx - r);
  const qy = Math.abs(y - cy) - (hy - r);
  const outX = qx > 0 ? qx : 0;
  const outY = qy > 0 ? qy : 0;
  const outside = Math.hypot(outX, outY);
  const inside = Math.min(Math.max(qx, qy), 0);
  return outside + inside - r;
}

function renderIconRgba(size, sourceBust) {
  const rgba = Buffer.alloc(size * size * 4);

  // 1. Render supersampled matte charcoal (#0B0B0D) rounded squircle tile with #23232A hairline border
  const ss = size <= 64 ? 8 : 4;
  const invSs = 1 / ss;
  const invSamples = 1 / (ss * ss);
  const scale = 40 / size;

  const tileHalf = 19.0; // 38x38 tile in 40x40 canvas (clean 2.5% outer breathing margin)
  const tileCorner = 8.4;
  const borderThickness = Math.max(0.72, 0.85 * scale);

  for (let py = 0; py < size; py++) {
    for (let px = 0; px < size; px++) {
      let accR = 0;
      let accG = 0;
      let accB = 0;
      let accA = 0;

      for (let sy = 0; sy < ss; sy++) {
        const y = (py + (sy + 0.5) * invSs) * scale;
        for (let sx = 0; sx < ss; sx++) {
          const x = (px + (sx + 0.5) * invSs) * scale;
          const tileD = sdRoundedBox(x, y, 20, 20, tileHalf, tileHalf, tileCorner);
          if (tileD > 0) continue;

          // Subtle top-center ambient matte charcoal lift inside tile
          const dxN = (x - 20) / 19;
          const dyN = (y - 9) / 28;
          const sheen = Math.max(0, 1 - (dxN * dxN * 0.45 + dyN * dyN * 0.85));
          let r = COLOR_TILE[0] + (COLOR_TILE_TOP[0] - COLOR_TILE[0]) * sheen;
          let g = COLOR_TILE[1] + (COLOR_TILE_TOP[1] - COLOR_TILE[1]) * sheen;
          let b = COLOR_TILE[2] + (COLOR_TILE_TOP[2] - COLOR_TILE[2]) * sheen;

          if (tileD >= -borderThickness) {
            r = COLOR_BORDER[0];
            g = COLOR_BORDER[1];
            b = COLOR_BORDER[2];
          }

          accR += r;
          accG += g;
          accB += b;
          accA += 1;
        }
      }

      const idx = (py * size + px) * 4;
      const outA = accA * invSamples;
      if (outA <= 1e-6) {
        rgba[idx] = 0;
        rgba[idx + 1] = 0;
        rgba[idx + 2] = 0;
        rgba[idx + 3] = 0;
      } else {
        const invA = 1 / accA;
        rgba[idx] = Math.min(255, Math.max(0, Math.round(accR * invA)));
        rgba[idx + 1] = Math.min(255, Math.max(0, Math.round(accG * invA)));
        rgba[idx + 2] = Math.min(255, Math.max(0, Math.round(accB * invA)));
        rgba[idx + 3] = Math.min(255, Math.max(0, Math.round(outA * 255)));
      }
    }
  }

  // 2. Resample the transparent marble bust with ~11% breathing room inside the tile interior
  //    (tile interior spans ~91.4% of canvas; bust height = 74% leaves ~10% inner margin top & bottom)
  const bustH = Math.max(10, Math.round(size * 0.74));
  const bustW = Math.max(8, Math.round((bustH * sourceBust.width) / sourceBust.height));
  const scaledBust = resampleRgbaPremul(sourceBust, bustW, bustH);

  const offsetX = Math.round((size - bustW) / 2);
  const offsetY = Math.round((size - bustH) / 2);

  // 3. Alpha-composite the marble bust inside the tile (clipped to tile alpha so edges stay crisp)
  for (let by = 0; by < bustH; by++) {
    const dy = offsetY + by;
    if (dy < 0 || dy >= size) continue;
    for (let bx = 0; bx < bustW; bx++) {
      const dx = offsetX + bx;
      if (dx < 0 || dx >= size) continue;

      const sOff = (by * bustW + bx) * 4;
      const sA = scaledBust.rgba[sOff + 3] / 255;
      if (sA <= 0) continue;

      const dOff = (dy * size + dx) * 4;
      const dA = rgba[dOff + 3] / 255;
      if (dA <= 0) continue;

      // Porter-Duff source-atop so the bust never bleeds outside the rounded tile silhouette
      const outR = scaledBust.rgba[sOff] * sA + rgba[dOff] * (1 - sA);
      const outG = scaledBust.rgba[sOff + 1] * sA + rgba[dOff + 1] * (1 - sA);
      const outB = scaledBust.rgba[sOff + 2] * sA + rgba[dOff + 2] * (1 - sA);

      rgba[dOff] = Math.min(255, Math.max(0, Math.round(outR)));
      rgba[dOff + 1] = Math.min(255, Math.max(0, Math.round(outG)));
      rgba[dOff + 2] = Math.min(255, Math.max(0, Math.round(outB)));
    }
  }

  return rgba;
}

// ==================== PNG & MULTI-ENTRY ICO ENCODER ====================

const CRC_TABLE = new Uint32Array(256);
for (let n = 0; n < 256; n++) {
  let c = n;
  for (let k = 0; k < 8; k++) {
    c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  }
  CRC_TABLE[n] = c >>> 0;
}

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

function pngChunk(type, data) {
  const typeBuf = Buffer.from(type, 'ascii');
  const lenBuf = Buffer.alloc(4);
  lenBuf.writeUInt32BE(data.length, 0);
  const crcInput = Buffer.concat([typeBuf, data]);
  const crcBuf = Buffer.alloc(4);
  crcBuf.writeUInt32BE(crc32(crcInput), 0);
  return Buffer.concat([lenBuf, typeBuf, data, crcBuf]);
}

function encodePngRgba(size, rgba) {
  const signature = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(size, 0);
  ihdr.writeUInt32BE(size, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 6; // RGBA
  ihdr[10] = 0; // deflate
  ihdr[11] = 0; // adaptive filter
  ihdr[12] = 0; // non-interlaced

  const stride = size * 4;
  const raw = Buffer.alloc(size * (stride + 1));
  for (let y = 0; y < size; y++) {
    raw[y * (stride + 1)] = 0; // filter type None
    rgba.copy(raw, y * (stride + 1) + 1, y * stride, (y + 1) * stride);
  }

  const compressed = zlib.deflateSync(raw, { level: 9 });
  return Buffer.concat([
    signature,
    pngChunk('IHDR', ihdr),
    pngChunk('IDAT', compressed),
    pngChunk('IEND', Buffer.alloc(0)),
  ]);
}

function encodeMultiEntryIco(frames) {
  const count = frames.length;
  const header = Buffer.alloc(6 + count * 16);
  header.writeUInt16LE(0, 0);     // reserved
  header.writeUInt16LE(1, 2);     // type = ICO
  header.writeUInt16LE(count, 4); // image count

  let offset = header.length;
  for (let i = 0; i < count; i++) {
    const { size, png } = frames[i];
    const base = 6 + i * 16;
    header[base + 0] = size >= 256 ? 0 : size; // width (0 means 256)
    header[base + 1] = size >= 256 ? 0 : size; // height (0 means 256)
    header[base + 2] = 0;                      // color palette count
    header[base + 3] = 0;                      // reserved
    header.writeUInt16LE(1, base + 4);         // color planes
    header.writeUInt16LE(32, base + 6);        // bits per pixel
    header.writeUInt32LE(png.length, base + 8);
    header.writeUInt32LE(offset, base + 12);
    offset += png.length;
  }

  return Buffer.concat([header, ...frames.map((f) => f.png)]);
}

function main() {
  if (!fs.existsSync(SOURCE_BUST_PNG)) {
    throw new Error(`Missing transparent bust asset: ${SOURCE_BUST_PNG}`);
  }
  const sourceBust = decodePngRgba(fs.readFileSync(SOURCE_BUST_PNG));
  console.log(
    `Loaded ${path.relative(REPO_ROOT, SOURCE_BUST_PNG)} (${sourceBust.width}x${sourceBust.height})`,
  );

  fs.mkdirSync(ICONS_DIR, { recursive: true });

  const sizesNeeded = [16, 32, 48, 64, 128, 256, 512];
  const pngBySize = new Map();
  for (const size of sizesNeeded) {
    const rgba = renderIconRgba(size, sourceBust);
    const png = encodePngRgba(size, rgba);
    pngBySize.set(size, png);
  }

  const outputs = [
    ['32x32.png', pngBySize.get(32)],
    ['128x128.png', pngBySize.get(128)],
    ['128x128@2x.png', pngBySize.get(256)],
    ['icon.png', pngBySize.get(512)],
    [
      'icon.ico',
      encodeMultiEntryIco(
        [16, 32, 48, 64, 128, 256].map((size) => ({
          size,
          png: pngBySize.get(size),
        })),
      ),
    ],
  ];

  for (const [name, data] of outputs) {
    const dst = path.join(ICONS_DIR, name);
    fs.writeFileSync(dst, data);
    console.log(`Generated ${path.relative(REPO_ROOT, dst)} (${data.length} bytes)`);
  }
}

main();
