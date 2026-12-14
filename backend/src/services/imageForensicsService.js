import crypto from "crypto";
import fs from "fs";
import os from "os";
import path from "path";
import { execFile } from "child_process";
import { promisify } from "util";
import sharp from "sharp";
import exifr from "exifr";
import { openDecryptedStream } from "./encryptedStorage.js";
import { verifyEvidenceIntegrity } from "./integrityService.js";
import { hashFile } from "./fileHash.js";
import { HttpError } from "../middleware/auth.js";

const execFileAsync = promisify(execFile);

export const IMAGE_EXTENSIONS = [
  ".jpg",
  ".jpeg",
  ".png",
  ".webp",
  ".tif",
  ".tiff",
  ".bmp",
  ".heic",
  ".dng",
];

export const IMAGE_FORENSICS_TOOLS = [
  {
    id: "exiftool",
    name: "ExifTool Deep Metadata Extractor",
    binary: "exiftool",
    version: "12.96",
    category: "EXIF, IPTC, XMP, ICC, MakerNotes & Anomaly Audit",
    description:
      "Extracts embedded camera, GPS, software history, and timestamp metadata while flagging photo-editor traces, date mismatches, and stripped EXIF.",
    supportedExtensions: IMAGE_EXTENSIONS,
  },
  {
    id: "ela",
    name: "Error Level Analysis (ELA) Visualizer",
    binary: "sharp",
    version: "0.34",
    category: "JPEG Re-Compression & Splicing Heatmap",
    description:
      "Re-saves an in-memory copy at configurable JPEG quality and amplifies per-pixel RGB compression differences to expose localized edits or splicing.",
    supportedExtensions: [".jpg", ".jpeg", ".png", ".webp", ".tif", ".tiff", ".bmp"],
  },
  {
    id: "trailer",
    name: "Binary & Appended-Data Inspector",
    binary: "builtin",
    version: "1.0.0",
    category: "Magic Bytes, EOI/IEND Trailer & Stego Check",
    description:
      "Verifies binary file headers against the declared extension and scans past JPEG EOI (FF D9) or PNG IEND markers for appended hidden payloads.",
    supportedExtensions: IMAGE_EXTENSIONS,
  },
];

async function isExifToolInstalled() {
  const probeCmd = process.platform === "win32" ? "where" : "which";
  try {
    await execFileAsync(probeCmd, ["exiftool"], { timeout: 2500 });
    return true;
  } catch {
    return false;
  }
}

export async function listImageForensicsTools() {
  const exifNative = await isExifToolInstalled();
  return IMAGE_FORENSICS_TOOLS.map((t) => ({
    ...t,
    nativeAvailable: t.id === "exiftool" ? exifNative : true,
  }));
}

function decryptToTempFile(encryptedPath, evidence, fileEncryptionKey, destPath) {
  return new Promise((resolve, reject) => {
    const decrypted = openDecryptedStream(
      encryptedPath,
      {
        encryptionIv: evidence.encryptionIv,
        encryptionTag: evidence.encryptionTag,
      },
      fileEncryptionKey
    );
    const out = fs.createWriteStream(destPath, { mode: 0o600 });
    decrypted.on("error", reject);
    out.on("error", reject);
    out.on("finish", resolve);
    decrypted.pipe(out);
  });
}

/**
 * Enforces ISO/IEC 27037 vault isolation for every image forensics operation:
 *   1. Verifies live vault SHA-256 + GCM tag + HMAC chain before decrypting.
 *   2. Decrypts sealed master image into an ephemeral read-only temp file (0444).
 *   3. Verifies decrypted file SHA-256 matches sealed original.
 *   4. Deletes ephemeral temp directory unconditionally inside finally {}.
 */
async function withIsolatedExhibit(
  { evidence, logs, latestAnchor, storageDir, fileEncryptionKey, chainHmacKey },
  fn
) {
  const integrity = await verifyEvidenceIntegrity({
    evidence,
    logs,
    latestAnchor,
    storageDir,
    fileEncryptionKey,
    chainHmacKey,
  });

  if (!integrity.overallValid) {
    throw new HttpError(
      409,
      `Image forensics blocked — exhibit ${evidence.id} is quarantined (${integrity.humanSummary}).`
    );
  }

  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "deccs-img-lab-"));
  const safeName = path
    .basename(evidence.originalFilename || `${evidence.id}.jpg`)
    .replace(/[^a-zA-Z0-9._-]/g, "_");
  const tempFilePath = path.join(tempDir, safeName);
  const encryptedPath = path.resolve(storageDir, evidence.storagePath);

  let result;
  try {
    await decryptToTempFile(encryptedPath, evidence, fileEncryptionKey, tempFilePath);
    fs.chmodSync(tempFilePath, 0o444);

    const tempSha = await hashFile(tempFilePath);
    if (tempSha !== evidence.sha256) {
      throw new HttpError(
        409,
        "Ephemeral decrypted image SHA-256 mismatch — execution aborted."
      );
    }

    const rawBuffer = fs.readFileSync(tempFilePath);
    result = await fn(tempFilePath, rawBuffer);
  } finally {
    try {
      if (fs.existsSync(tempFilePath)) fs.chmodSync(tempFilePath, 0o600);
    } catch {
      // ignore chmod errors during cleanup
    }
    fs.rmSync(tempDir, { recursive: true, force: true });
  }

  return {
    ...result,
    tempDirCleaned: !fs.existsSync(tempDir),
  };
}

// ============================================================================
// 1. ExifTool Deep Metadata Extractor & Anomaly Detector
// ============================================================================
const KNOWN_EDITORS_RE =
  /\b(adobe\s*photoshop|photoshop|gimp|canva|lightroom|snapseed|pixlr|photopea|affinity\s*photo|corel|paint\.net|picsart|inshot|facetune|illustrator|figma|preview\.app|imagemagick)\b/i;

function parseExifDate(val) {
  if (!val) return null;
  if (val instanceof Date && !Number.isNaN(val.getTime())) return val;
  const str = String(val).trim();
  // Convert EXIF "YYYY:MM:DD HH:MM:SS" -> ISO
  const normalized = str.replace(/^(\d{4}):(\d{2}):(\d{2})/, "$1-$2-$3");
  const d = new Date(normalized);
  return Number.isNaN(d.getTime()) ? null : d;
}

function classifyTagGroup(key) {
  const k = key.toLowerCase();
  if (/gps|latitude|longitude|altitude|location|city|country/.test(k)) {
    return "GPS & Location";
  }
  if (/date|time|created|modified|digitized|timestamp/.test(k)) {
    return "Timestamps";
  }
  if (/software|creator|history|editor|artist|author|copyright|processing|xmp|toolkit|agent|comment/.test(k)) {
    return "Software & Editing History";
  }
  if (/make|model|lens|exposure|fnumber|aperture|iso|focal|flash|shutter|metering|whitebalance|orientation|scene|camera/.test(k)) {
    return "Camera & Capture";
  }
  return "File Structure";
}

function serializeTagValue(val) {
  if (val === null || val === undefined) return "";
  if (val instanceof Date) return val.toISOString();
  if (Buffer.isBuffer(val) || val instanceof Uint8Array) {
    return `[Binary ${val.length} bytes]`;
  }
  if (Array.isArray(val)) {
    return val
      .slice(0, 12)
      .map((v) => (typeof v === "object" ? JSON.stringify(v) : String(v)))
      .join(", ");
  }
  if (typeof val === "object") return JSON.stringify(val).slice(0, 240);
  return String(val).slice(0, 300);
}

function extractInlineXmpStrings(rawBuffer) {
  const tags = {};
  const text = rawBuffer.subarray(0, Math.min(rawBuffer.length, 512 * 1024)).toString("latin1");
  const xmpMatch = text.match(/<x:xmpmeta[\s\S]*?<\/x:xmpmeta>/i);
  if (xmpMatch) {
    const xmp = xmpMatch[0];
    const pairs = [
      ["CreatorTool", /xmp:CreatorTool[=>\s"']+([^<"'\n]+)/i],
      ["SoftwareAgent", /stEvt:softwareAgent[=>\s"']+([^<"'\n]+)/i],
      ["ModifyDate", /xmp:ModifyDate[=>\s"']+([^<"'\n]+)/i],
      ["CreateDate", /xmp:CreateDate[=>\s"']+([^<"'\n]+)/i],
      ["MetadataDate", /xmp:MetadataDate[=>\s"']+([^<"'\n]+)/i],
    ];
    for (const [label, re] of pairs) {
      const m = xmp.match(re);
      if (m?.[1]) tags[`XMP:${label}`] = m[1].trim();
    }
  }
  return tags;
}

export async function runExifToolAnalysis(ctx) {
  const startedAt = Date.now();
  return withIsolatedExhibit(ctx, async (tempFilePath, rawBuffer) => {
    let engineMode = "exifr-fallback";
    const flatTags = {};
    let sharpMeta = null;

    try {
      sharpMeta = await sharp(rawBuffer).metadata();
    } catch {
      sharpMeta = null;
    }

    // 1. Try native `exiftool -j -G -a -u -s` if installed
    if (await isExifToolInstalled()) {
      try {
        const { stdout } = await execFileAsync(
          "exiftool",
          ["-j", "-G", "-a", "-u", "-s", tempFilePath],
          { timeout: 15_000, maxBuffer: 8 * 1024 * 1024 }
        );
        const arr = JSON.parse(stdout || "[]");
        if (arr[0] && typeof arr[0] === "object") {
          engineMode = "native-exiftool";
          for (const [k, v] of Object.entries(arr[0])) {
            if (k === "SourceFile" || k === "File:Directory") continue;
            const serialized = serializeTagValue(v);
            if (serialized) flatTags[k] = serialized;
          }
        }
      } catch {
        // fall through to exifr parser
      }
    }

    // 2. Pure-JS fallback parser (exifr + sharp metadata + raw XMP scan)
    let gps = null;
    if (engineMode !== "native-exiftool") {
      try {
        const parsed = await exifr.parse(rawBuffer, {
          tiff: true,
          xmp: true,
          icc: true,
          iptc: true,
          jfif: true,
          gps: true,
          makerNote: true,
          userComment: true,
        });
        if (parsed && typeof parsed === "object") {
          for (const [k, v] of Object.entries(parsed)) {
            const serialized = serializeTagValue(v);
            if (serialized) flatTags[k] = serialized;
          }
          if (
            typeof parsed.latitude === "number" &&
            typeof parsed.longitude === "number"
          ) {
            gps = {
              latitude: Number(parsed.latitude.toFixed(6)),
              longitude: Number(parsed.longitude.toFixed(6)),
              decimalString: `${parsed.latitude.toFixed(6)}, ${parsed.longitude.toFixed(6)}`,
            };
          }
        }
      } catch {
        // non-EXIF image or stripped headers
      }

      Object.assign(flatTags, extractInlineXmpStrings(rawBuffer));
    }

    // Always enrich with verified File Structure fields from sharp
    if (sharpMeta) {
      flatTags.FileFormat = sharpMeta.format?.toUpperCase() || "UNKNOWN";
      flatTags.ImageWidth = String(sharpMeta.width || 0);
      flatTags.ImageHeight = String(sharpMeta.height || 0);
      flatTags.ColorSpace = sharpMeta.space || "unknown";
      flatTags.Channels = String(sharpMeta.channels || 0);
      flatTags.BitDepth = sharpMeta.depth || "unknown";
      flatTags.HasICCProfile = sharpMeta.icc ? "Yes" : "No";
      flatTags.HasEXIFSegment = sharpMeta.exif ? "Yes" : "No";
      flatTags.HasXMPSegment = sharpMeta.xmp ? "Yes" : "No";
      if (sharpMeta.density) flatTags.DensityDPI = String(sharpMeta.density);
    }
    flatTags.FileSizeBytes = String(rawBuffer.length);

    // Check GPS from native exiftool output if not already extracted
    if (!gps) {
      const latRaw = flatTags["Composite:GPSLatitude"] || flatTags["EXIF:GPSLatitude"] || flatTags.GPSLatitude;
      const lonRaw = flatTags["Composite:GPSLongitude"] || flatTags["EXIF:GPSLongitude"] || flatTags.GPSLongitude;
      if (latRaw && lonRaw) {
        gps = {
          latitude: latRaw,
          longitude: lonRaw,
          decimalString: `${latRaw}, ${lonRaw}`,
        };
      }
    }

    // Group tags cleanly
    const groups = {
      "Camera & Capture": [],
      Timestamps: [],
      "Software & Editing History": [],
      "GPS & Location": [],
      "File Structure": [],
    };
    for (const [key, value] of Object.entries(flatTags)) {
      const group = classifyTagGroup(key);
      groups[group].push({ key, value });
    }

    // Automated Metadata Anomaly Flags
    const anomalies = [];

    // Anomaly A: Editing software tags
    const softwareText = groups["Software & Editing History"]
      .map((t) => `${t.key}: ${t.value}`)
      .join(" | ");
    const editorMatch = softwareText.match(KNOWN_EDITORS_RE);
    if (editorMatch) {
      anomalies.push({
        code: "ANOMALY_EDITING_SOFTWARE",
        severity: "HIGH",
        title: `Image Editing Software Detected (${editorMatch[0]})`,
        detail: `Metadata contains post-processing or graphics editor signatures (${editorMatch[0]}). Corroborate with ELA and original acquisition source.`,
      });
    }

    // Anomaly B: Timestamp inconsistencies
    const findTag = (re) =>
      Object.entries(flatTags).find(([k]) => re.test(k))?.[1] || null;
    const origRaw = findTag(/DateTimeOriginal/i);
    const modRaw = findTag(/ModifyDate/i);
    const origDate = parseExifDate(origRaw);
    const modDate = parseExifDate(modRaw);

    if (origDate && modDate && modDate.getTime() < origDate.getTime()) {
      anomalies.push({
        code: "ANOMALY_TIMESTAMP_REVERSAL",
        severity: "HIGH",
        title: "Timestamp Inconsistency (ModifyDate Precedes DateTimeOriginal)",
        detail: `ModifyDate (${modRaw}) is earlier than DateTimeOriginal (${origRaw}), indicating clock manipulation or metadata tampering.`,
      });
    }

    const hasCameraTag = Boolean(findTag(/(^|:)(Make|Model)$/i));
    const isJpeg =
      sharpMeta?.format === "jpeg" || /\.jpe?g$/i.test(ctx.evidence.originalFilename);

    if (isJpeg && hasCameraTag && !origRaw) {
      anomalies.push({
        code: "ANOMALY_MISSING_ORIGINAL_DATE",
        severity: "MEDIUM",
        title: "Missing DateTimeOriginal on Camera-Attributed JPEG",
        detail:
          "Camera Make/Model metadata is present, but DateTimeOriginal is absent—consistent with selective metadata editing or re-saving.",
      });
    }

    // Anomaly C: Stripped metadata on standard camera-resolution image
    const exifTagCount =
      groups["Camera & Capture"].length +
      groups.Timestamps.length +
      groups["GPS & Location"].length;
    const w = sharpMeta?.width || 0;
    const h = sharpMeta?.height || 0;
    if (isJpeg && exifTagCount === 0 && w >= 640 && h >= 480) {
      anomalies.push({
        code: "ANOMALY_STRIPPED_EXIF",
        severity: "MEDIUM",
        title: "Stripped EXIF & MakerNotes Metadata",
        detail: `Zero EXIF, camera, or timestamp tags found on a ${w}×${h} JPEG. Metadata may have been scrubbed or re-encoded via messaging/social platforms.`,
      });
    }

    const report = {
      schemaVersion: "DECCS-EXIFTOOL-1.0",
      executedAt: Date.now(),
      executionMs: Math.max(1, Date.now() - startedAt),
      evidenceId: ctx.evidence.id,
      originalFilename: ctx.evidence.originalFilename,
      exhibitSha256: ctx.evidence.sha256,
      tool: {
        id: "exiftool",
        name: "ExifTool Deep Metadata Extractor",
        version: engineMode === "native-exiftool" ? "12.96 (native)" : "exifr-fallback",
        engineMode,
      },
      summary: {
        totalTags: Object.keys(flatTags).length,
        anomalyCount: anomalies.length,
        hasGps: Boolean(gps),
        dimensions: w && h ? `${w} × ${h}` : "Unknown",
      },
      anomalies,
      gps,
      groups,
    };

    report.outputSha256 = crypto
      .createHash("sha256")
      .update(JSON.stringify(report))
      .digest("hex");

    return { report };
  });
}

// ============================================================================
// 2. Error Level Analysis (ELA) Worker (sharp in-memory RGB pixel diff)
// ============================================================================
function falseColorRamp(intensity) {
  // Maps 0..255 error intensity -> forensic heatmap (dark navy -> cyan -> amber -> vermilion -> white)
  const v = Math.max(0, Math.min(255, intensity));
  if (v < 64) {
    const t = v / 64;
    return [Math.round(12 * (1 - t)), Math.round(18 + 90 * t), Math.round(40 + 160 * t)];
  }
  if (v < 128) {
    const t = (v - 64) / 64;
    return [Math.round(215 * t), Math.round(108 + 112 * t), Math.round(200 * (1 - t))];
  }
  if (v < 192) {
    const t = (v - 128) / 64;
    return [Math.round(215 + 40 * t), Math.round(220 - 158 * t), Math.round(27 * t)];
  }
  const t = (v - 192) / 63;
  return [255, Math.round(62 + 193 * t), Math.round(27 + 228 * t)];
}

export async function runErrorLevelAnalysis(
  ctx,
  { quality = 95, scale = 15, colorMode = "rgb" } = {}
) {
  const q = Math.max(75, Math.min(98, Math.round(Number(quality) || 95)));
  const s = Math.max(5, Math.min(30, Math.round(Number(scale) || 15)));
  const mode = ["rgb", "false-color", "grayscale"].includes(colorMode)
    ? colorMode
    : "rgb";

  const startedAt = Date.now();
  return withIsolatedExhibit(ctx, async (_tempFilePath, rawBuffer) => {
    let meta;
    try {
      meta = await sharp(rawBuffer).metadata();
    } catch {
      throw new HttpError(400, "Exhibit is not a decodable image format for ELA.");
    }

    const fmt = (meta.format || "").toLowerCase();
    const isLossless =
      ["png", "bmp", "tiff", "tif", "gif"].includes(fmt) ||
      /\.(png|bmp|tiff?)$/i.test(ctx.evidence.originalFilename);

    // Normalize max dimension to 1400px so high-res DSLR images stay responsive while preserving spatial structure
    const basePipeline = sharp(rawBuffer)
      .rotate()
      .resize({ width: 1400, height: 1400, fit: "inside", withoutEnlargement: true })
      .removeAlpha()
      .toColorspace("srgb");

    const origRaw = await basePipeline.clone().raw().toBuffer({ resolveWithObject: true });
    const { width, height, channels } = origRaw.info;
    const origPixels = origRaw.data;

    // Re-encode an in-memory JPEG copy at the selected quality
    const recompressedJpeg = await sharp(origPixels, {
      raw: { width, height, channels },
    })
      .jpeg({ quality: q, chromaSubsampling: "4:4:4" })
      .toBuffer();

    const recompRaw = await sharp(recompressedJpeg)
      .removeAlpha()
      .toColorspace("srgb")
      .raw()
      .toBuffer({ resolveWithObject: true });
    const recompPixels = recompRaw.data;

    const pixelCount = width * height;
    const perPixelMeanErr = new Float32Array(pixelCount);
    const outPixels = Buffer.alloc(pixelCount * 3);

    let sumErr = 0;
    let maxErr = 0;

    for (let p = 0; p < pixelCount; p++) {
      const idx = p * channels;
      const dr = Math.abs(origPixels[idx] - recompPixels[idx]);
      const dg = Math.abs(origPixels[idx + 1] - recompPixels[idx + 1]);
      const db = Math.abs(origPixels[idx + 2] - recompPixels[idx + 2]);
      const meanRgb = (dr + dg + db) / 3;
      perPixelMeanErr[p] = meanRgb;
      sumErr += meanRgb;
      if (meanRgb > maxErr) maxErr = meanRgb;

      const outIdx = p * 3;
      if (mode === "grayscale") {
        const g = Math.min(255, Math.round(meanRgb * s));
        outPixels[outIdx] = g;
        outPixels[outIdx + 1] = g;
        outPixels[outIdx + 2] = g;
      } else if (mode === "false-color") {
        const [r, g, b] = falseColorRamp(Math.round(meanRgb * s));
        outPixels[outIdx] = r;
        outPixels[outIdx + 1] = g;
        outPixels[outIdx + 2] = b;
      } else {
        outPixels[outIdx] = Math.min(255, Math.round(dr * s));
        outPixels[outIdx + 1] = Math.min(255, Math.round(dg * s));
        outPixels[outIdx + 2] = Math.min(255, Math.round(db * s));
      }
    }

    const meanErrorLevel = pixelCount > 0 ? sumErr / pixelCount : 0;
    let sqDiffSum = 0;
    for (let p = 0; p < pixelCount; p++) {
      const d = perPixelMeanErr[p] - meanErrorLevel;
      sqDiffSum += d * d;
    }
    const stdDeviation = pixelCount > 0 ? Math.sqrt(sqDiffSum / pixelCount) : 0;
    const highThreshold = Math.max(4, meanErrorLevel + 2 * stdDeviation);
    let highVarianceCount = 0;
    for (let p = 0; p < pixelCount; p++) {
      if (perPixelMeanErr[p] >= highThreshold) highVarianceCount += 1;
    }
    const highVariancePixelPercent =
      pixelCount > 0 ? (highVarianceCount / pixelCount) * 100 : 0;

    const [originalPngBuf, elaPngBuf] = await Promise.all([
      sharp(origPixels, { raw: { width, height, channels } }).png().toBuffer(),
      sharp(outPixels, { raw: { width, height, channels: 3 } }).png().toBuffer(),
    ]);

    const reportMeta = {
      schemaVersion: "DECCS-ELA-1.0",
      executedAt: Date.now(),
      executionMs: Math.max(1, Date.now() - startedAt),
      evidenceId: ctx.evidence.id,
      originalFilename: ctx.evidence.originalFilename,
      exhibitSha256: ctx.evidence.sha256,
      tool: {
        id: "ela",
        name: "Error Level Analysis (ELA) Visualizer",
        version: "sharp-0.34",
        parameters: { quality: q, scale: s, colorMode: mode },
      },
      sourceFormat: fmt.toUpperCase() || "UNKNOWN",
      isLosslessFormat: isLossless,
      losslessNotice: isLossless
        ? `Input exhibit is a lossless ${fmt.toUpperCase()} image. ELA is primarily diagnostic for lossy JPEG compression history; uniform high-contrast edges on lossless files are expected.`
        : null,
      metrics: {
        width,
        height,
        mean_error_level: Number(meanErrorLevel.toFixed(3)),
        max_error_level: Number(maxErr.toFixed(2)),
        std_deviation: Number(stdDeviation.toFixed(3)),
        high_variance_pixel_percent: Number(highVariancePixelPercent.toFixed(2)),
      },
    };

    // Combined cryptographic hash of JSON metrics + generated ELA heatmap PNG bytes
    const combinedHash = crypto
      .createHash("sha256")
      .update(JSON.stringify(reportMeta))
      .update(elaPngBuf)
      .digest("hex");

    return {
      report: {
        ...reportMeta,
        outputSha256: combinedHash,
        originalPreviewDataUrl: `data:image/png;base64,${originalPngBuf.toString("base64")}`,
        elaHeatmapDataUrl: `data:image/png;base64,${elaPngBuf.toString("base64")}`,
      },
    };
  });
}

// ============================================================================
// 3. Binary & Appended-Data / Trailer Inspector
// ============================================================================
function detectMagicFormat(buf) {
  if (buf.length >= 3 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) {
    return { format: "JPEG", magicHex: "FF D8 FF", expectedExts: [".jpg", ".jpeg"] };
  }
  if (
    buf.length >= 8 &&
    buf[0] === 0x89 &&
    buf[1] === 0x50 &&
    buf[2] === 0x4e &&
    buf[3] === 0x47 &&
    buf[4] === 0x0d &&
    buf[5] === 0x0a &&
    buf[6] === 0x1a &&
    buf[7] === 0x0a
  ) {
    return { format: "PNG", magicHex: "89 50 4E 47 0D 0A 1A 0A", expectedExts: [".png"] };
  }
  if (
    buf.length >= 12 &&
    buf.subarray(0, 4).toString("ascii") === "RIFF" &&
    buf.subarray(8, 12).toString("ascii") === "WEBP"
  ) {
    return { format: "WEBP", magicHex: "52 49 46 46 ... 57 45 42 50", expectedExts: [".webp"] };
  }
  if (buf.length >= 2 && buf[0] === 0x42 && buf[1] === 0x4d) {
    return { format: "BMP", magicHex: "42 4D", expectedExts: [".bmp"] };
  }
  if (
    buf.length >= 4 &&
    ((buf[0] === 0x49 && buf[1] === 0x49 && buf[2] === 0x2a && buf[3] === 0x00) ||
      (buf[0] === 0x4d && buf[1] === 0x4d && buf[2] === 0x00 && buf[3] === 0x2a))
  ) {
    return { format: "TIFF", magicHex: buf.subarray(0, 4).toString("hex").toUpperCase(), expectedExts: [".tif", ".tiff", ".dng"] };
  }
  if (
    buf.length >= 12 &&
    buf.subarray(4, 8).toString("ascii") === "ftyp" &&
    /hei[cfx]|mif1/i.test(buf.subarray(8, 12).toString("ascii"))
  ) {
    return { format: "HEIC", magicHex: "ftypheic", expectedExts: [".heic", ".heif"] };
  }
  return {
    format: "UNKNOWN",
    magicHex: buf.subarray(0, 8).toString("hex").toUpperCase().replace(/(..)/g, "$1 ").trim(),
    expectedExts: [],
  };
}

/**
 * Walks JPEG segments from FF D8 to find the true primary image End-Of-Image (FF D9)
 * offset, so even another JPEG or archive appended after EOI is accurately flagged.
 */
function findJpegEoiEndOffset(buf) {
  let offset = 2; // skip FF D8
  while (offset + 1 < buf.length) {
    if (buf[offset] !== 0xff) {
      offset += 1;
      continue;
    }
    // Skip fill 0xFF bytes
    while (offset < buf.length && buf[offset] === 0xff) offset += 1;
    if (offset >= buf.length) break;
    const marker = buf[offset];
    offset += 1;

    if (marker === 0xd9) {
      return offset; // exact byte right after FF D9
    }
    if (marker === 0x00 || (marker >= 0xd0 && marker <= 0xd7) || marker === 0x01) {
      continue; // standalone markers without length
    }
    if (marker === 0xda) {
      // Start of Scan: skip SOS header then scan entropy-coded stream to unescaped FF D9
      if (offset + 1 >= buf.length) break;
      const sosLen = buf.readUInt16BE(offset);
      offset += sosLen;
      while (offset + 1 < buf.length) {
        if (buf[offset] === 0xff && buf[offset + 1] === 0xd9) {
          return offset + 2;
        }
        offset += 1;
      }
      break;
    }
    if (offset + 1 >= buf.length) break;
    const segLen = buf.readUInt16BE(offset);
    if (segLen < 2) break;
    offset += segLen;
  }
  return -1;
}

/**
 * Walks PNG chunks from byte 8 to find exact byte offset after the IEND chunk (+4 byte CRC).
 */
function findPngIendEndOffset(buf) {
  let offset = 8; // skip 8-byte PNG signature
  while (offset + 12 <= buf.length) {
    const chunkLen = buf.readUInt32BE(offset);
    const chunkType = buf.subarray(offset + 4, offset + 8).toString("ascii");
    const nextOffset = offset + 12 + chunkLen;
    if (chunkType === "IEND") {
      return nextOffset;
    }
    if (nextOffset <= offset || nextOffset > buf.length) break;
    offset = nextOffset;
  }
  return -1;
}

function scanEmbeddedSignatures(trailingBuf) {
  const sigs = [];
  if (trailingBuf.length === 0) return sigs;
  const checks = [
    { name: "ZIP / DOCX / APK Archive (PK..)", buf: Buffer.from([0x50, 0x4b, 0x03, 0x04]) },
    { name: "Embedded PDF Document (%PDF-)", buf: Buffer.from("%PDF-", "ascii") },
    { name: "RAR Archive (Rar!)", buf: Buffer.from("Rar!", "ascii") },
    { name: "7-Zip Archive", buf: Buffer.from([0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c]) },
    { name: "Embedded JPEG Image (FF D8 FF)", buf: Buffer.from([0xff, 0xd8, 0xff]) },
    { name: "Embedded PNG Image", buf: Buffer.from([0x89, 0x50, 0x4e, 0x47]) },
  ];
  for (const c of checks) {
    if (trailingBuf.indexOf(c.buf) !== -1) sigs.push(c.name);
  }
  if (sigs.length === 0) {
    const printable = [...trailingBuf.subarray(0, 64)].filter(
      (b) => (b >= 32 && b <= 126) || b === 9 || b === 10 || b === 13
    ).length;
    if (printable >= Math.min(trailingBuf.length, 64) * 0.75) {
      sigs.push("Plaintext / ASCII Hidden Payload");
    }
  }
  return sigs;
}

export async function runBinaryTrailerInspection(ctx) {
  const startedAt = Date.now();
  return withIsolatedExhibit(ctx, async (_tempFilePath, rawBuffer) => {
    const declaredExt = path.extname(ctx.evidence.originalFilename || "").toLowerCase();
    const detected = detectMagicFormat(rawBuffer);
    const extensionMatchesMagic =
      detected.expectedExts.length === 0
        ? false
        : detected.expectedExts.includes(declaredExt);

    let markerName = "N/A";
    let eofOffset = rawBuffer.length;
    let markerFound = false;

    if (detected.format === "JPEG") {
      markerName = "JPEG EOI (FF D9)";
      const pos = findJpegEoiEndOffset(rawBuffer);
      if (pos !== -1) {
        eofOffset = pos;
        markerFound = true;
      }
    } else if (detected.format === "PNG") {
      markerName = "PNG IEND Chunk";
      const pos = findPngIendEndOffset(rawBuffer);
      if (pos !== -1) {
        eofOffset = pos;
        markerFound = true;
      }
    }

    const trailingBytesCount = markerFound
      ? Math.max(0, rawBuffer.length - eofOffset)
      : 0;
    const trailingSlice =
      trailingBytesCount > 0
        ? rawBuffer.subarray(eofOffset, Math.min(rawBuffer.length, eofOffset + 256))
        : Buffer.alloc(0);

    const detectedEmbeddedSignatures = scanEmbeddedSignatures(
      trailingBytesCount > 0 ? rawBuffer.subarray(eofOffset) : Buffer.alloc(0)
    );

    const hexPreview =
      trailingSlice.length > 0
        ? trailingSlice
            .toString("hex")
            .toUpperCase()
            .replace(/(..)/g, "$1 ")
            .trim()
        : "";
    const asciiPreview =
      trailingSlice.length > 0
        ? [...trailingSlice]
            .map((b) => (b >= 32 && b <= 126 ? String.fromCharCode(b) : "."))
            .join("")
        : "";

    const findings = [];
    if (!extensionMatchesMagic) {
      findings.push({
        severity: "HIGH",
        code: "MAGIC_EXTENSION_MISMATCH",
        message: `Declared extension "${declaredExt || "(none)"}" does not match binary header ${detected.format} (${detected.magicHex}).`,
      });
    }
    if (trailingBytesCount > 0) {
      findings.push({
        severity: "CRITICAL",
        code: "TRAILING_APPENDED_DATA",
        message: `Detected ${trailingBytesCount} unexpected byte(s) appended after ${markerName} at offset 0x${eofOffset.toString(16).toUpperCase()}.`,
      });
    }
    if (detected.format === "JPEG" && !markerFound) {
      findings.push({
        severity: "MEDIUM",
        code: "MISSING_JPEG_EOI",
        message: "Valid JPEG EOI (FF D9) trailer marker was not found (file may be truncated).",
      });
    }

    const report = {
      schemaVersion: "DECCS-TRAILER-1.0",
      executedAt: Date.now(),
      executionMs: Math.max(1, Date.now() - startedAt),
      evidenceId: ctx.evidence.id,
      originalFilename: ctx.evidence.originalFilename,
      exhibitSha256: ctx.evidence.sha256,
      tool: {
        id: "trailer",
        name: "Binary & Appended-Data Inspector",
        version: "1.0.0",
      },
      inspection: {
        fileSizeBytes: rawBuffer.length,
        declaredExtension: declaredExt || "(none)",
        detectedFormat: detected.format,
        magicBytesHex: detected.magicHex,
        extensionMatchesMagic,
        trailerMarker: markerName,
        markerFound,
        imageEndOffset: eofOffset,
        trailingBytesCount,
        hasAppendedData: trailingBytesCount > 0,
        detectedEmbeddedSignatures,
        hexPreview,
        asciiPreview,
      },
      findings,
      verdict:
        findings.some((f) => f.severity === "CRITICAL" || f.severity === "HIGH")
          ? "ANOMALY_DETECTED"
          : "CLEAN_STRUCTURE",
    };

    report.outputSha256 = crypto
      .createHash("sha256")
      .update(JSON.stringify(report))
      .digest("hex");

    return { report };
  });
}
