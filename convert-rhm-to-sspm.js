#!/usr/bin/env node

const fs = require("fs");
const path = require("path");
const zlib = require("zlib");
const crypto = require("crypto");

const ZIP_LOCAL_HEADER_SIGNATURE = 0x04034b50;
const SSPM_MAGIC = "SS+m";
const SSPM_VERSION = 2;
const NOTE_DEFINITION_NAME = "ssp_note";
const NOTE_DEFINITION_BYTES = Buffer.from([
  0x01,
  0x08, 0x00,
  0x73, 0x73, 0x70, 0x5f, 0x6e, 0x6f, 0x74, 0x65,
  0x01,
  0x07,
  0x00,
]);

function fail(message) {
  console.error(message);
  process.exit(1);
}

function readZipEntries(zipBuffer) {
  const entries = new Map();
  let offset = 0;

  while (offset + 30 <= zipBuffer.length) {
    const signature = zipBuffer.readUInt32LE(offset);
    if (signature !== ZIP_LOCAL_HEADER_SIGNATURE) {
      break;
    }

    const compressionMethod = zipBuffer.readUInt16LE(offset + 8);
    const compressedSize = zipBuffer.readUInt32LE(offset + 18);
    const fileNameLength = zipBuffer.readUInt16LE(offset + 26);
    const extraLength = zipBuffer.readUInt16LE(offset + 28);
    const fileNameStart = offset + 30;
    const fileNameEnd = fileNameStart + fileNameLength;
    const fileName = zipBuffer.toString("utf8", fileNameStart, fileNameEnd);
    const dataStart = fileNameEnd + extraLength;
    const dataEnd = dataStart + compressedSize;

    if (dataEnd > zipBuffer.length) {
      throw new Error(`ZIP entry out of bounds: ${fileName}`);
    }

    const rawData = zipBuffer.subarray(dataStart, dataEnd);
    let data;

    if (compressionMethod === 0) {
      data = Buffer.from(rawData);
    } else if (compressionMethod === 8) {
      data = zlib.inflateRawSync(rawData);
    } else {
      throw new Error(`Zip Compression not supported (${compressionMethod}) for ${fileName}`);
    }

    entries.set(fileName, data);
    offset = dataEnd;
  }

  return entries;
}

function sanitizeFileName(name) {
  return name
    .replace(/[<>:"/\\|?*\u0000-\u001F]/g, "_")
    .replace(/\s+/g, " ")
    .trim() || "Map";
}

function normalizeNumber(value) {
  if (!Number.isFinite(value)) {
    return 0;
  }

  return Object.is(value, -0) ? 0 : value;
}

function mapDifficulty(value) {
  if (!Number.isInteger(value)) {
    return 0;
  }

  if (value < 0) {
    return 0;
  }

  if (value > 5) {
    return 5;
  }

  return value;
}

class BinaryWriter {
  constructor() {
    this.parts = [];
    this.length = 0;
  }

  push(buffer) {
    this.parts.push(buffer);
    this.length += buffer.length;
  }

  u8(value) {
    const buffer = Buffer.alloc(1);
    buffer.writeUInt8(value);
    this.push(buffer);
  }

  u16(value) {
    const buffer = Buffer.alloc(2);
    buffer.writeUInt16LE(value);
    this.push(buffer);
  }

  u32(value) {
    const buffer = Buffer.alloc(4);
    buffer.writeUInt32LE(value);
    this.push(buffer);
  }

  u64(value) {
    const buffer = Buffer.alloc(8);
    buffer.writeBigUInt64LE(BigInt(value));
    this.push(buffer);
  }

  f32(value) {
    const buffer = Buffer.alloc(4);
    buffer.writeFloatLE(value);
    this.push(buffer);
  }

  bytes(buffer) {
    this.push(Buffer.from(buffer));
  }

  string16(value) {
    const buffer = Buffer.from(value, "utf8");
    this.u16(buffer.length);
    this.bytes(buffer);
  }

  toBuffer() {
    return Buffer.concat(this.parts, this.length);
  }
}

function buildMarkerSection(notes) {
  const writer = new BinaryWriter();

  for (const note of notes) {
    const time = normalizeNumber(note.Time);
    const x = normalizeNumber(note.X);
    const y = normalizeNumber(note.Y);
    const isQuantum = !Number.isInteger(x) || !Number.isInteger(y);

    writer.u32(Math.max(0, Math.round(time)));
    writer.u8(isQuantum ? 1 : 0);

    if (isQuantum) {
      writer.f32(x);
      writer.f32(y);
    } else {
      writer.u8(x & 0xff);
      writer.u8(y & 0xff);
    }
  }

  return writer.toBuffer();
}

function buildSongMetadata(mapJson) {
  const writer = new BinaryWriter();
  const mapId = String(mapJson.LegacyId || mapJson.OnlineId || "converted_rhm_map");
  const mapName = String(mapJson.Title || mapJson.SongName || "Converted Map");
  const songName = String(mapJson.SongName || mapName);
  const mappers = Array.isArray(mapJson.Mappers) ? mapJson.Mappers : [];

  writer.string16(mapId);
  writer.string16(mapName);
  writer.string16(songName);
  writer.u16(mappers.length);

  for (const mapper of mappers) {
    writer.string16(String(mapper));
  }

  return writer.toBuffer();
}

function buildSspm(mapJson, audioBuffer, coverBuffer) {
  const notes = Array.isArray(mapJson.Notes) ? mapJson.Notes : [];
  const markerSection = buildMarkerSection(notes);
  const markerDefinitions = NOTE_DEFINITION_BYTES;
  const metadata = buildSongMetadata(mapJson);
  const audio = audioBuffer || Buffer.alloc(0);
  const cover = coverBuffer || Buffer.alloc(0);
  const fixedHeaderSize = 128;

  let offset = fixedHeaderSize + metadata.length;

  const customOffset = 0;
  const customLength = 0;

  const audioOffset = audio.length > 0 ? offset : 0;
  const audioLength = audio.length;
  offset += audioLength;

  const coverOffset = cover.length > 0 ? offset : 0;
  const coverLength = cover.length;
  offset += coverLength;

  const definitionOffset = offset;
  const definitionLength = markerDefinitions.length;
  offset += definitionLength;

  const markerOffset = offset;
  const markerLength = markerSection.length;

  const maxTime = notes.reduce((current, note) => {
    const time = normalizeNumber(note.Time);
    return Math.max(current, Math.round(time));
  }, 0);

  const header = new BinaryWriter();
  header.bytes(Buffer.from(SSPM_MAGIC, "ascii"));
  header.u16(SSPM_VERSION);
  header.u32(0);

  const hash = crypto
    .createHash("sha1")
    .update(markerDefinitions)
    .update(markerSection)
    .digest();

  header.bytes(hash);
  header.u32(maxTime);
  header.u32(notes.length);
  header.u32(notes.length);
  header.u8(mapDifficulty(mapJson.Difficulty));
  header.u16(Math.max(0, Math.round(normalizeNumber(mapJson.StarRating))));
  header.u8(audio.length > 0 ? 1 : 0);
  header.u8(cover.length > 0 ? 1 : 0);
  header.u8(0);

  header.u64(customOffset);
  header.u64(customLength);
  header.u64(audioOffset);
  header.u64(audioLength);
  header.u64(coverOffset);
  header.u64(coverLength);
  header.u64(definitionOffset);
  header.u64(definitionLength);
  header.u64(markerOffset);
  header.u64(markerLength);

  const file = new BinaryWriter();
  file.bytes(header.toBuffer());
  file.bytes(metadata);
  file.bytes(audio);
  file.bytes(cover);
  file.bytes(markerDefinitions);
  file.bytes(markerSection);

  return file.toBuffer();
}

function resolveOutputPath(inputPath, requestedName) {
  const outputDir = path.dirname(inputPath);
  const parsedInput = path.parse(inputPath);
  const baseName = requestedName ? requestedName.trim() : "Map";
  const safeName = sanitizeFileName(baseName) || sanitizeFileName(parsedInput.name);

  let candidate = path.join(outputDir, `${safeName}.sspm`);
  if (!fs.existsSync(candidate)) {
    return candidate;
  }

  let index = 1;
  while (true) {
    candidate = path.join(outputDir, `${safeName}-${index}.sspm`);
    if (!fs.existsSync(candidate)) {
      return candidate;
    }
    index += 1;
  }
}

function main() {
  const inputPath = process.argv[2];
  const requestedOutputName = process.argv[3];

  if (!inputPath) {
    fail("Usage: node convert-rhm-to-sspm.js <file.rhm> [OutputName]");
  }

  const absoluteInputPath = path.resolve(inputPath);
  if (!fs.existsSync(absoluteInputPath)) {
    fail(`File not found: ${absoluteInputPath}`);
  }

  if (path.extname(absoluteInputPath).toLowerCase() !== ".rhm") {
    fail("The input file must be a .rhm");
  }

  const outputPath = resolveOutputPath(absoluteInputPath, requestedOutputName);
  const outputName = path.parse(outputPath).name;

  console.log(`Map to convert: ${path.basename(absoluteInputPath)}`);
  console.log(`Output name: ${outputName}`);

  const zipBuffer = fs.readFileSync(absoluteInputPath);
  const entries = readZipEntries(zipBuffer);
  const mapEntry = entries.get("map");

  if (!mapEntry) {
    fail("The .rhm file does not contain a 'map' entry");
  }

  let mapJson;
  try {
    mapJson = JSON.parse(mapEntry.toString("utf8"));
  } catch (error) {
    fail(`Unable to read the map JSON: ${error.message}`);
  }

  const audioBuffer = entries.get("audio");
  const coverBuffer = entries.get("cover");
  const sspmBuffer = buildSspm(mapJson, audioBuffer, coverBuffer);
  fs.writeFileSync(outputPath, sspmBuffer);

  console.log(`Created: ${path.basename(outputPath)}`);
}

try {
  main();
} catch (error) {
  fail(`Conversion failed: ${error.message}`);
}
