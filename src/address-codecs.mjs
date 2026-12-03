import { Buffer } from "node:buffer";
import { decode as decodeBase58, encode as encodeBase58 } from "@red-cup-engineering/base58-encoding-service";

const BASE32_ALPHABET = "abcdefghijklmnopqrstuvwxyz234567";
const BASE36_ALPHABET = "0123456789abcdefghijklmnopqrstuvwxyz";

function encodeBase32(bytes) {
  let text = "";
  let pending = 0;
  let bits = 0;
  for (const byte of bytes) {
    pending = (pending << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      text += BASE32_ALPHABET[(pending >>> bits) & 31];
    }
  }
  if (bits !== 0) text += BASE32_ALPHABET[(pending << (5 - bits)) & 31];
  return text;
}

function decodeBase32(text) {
  const bytes = Buffer.alloc(Math.floor(text.length * 5 / 8));
  let pending = 0;
  let bits = 0;
  let offset = 0;
  for (const character of text) {
    const digit = BASE32_ALPHABET.indexOf(character);
    if (digit < 0) throw new TypeError("invalid lowercase base32 character");
    pending = (pending << 5) | digit;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      bytes[offset++] = (pending >>> bits) & 255;
    }
  }
  if (bits >= 5 || (pending & ((1 << bits) - 1)) !== 0) {
    throw new TypeError("invalid unpadded base32 length or trailing bits");
  }
  return bytes;
}

function encodeBase36(bytes) {
  let leadingZeroes = 0;
  while (bytes[leadingZeroes] === 0) leadingZeroes++;
  if (leadingZeroes === bytes.length) return "0".repeat(leadingZeroes);
  const hex = Buffer.from(bytes.subarray(leadingZeroes)).toString("hex");
  return "0".repeat(leadingZeroes) + BigInt("0x" + hex).toString(36);
}

function decodeBase36(text) {
  let leadingZeroes = 0;
  while (text[leadingZeroes] === "0") leadingZeroes++;
  let value = 0n;
  for (const character of text.slice(leadingZeroes)) {
    const digit = BASE36_ALPHABET.indexOf(character);
    if (digit < 0) throw new TypeError("invalid lowercase base36 character");
    value = value * 36n + BigInt(digit);
  }
  if (value === 0n) return Buffer.alloc(leadingZeroes);
  const hex = value.toString(16);
  return Buffer.concat([
    Buffer.alloc(leadingZeroes),
    Buffer.from(hex.length % 2 === 0 ? hex : "0" + hex, "hex"),
  ]);
}

function multibase(name, prefix, encode, decode) {
  return {
    name,
    prefix,
    encode: (bytes) => prefix + encode(bytes),
    decode(source) {
      if (source[0] !== prefix) throw new TypeError(`expected multibase prefix ${prefix}`);
      return decode(source.slice(1));
    },
  };
}

function bufferBase(name, prefix, encoding, pattern) {
  return multibase(name, prefix, (bytes) => Buffer.from(bytes).toString(encoding), (text) => {
    if (!pattern.test(text)) throw new TypeError(`invalid ${name} text`);
    return Buffer.from(text, encoding);
  });
}

export const bases = Object.freeze({
  base16: bufferBase("base16", "f", "hex", /^(?:[0-9a-f]{2})*$/u),
  base32: multibase("base32", "b", encodeBase32, decodeBase32),
  base36: multibase("base36", "k", encodeBase36, decodeBase36),
  base58btc: multibase("base58btc", "z", encodeBase58, decodeBase58),
  base64url: bufferBase("base64url", "u", "base64url", /^[0-9A-Za-z_-]*$/u),
});

function encodeVarint(number) {
  const bytes = [];
  while (number >= 128) {
    bytes.push((number % 128) + 128);
    number = Math.floor(number / 128);
  }
  bytes.push(number);
  return bytes;
}

function readVarint(bytes, offset) {
  let value = 0;
  let place = 1;
  for (; offset < bytes.length; offset++, place *= 128) {
    const byte = bytes[offset];
    const digit = byte & 127;
    value += digit * place;
    if (!Number.isSafeInteger(value)) {
      throw new TypeError("CID codes exceed the exact JSON integer carrier");
    }
    if (byte < 128) return { value, offset: offset + 1 };
  }
  throw new RangeError("Could not decode varint");
}

export function encodeMultihash(code, digest) {
  const size = digest.length;
  const bytes = Buffer.concat([Buffer.from([...encodeVarint(code), ...encodeVarint(size)]), digest]);
  return { code, size, digest, bytes };
}

export function decodeMultihash(bytes) {
  const code = readVarint(bytes, 0);
  const size = readVarint(bytes, code.offset);
  const digest = bytes.subarray(size.offset);
  if (digest.length !== size.value) throw new TypeError("Incorrect length");
  return { code: code.value, size: size.value, digest, bytes };
}

export function encodeCidV1(code, multihash) {
  return Buffer.concat([Buffer.from([1, ...encodeVarint(code)]), multihash.bytes]);
}

export function decodeCid(source) {
  const unprefixed = source.startsWith("Qm");
  const base = unprefixed ? bases.base58btc : Object.values(bases).find(({ prefix }) => prefix === source[0]);
  if (!base) throw new TypeError("CID text is not canonical in a supported base");
  const encoded = unprefixed ? `z${source}` : source;
  const bytes = base.decode(encoded);
  if (bytes.length > 511) throw new RangeError("CID binary representation exceeds 511 bytes");
  const version = readVarint(bytes, 0);
  if (version.value === 0x12) {
    const multihash = decodeMultihash(bytes);
    if (!unprefixed || multihash.size !== 32 || base.encode(bytes) !== encoded) {
      throw new TypeError("CIDv0 requires unprefixed base58btc, dag-pb and a 32-byte SHA2-256 digest");
    }
    return { version: 0, code: 0x70, multihash };
  }
  if (version.value !== 1) throw new RangeError(`Invalid CID version ${version.value}`);
  const code = readVarint(bytes, version.offset);
  const decoded = decodeMultihash(bytes.subarray(code.offset));
  const multihash = encodeMultihash(decoded.code, decoded.digest);
  if (!encodeCidV1(code.value, multihash).equals(bytes)) throw new TypeError("CID has noncanonical binary encoding");
  if (unprefixed || base.encode(bytes) !== source) throw new TypeError("CID text is not canonical in a supported base");
  return { version: 1, code: code.value, multihash };
}
