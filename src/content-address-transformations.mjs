/** Bounded exact-byte names and CID representations; never a retrieval service. */
import { Buffer } from "node:buffer";
import { decodeJsonByteCarrier } from "@red-cup-engineering/json-engine/decode-json-byte-carrier";
import { isNiUri, makeNiUri, niUriDigestBytes } from "@red-cup-engineering/semiotic-content-address-system";
import { bases, decodeCid, decodeMultihash, encodeCidV1, encodeMultihash } from "./address-codecs.mjs";

const { base32 } = bases;
const sha256 = Object.freeze({ name: "sha2-256", code: 0x12, size: 32, algorithm: "SHA-256" });
const sha512 = Object.freeze({ name: "sha2-512", code: 0x13, size: 64, algorithm: "SHA-512" });
const HASHERS = Object.freeze({ "sha2-256": sha256, "sha2-512": sha512 });

async function hashBytes(hasher, content) {
  const digest = await crypto.subtle.digest(hasher.algorithm, content);
  return encodeMultihash(hasher.code, Buffer.from(digest));
}

const MULTIHASH_PROFILE = "multihash/base32-lower/sha2";
const RAW = 0x55;
function request(body, required, optional = []) {
  if (!body || typeof body !== "object" || Array.isArray(body) || required.some(k => !Object.hasOwn(body, k)) || Object.keys(body).some(k => !required.includes(k) && !optional.includes(k))) throw new TypeError(`request requires ${required.join(", ")}`);
}
function text(value, field) {
  if (typeof value !== "string" || value.length > 1024 || !/^[\x21-\x7e]+$/u.test(value)) throw new TypeError(`${field} must be nonempty ASCII text of at most 1024 characters`);
  return value;
}
function content(body) {
  const label = body.carrier?.mediaType;
  if (typeof label !== "string" || !label.isWellFormed() || new TextEncoder().encode(label).length > 1024) throw new TypeError("carrier.mediaType must be well-formed text of at most 1024 UTF-8 bytes");
  return Uint8Array.from(decodeJsonByteCarrier({ carrier: body.carrier }, { maximumBytes: 65536 }).bytes);
}
function native(action) {
  try { return action(); } catch (cause) { if (cause instanceof RangeError || cause instanceof TypeError) throw cause; throw new TypeError(cause.message, { cause }); }
}
function hashNamed(algorithm = "sha2-256") {
  if (!Object.hasOwn(HASHERS, algorithm)) throw new TypeError("algorithm must be sha2-256 or sha2-512");
  return HASHERS[algorithm];
}
function baseNamed(name = "base32") {
  if (!Object.hasOwn(bases, name)) throw new TypeError("base must be base16, base32, base36, base58btc or base64url");
  return bases[name];
}
function digestJson(digest) {
  return { code: digest.code, digestLength: digest.size, digestBase64url: Buffer.from(digest.digest).toString("base64url"), bytesBase64url: Buffer.from(digest.bytes).toString("base64url") };
}
function hashForDigest(digest) {
  const hasher = Object.values(HASHERS).find(candidate => candidate.code === digest.code);
  return hasher && digest.size === hasher.size ? hasher : null;
}
function readMultihash(address) {
  const source = text(address, "address");
  let bytes;
  try {
    bytes = base32.decode(source);
  } catch (cause) {
    throw new TypeError("multihash address is not valid base32-lower text", { cause });
  }
  if (base32.encode(bytes) !== source) throw new TypeError("multihash address must use canonical lowercase base32");
  let digest;
  try {
    digest = decodeMultihash(bytes);
  } catch (cause) {
    throw new TypeError("address does not contain one complete multihash", { cause });
  }
  const hasher = hashForDigest(digest);
  if (!hasher) throw new TypeError("multihash requires a complete SHA2-256 or SHA2-512 digest");
  if (!Buffer.from(bytes).equals(encodeMultihash(digest.code, digest.digest).bytes)) {
    throw new TypeError("multihash uses a noncanonical binary encoding");
  }
  return { source, digest, hasher };
}
function describeMultihash(address, digest, hasher) {
  const { code, ...coordinates } = digestJson(digest);
  return Object.freeze({
    kind: "multihash-address",
    profile: MULTIHASH_PROFILE,
    address,
    presentation: Object.freeze({ base: "base32", canonical: true }),
    multihash: Object.freeze({ algorithm: hasher.name, algorithmCode: code, ...coordinates }),
  });
}
function cid(body) {
  return native(() => decodeCid(text(body.cid, "cid")));
}

function describeCid(value, base) {
  const bytes = encodeCidV1(value.code, value.multihash);
  return {
    sourceVersion: value.version,
    version: 1,
    codec: value.code,
    base: base.name,
    cid: base.encode(bytes),
    bytesBase64url: bytes.toString("base64url"),
    multihash: digestJson(value.multihash),
  };
}

export async function nameMultihash(body) {
  request(body, ["carrier"], ["algorithm"]);
  const hasher = hashNamed(body.algorithm);
  const digest = await hashBytes(hasher, content(body));
  return describeMultihash(base32.encode(digest.bytes), digest, hasher);
}
export function inspectMultihash(body) {
  request(body, ["address"]);
  const { source, digest, hasher } = readMultihash(body.address);
  return describeMultihash(source, digest, hasher);
}
export async function compareMultihash(body) {
  request(body, ["carrier", "address"]);
  const claim = readMultihash(body.address);
  const expected = await hashBytes(claim.hasher, content(body));
  return Object.freeze({
    kind: "multihash-verification",
    profile: MULTIHASH_PROFILE,
    matches: claim.digest.bytes.equals(expected.bytes),
    claimedAddress: claim.source,
    expectedAddress: base32.encode(expected.bytes),
    algorithm: claim.hasher.name,
  });
}
/** CIDv0 upgrades to v1, retaining codec/digest. No codec content is decoded. */
export function inspectCid(body) {
  request(body, ["cid"], ["base"]);
  const base = baseNamed(body.base);
  return describeCid(cid(body), base);
}
/** Name one caller-supplied raw block, not an encoded UnixFS/DAG file. */
export async function nameRawBlock(body) {
  request(body, ["carrier"], ["algorithm", "base"]);
  const hasher = hashNamed(body.algorithm), base = baseNamed(body.base), bytes = content(body);
  const digest = await hashBytes(hasher, bytes), value = { version: 1, code: RAW, multihash: digest };
  return { ...describeCid(value, base), byteLength: bytes.length };
}
/** Mismatch is a result; unknown/non-raw commitments are refused before payment. */
export async function compareRawBlock(body) {
  request(body, ["carrier", "cid"]);
  const claim = cid(body);
  if (claim.code !== RAW) throw new TypeError("raw-block verification requires the raw multicodec (85), not a UnixFS/DAG file CID");
  const hasher = hashForDigest(claim.multihash);
  if (!hasher) throw new TypeError("raw-block verification requires a complete SHA2-256 or SHA2-512 digest");
  const bytes = content(body);
  const digest = await hashBytes(hasher, bytes);
  return {
    matches: claim.multihash.bytes.equals(digest.bytes),
    claimedCid: base32.encode(encodeCidV1(RAW, claim.multihash)),
    expectedCid: base32.encode(encodeCidV1(RAW, digest)),
    codec: RAW,
    algorithm: hasher.name,
    byteLength: bytes.length,
  };
}

/**
 * Typed IPFS raw-block / house-NI coordinate bridge, grounded in received bytes.
 *
 * SignCell names the exact supplied bytes, and its digest supplies the
 * CIDv1 raw-block SHA2-256 commitment.
 * A caller-supplied external CID is admitted only if it is a canonical raw
 * SHA2-256 CID for those same bytes. UnixFS/DAG roots, Git OIDs and Guix
 * derivation paths are NOT interchangeable with an NI of file bytes.
 *
 * This module neither retrieves content nor installs an external block.
 */
export async function mapRawBlockNi(body) {
  request(body, ["carrier"], ["base", "expectedNi", "cid"]);
  const bytes = content(body), ni = makeNiUri(bytes);
  if (body.expectedNi !== undefined) {
    if (!isNiUri(body.expectedNi))
      throw new TypeError("expectedNi must be a canonical house SHA-256 NI");
    if (body.expectedNi !== ni)
      throw new TypeError("received raw bytes differ from the expected NI");
  }
  const digest = encodeMultihash(sha256.code, Buffer.from(niUriDigestBytes(ni)));
  if (body.cid !== undefined) {
    const incoming = cid({ cid: body.cid });
    if (incoming.code !== RAW || incoming.multihash.code !== sha256.code ||
        incoming.multihash.size !== 32)
      throw new TypeError("NI bridge accepts only SHA2-256 raw-block CIDs");
    if (!incoming.multihash.bytes.equals(digest.bytes))
      throw new TypeError("received raw bytes differ from the supplied CID");
  }
  const mapped = { version: 1, code: RAW, multihash: digest };
  return {
    kind: "semiotic-content.raw-block-coordinate-pair", version: 1,
    ni, ...describeCid(mapped, baseNamed(body.base)), byteLength: bytes.length,
    ...(body.cid === undefined ? {} : { sourceCid: body.cid }),
  };
}


/**
 * Retain an already-admitted IPFS raw block through the ORIGINAL shared NI
 * ownership producer. The host supplies one authorized contentSpace capability;
 * remote callers cannot select its filesystem, namespace or permissions.
 *
 * mapRawBlockNi is the one CID/NI admission: it first reconstructs both
 * identities from a SNAPSHOT of the same exact bytes, refusing a forged CID,
 * non-raw DAG/UnixFS coordinate or non-SHA2-256 hash. Only then do we call
 * the existing ownership retain/putPath, rather than minting another store,
 * CID gateway, hash family, or mutable object registry.
 *
 * The foreign CID is an address of one raw block, not proof that a remote IPFS
 * peer pinned, served or authorized this data. Merkle-tree paths are not
 * asserted Wang-edge matches, bead-thread relations or sheaf gluings.
 */
export async function retainRawBlockNi(body, { contentSpace, name, expected, path } = {}) {
  request(body, ["carrier"], ["base", "expectedNi", "cid"]);
  if (!contentSpace || typeof contentSpace.retain !== "function")
    throw new TypeError("raw block NI retention requires an installed contentSpace.retain capability");
  const named = name !== undefined || expected !== undefined || path !== undefined;
  if (named && (typeof name !== "string" || !name ||
      !Array.isArray(path) || path.length === 0 || path.length > 16 ||
      (expected !== null && typeof expected !== "string") ||
      typeof contentSpace.putPath !== "function"))
    throw new TypeError("named raw block retention requires admitted name, path, expected root and putPath");
  // A caller object can contain getters or be mutated while SHA-2 runs.
  // Capture its original bytes, MIME label and foreign coordinates ONCE.
  const offeredCarrier = body.carrier;
  const carrierSnapshot = offeredCarrier && typeof offeredCarrier === "object" &&
    !Array.isArray(offeredCarrier) ? { ...offeredCarrier } : offeredCarrier;
  const { cid: offeredCid, expectedNi: offeredNi, base: offeredBase } = body;
  const mediaType = carrierSnapshot?.mediaType;
  const bytes = content({ carrier: carrierSnapshot });
  const frozenInput = {
    carrier: { mediaType, contentBase64: Buffer.from(bytes).toString("base64") },
    ...(offeredCid === undefined ? {} : { cid: offeredCid }),
    ...(offeredNi === undefined ? {} : { expectedNi: offeredNi }),
    ...(offeredBase === undefined ? {} : { base: offeredBase }),
  };
  const pair = await mapRawBlockNi(frozenInput);
  // Caller-visible media type is presentation metadata, never part of the
  // cryptographic raw-block equivalence. The original custodian keeps its
  // exact media-type sidecar and refuses conflicting re-presentations.
  const stored = named
    ? await contentSpace.putPath({
      name, expected, path, bytes: Uint8Array.from(bytes), mediaType,
    })
    : await contentSpace.retain(Uint8Array.from(bytes), { mediaType });
  const retainedNi = named ? stored?.retained?.ni : stored?.ni;
  if (retainedNi !== pair.ni || (named && stored?.ni !== pair.ni))
    throw new TypeError("original NI custody receipt disagrees with the admitted raw CID bytes");
  return Object.freeze({
    ...pair,
    custody: Object.freeze({
      ni: retainedNi,
      ...(stored.durable === true || stored.retained?.durable === true ? { durable: true } : {}),
      ...(named ? {
        name, rootNi: stored.rootNi, expected,
        path: Object.freeze([...path]), published: stored.published === true,
      } : {}),
    }),
  });
}
