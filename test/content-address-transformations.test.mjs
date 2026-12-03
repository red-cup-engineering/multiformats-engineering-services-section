import assert from "node:assert/strict";
import test from "node:test";
import {
  compareMultihash, compareRawBlock, inspectCid, inspectMultihash, mapRawBlockNi,
  nameMultihash, nameRawBlock,
} from "@red-cup-engineering/multiformats-engineering-services-section/content-address-transformations";

const carrier = (value) => ({
  mediaType: "application/octet-stream",
  contentBase64: Buffer.from(value).toString("base64"),
});

const helloCid = "bafkreibm6jg3ux5qumhcn2b3flc3tyu6dmlb4xa7u5bf44yegnrjhc4yeq";
const helloNi = "ni:///sha-256;LPJNul-wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ";

test("names the exact raw block and checks both address families", async () => {
  const input = carrier("hello");
  const pair = await mapRawBlockNi({ carrier: input, cid: helloCid, expectedNi: helloNi });
  assert.equal(pair.cid, helloCid);
  assert.equal(pair.ni, helloNi);
  await assert.rejects(mapRawBlockNi({ carrier: carrier("hello!"), cid: helloCid }), /differ from the supplied CID/);
  for (const algorithm of ["sha2-256", "sha2-512"]) {
    const hash = await nameMultihash({ carrier: input, algorithm });
    assert.deepEqual(inspectMultihash({ address: hash.address }), hash);
    assert.equal((await compareMultihash({ address: hash.address, carrier: input })).matches, true);
    assert.equal((await compareMultihash({ address: hash.address, carrier: carrier("hello!") })).matches, false);
  }
});

test("normalizes all five canonical bases and promotes CIDv0 without changing its content code", async () => {
  const canonical = inspectCid({ cid: helloCid });
  for (const base of ["base16", "base32", "base36", "base58btc", "base64url"]) {
    const address = await nameRawBlock({ carrier: carrier("hello"), base });
    assert.deepEqual(inspectCid({ cid: address.cid }), canonical);
    assert.equal((await compareRawBlock({ carrier: carrier("hello"), cid: address.cid })).claimedCid, helloCid);
  }

  const v0 = "QmYwAPJzv5CZsnAzt8auVZRnGv8MP5Vmf6J3hQG3NQet12";
  const inspected = inspectCid({ cid: v0 });
  assert.equal(inspected.sourceVersion, 0);
  assert.equal(inspected.codec, 0x70);
  assert.equal(inspected.cid, "bafybeie5nqv6kd3qnfjuprw2scvucpip3u3hmw2bnqq3f3t64afhfsejqu");
  await assert.rejects(compareRawBlock({ carrier: carrier("hello"), cid: v0 }), /requires the raw multicodec/);
  assert.throws(() => inspectCid({ cid: `z${v0}` }), /CIDv0 requires unprefixed/);
});

test("refuses overlong varints, unsafe coordinates, and malformed carriers", () => {
  const bytes = Buffer.from(inspectCid({ cid: helloCid }).bytesBase64url, "base64url");
  const format = (value) => "f" + Buffer.from(value).toString("hex");
  assert.throws(() => inspectCid({ cid: format([0x81, 0, ...bytes.subarray(1)]) }), /noncanonical binary/);
  assert.throws(() => inspectCid({ cid: format([1, ...Array(7).fill(0x80), 16, 0, 0]) }), /exact JSON integer/);
  assert.throws(() => inspectCid({ cid: format(bytes.subarray(0, -1)) }), /Incorrect length/);
  assert.throws(() => inspectCid({ cid: "u" + Buffer.alloc(512).toString("base64url") }), /exceeds 511 bytes/);
  const base64 = inspectCid({ cid: helloCid, base: "base64url" }).cid;
  assert.throws(() => inspectCid({ cid: base64 + "=" }), TypeError);
  assert.throws(() => inspectMultihash({ address: helloCid }), TypeError);
});
