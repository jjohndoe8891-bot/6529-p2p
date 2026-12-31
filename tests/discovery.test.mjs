import test, { mock } from "node:test";
import assert from "node:assert/strict";
import { recover } from "../src/recover.mjs";
import { b64, digest, enc, parse, random } from "../src/direct.mjs";

// One real public client runs discover(). The test holds the key of the other
// device and chooses the packet that the mailbox returns.
const algo = { name: "ECDSA", namedCurve: "P-256" };
const { subtle } = crypto;
let skipped = 0;
for (const x of [performance, Date]) {
  const now = x.now.bind(x);
  mock.method(x, "now", () => now() + skipped);
}
const sdp = "m=application 9\r\na=fingerprint:sha-256 AA";
let used;
globalThis.RTCPeerConnection = class {
  iceGatheringState = "complete";
  createDataChannel = (label) => ({
    label,
    ordered: true,
    maxRetransmits: null,
    maxPacketLifeTime: null,
    addEventListener() {},
    close() {},
  });
  setLocalDescription() {
    const type = used ? "answer" : "offer";
    this.localDescription = { toJSON: () => ({ type, sdp }) };
  }
  setRemoteDescription() {
    used = true;
  }
  close() {}
};

// Runs discover() on one device against one packet from the other device.
// `change` edits the fields before they are signed, `forge` after that.
async function attempt(id, { change = () => {}, forge = () => {} } = {}) {
  const other = 1 - id;
  const pairs = await Promise.all(
    [0, 1].map(() => subtle.generateKey(algo, false, ["sign", "verify"])),
  );
  const cards = await Promise.all(
    pairs.map(async (p) => b64(await subtle.exportKey("raw", p.publicKey))),
  );
  const tip = await digest(cards);
  const g = "0x" + tip;
  const key = await subtle.generateKey(
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const additionalData = enc(["wave-lab-public-" + id, "offline-v1"]);
  const state = { g, own: cards[id], remote: cards[other], seq: 1, tip };
  const cipher = await subtle.encrypt(
    { name: "AES-GCM", iv, additionalData },
    key,
    enc([state, null, null]),
  );
  const signing = pairs[id].privateKey;
  let saved = { version: 1, key, signing, iv, cipher };
  const later = (r, name, result) => {
    r.result = result;
    queueMicrotask(() => r[name]({ target: r }));
    return r;
  };
  const db = {
    close() {},
    transaction() {
      const tx = { objectStore: () => store };
      const store = {
        get: () => later({}, "onsuccess", saved),
        put(value) {
          saved = value;
          later(tx, "oncomplete");
        },
      };
      return tx;
    },
  };
  globalThis.indexedDB = { open: () => later({}, "onsuccess", db) };
  const sent = [];
  let packet;
  globalThis.fetch = async (_, { body }) => {
    const { op, packet: x } = parse(body);
    if (op === "put") sent.push(x);
    if (op !== "get") return Response.json(op === "put" ? "stored" : "removed");
    if (packet) {
      // The packet was read before. Nothing else arrives.
      skipped += 5000;
      return Response.json(null);
    }
    const nonce = sent[0]?.[0][6] ?? random();
    const type = id ? "offer" : "answer";
    const desc = { mode: "public", pin: random(), desc: { type, sdp } };
    const now = Date.now();
    const f = ["discovery-1", "public", g, tip, 1, other, nonce, now];
    f.push(JSON.stringify(desc));
    change(f);
    const sign = { name: "ECDSA", hash: "SHA-256" };
    const signature = await subtle.sign(sign, pairs[other].privateKey, enc(f));
    forge(f);
    packet = [f, b64(signature)];
    return Response.json(packet);
  };
  used = false;
  const peer = await recover("public", id, true);
  const timer = setInterval(() => used && (skipped += 5000), 50);
  const { message } = await peer.discover().catch((e) => e);
  clearInterval(timer);
  peer.close();
  // Device 1 answers what it accepts. Its answer must echo the challenge.
  if (id && used) assert.equal(sent[0][0][6], packet[0][6]);
  if (id && !used) assert.equal(sent.length, 0);
  return { used, message };
}

const names = "kind mode group tip sequence sender challenge time description";
for (const [id, kind] of ["answer", "offer"].entries()) {
  // No second browser exists here, so the link itself never opens.
  const accepted = { used: true, message: "open" };

  test(`discover() uses a valid ${kind}`, async () => {
    assert.deepEqual(await attempt(id), accepted);
    const change = (f) => (f[7] -= 40000);
    assert.deepEqual(await attempt(id, { change }), accepted);
  });

  for (const [k, name] of names.split(" ").entries())
    test(`discover() refuses an ${kind} with another ${name}`, async () => {
      const edit = (f) => {
        if (k === 7) f[k] -= 46000;
        else if (typeof f[k] === "number") f[k] = Number(!f[k]);
        else if (k === 6 && !id) f[k] = random();
        else f[k] += "!";
      };
      const forged = await attempt(id, { forge: edit });
      assert.deepEqual(forged, { used: false, message: "signature" });
      const reason =
        ["challenge", "stale", "description"][k - 6] ?? "discovery-binding";
      const change = k === 8 ? (f) => (f[k] = parse(f[k])) : edit;
      const signed = await attempt(id, { change });
      assert.deepEqual(signed, { used: false, message: reason });
    });

  test(`discover() refuses a future-dated ${kind}`, async () => {
    const signed = await attempt(id, { change: (f) => (f[7] += 46000) });
    assert.deepEqual(signed, { used: false, message: "stale" });
  });
}
