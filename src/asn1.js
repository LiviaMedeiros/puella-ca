// Minimal DER encoder/decoder.
//
// Workers has no Node `x509` and WebCrypto has no certificate builder, so the CA
// assembles DER itself. Dependency-free so every byte of an issued certificate
// is auditable in one place.

export const te = new TextEncoder();

export const concat = (parts) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
};

const length = (n) => {
  if (n < 0x80) return new Uint8Array([n]);
  const bytes = [];
  for (let v = n; v > 0; v = Math.floor(v / 256))
    bytes.unshift(v & 0xff);
  return new Uint8Array([0x80 | bytes.length, ...bytes]);
};

export const tlv = (tag, content) => concat([new Uint8Array([tag]), length(content.length), content]);

export const seq = (...p) => tlv(0x30, concat(p));
export const setOf = (...p) => tlv(0x31, concat(p));
export const octetString = (b) => tlv(0x04, b);
export const bitString = (b, unused = 0) => tlv(0x03, concat([new Uint8Array([unused]), b]));
export const nullValue = () => new Uint8Array([0x05, 0x00]);
export const utf8String = (s) => tlv(0x0c, te.encode(s));
export const boolean = (v) => tlv(0x01, new Uint8Array([v ? 0xff : 0x00]));
export const explicit = (n, c) => tlv(0xa0 + n, c);

// INTEGER from raw bytes, forced positive and minimally encoded.
export const integerFromBytes = (b) => {
  const first = b.findIndex((x) => x !== 0);
  let v = first < 0 ? new Uint8Array([0]) : b.slice(first);
  if (v[0] & 0x80) v = concat([new Uint8Array([0]), v]);
  return tlv(0x02, v);
};

export const smallInteger = (n) => integerFromBytes(new Uint8Array([n]));

export const oid = (dotted) => {
  const [first, second, ...rest] = dotted.split(".").map(Number);
  const out = [first * 40 + second];
  for (const arc of rest) {
    if (arc < 0x80) {
      out.push(arc);
      continue;
    }
    const chunk = [];
    for (let v = arc; v > 0; v = Math.floor(v / 128))
      chunk.unshift(v & 0x7f);
    chunk.forEach((c, i) => out.push(i < chunk.length - 1 ? c | 0x80 : c));
  }
  return tlv(0x06, new Uint8Array(out));
};

// RFC 5280 §4.1.2.5 — UTCTime before 2050, GeneralizedTime after.
export const time = (ms) => {
  const { year, month, day, hour, minute, second } = Temporal.Instant.fromEpochMilliseconds(ms).toZonedDateTimeISO("UTC");
  const p = (n, w = 2) => String(n).padStart(w, "0");
  const body = `${p(month)}${p(day)}${p(hour)}${p(minute)}${p(second)}Z`;
  return year >= 1950 && year < 2050
    ? tlv(0x17, te.encode(p(year % 100) + body))
    : tlv(0x18, te.encode(p(year, 4) + body));
};

// ---------------------------------------------------------------- decoding

export const readTlv = (buf, offset = 0) => {
  const tag = buf[offset];
  let p = offset + 1;
  let len = buf[p++];
  if (len & 0x80) {
    const n = len & 0x7f;
    len = 0;
    for (let i = 0; i < n; i++)
      len = len * 256 + buf[p++];
  }
  return { tag, value: buf.subarray(p, p + len), raw: buf.subarray(offset, p + len) };
};

export const readChildren = ({ value }) => {
  const out = [];
  for (let o = 0; o < value.length; ) {
    const child = readTlv(value, o);
    if (!child.raw.length)
      break;
    out.push(child);
    o += child.raw.length;
  }
  return out;
};

export const decodeOid = ({ value }) => {
  const arcs = [Math.floor(value[0] / 40), value[0] % 40];
  let v = 0;
  for (const byte of value.subarray(1)) {
    v = v * 128 + (byte & 0x7f);
    if (!(byte & 0x80)) {
      arcs.push(v);
      v = 0;
    }
  }
  return arcs.join(".");
};
