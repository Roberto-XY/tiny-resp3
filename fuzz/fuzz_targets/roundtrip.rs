#![no_main]

use arbitrary::{Arbitrary, Unstructured};
use libfuzzer_sys::fuzz_target;
use tiny_resp3::types::Value;

// ---------------------------------------------------------------------------
// OwnedDouble: only whole numbers and infinities to avoid f64 precision issues.
// Fractional doubles are exercised by the `decode` fuzzer on arbitrary bytes.
// ---------------------------------------------------------------------------

#[derive(Debug, Arbitrary)]
enum OwnedDouble {
    PosInf,
    NegInf,
    Whole(i32), // i32 range: always exactly representable in f64; no fractional part
}

impl OwnedDouble {
    fn to_bytes(&self) -> Vec<u8> {
        match self {
            OwnedDouble::PosInf => b",inf\r\n".to_vec(),
            OwnedDouble::NegInf => b",-inf\r\n".to_vec(),
            OwnedDouble::Whole(n) => format!(",{n}\r\n").into_bytes(),
        }
    }
}

// ---------------------------------------------------------------------------
// BigNumber: decimal digit strings with optional leading '-'.
// The decoder stores BigNumber bytes verbatim, so we must produce valid decimals
// to ensure the re-encoded bytes match.
// ---------------------------------------------------------------------------

struct OwnedBigNumber(Vec<u8>);

impl<'a> Arbitrary<'a> for OwnedBigNumber {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        let negative: bool = u.arbitrary()?;
        let len: usize = u.int_in_range(1usize..=20)?;
        let mut digits = Vec::with_capacity(len + 1);
        if negative {
            digits.push(b'-');
        }
        for i in 0..len {
            // First digit non-zero when there are multiple digits (avoid "007" etc.)
            let lo: u8 = if i == 0 && len > 1 { 1 } else { 0 };
            let d: u8 = u.int_in_range(lo..=9)?;
            digits.push(b'0' + d);
        }
        Ok(OwnedBigNumber(digits))
    }
}

impl std::fmt::Debug for OwnedBigNumber {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "OwnedBigNumber({:?})", std::str::from_utf8(&self.0))
    }
}

// ---------------------------------------------------------------------------
// Helper: remove \r and \n from bytes (needed for SimpleString / SimpleError,
// which are terminated by the first CRLF in the stream).
// ---------------------------------------------------------------------------

fn clean_line_bytes(raw: Vec<u8>) -> Vec<u8> {
    raw.into_iter()
        .filter(|&b| b != b'\r' && b != b'\n')
        .collect()
}

// ---------------------------------------------------------------------------
// OwnedValue: owned mirror of Value<'a> for structured fuzzing.
// ---------------------------------------------------------------------------

const MAX_DEPTH: u8 = 4;
const MAX_CHILDREN: usize = 8;

#[derive(Debug)]
enum OwnedValue {
    SimpleString(Vec<u8>),
    SimpleError(Vec<u8>),
    Integer(i64),
    BulkString(Vec<u8>),
    Null,
    Boolean(bool),
    Double(OwnedDouble),
    BigNumber(OwnedBigNumber),
    BulkError(Vec<u8>),
    VerbatimString { encoding: [u8; 3], data: Vec<u8> },
    ZeroLenBulkString,
    StreamedString,
    Chunk(Vec<u8>),
    EndOfStream,
    StreamedArray,
    StreamedMap,
    StreamedSet,
    Array(Vec<OwnedValue>),
    Map(Vec<(OwnedValue, OwnedValue)>),
    Set(Vec<OwnedValue>),
    Push(Vec<OwnedValue>),
    Attribute(Vec<(OwnedValue, OwnedValue)>),
}

impl<'a> Arbitrary<'a> for OwnedValue {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        Self::make(u, 0)
    }
}

fn make_children(u: &mut Unstructured<'_>, depth: u8) -> arbitrary::Result<Vec<OwnedValue>> {
    let n: usize = u.int_in_range(0..=MAX_CHILDREN)?;
    (0..n).map(|_| OwnedValue::make(u, depth + 1)).collect()
}

fn make_pairs(
    u: &mut Unstructured<'_>,
    depth: u8,
) -> arbitrary::Result<Vec<(OwnedValue, OwnedValue)>> {
    let n: usize = u.int_in_range(0..=MAX_CHILDREN)?;
    (0..n)
        .map(|_| {
            Ok((
                OwnedValue::make(u, depth + 1)?,
                OwnedValue::make(u, depth + 1)?,
            ))
        })
        .collect()
}

impl OwnedValue {
    fn make(u: &mut Unstructured<'_>, depth: u8) -> arbitrary::Result<Self> {
        // At max depth only generate scalar/streamed variants (0..=16)
        let hi: u8 = if depth >= MAX_DEPTH { 16 } else { 21 };
        match u.int_in_range(0..=hi)? {
            0 => Ok(Self::SimpleString(clean_line_bytes(u.arbitrary()?))),
            1 => Ok(Self::SimpleError(clean_line_bytes(u.arbitrary()?))),
            2 => Ok(Self::Integer(u.arbitrary()?)),
            3 => Ok(Self::BulkString(u.arbitrary()?)),
            4 => Ok(Self::Null),
            5 => Ok(Self::Boolean(u.arbitrary()?)),
            6 => Ok(Self::Double(u.arbitrary()?)),
            7 => Ok(Self::BigNumber(u.arbitrary()?)),
            8 => Ok(Self::BulkError(u.arbitrary()?)),
            9 => Ok(Self::VerbatimString {
                encoding: u.arbitrary()?,
                data: u.arbitrary()?,
            }),
            10 => Ok(Self::ZeroLenBulkString),
            11 => Ok(Self::StreamedString),
            12 => Ok(Self::Chunk(u.arbitrary()?)),
            13 => Ok(Self::EndOfStream),
            14 => Ok(Self::StreamedArray),
            15 => Ok(Self::StreamedMap),
            16 => Ok(Self::StreamedSet),
            17 => make_children(u, depth).map(Self::Array),
            18 => make_pairs(u, depth).map(Self::Map),
            19 => make_children(u, depth).map(Self::Set),
            20 => make_children(u, depth).map(Self::Push),
            21 => make_pairs(u, depth).map(Self::Attribute),
            _ => unreachable!(),
        }
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        match self {
            Self::SimpleString(s) => {
                out.push(b'+');
                out.extend_from_slice(s);
                out.extend_from_slice(b"\r\n");
            }
            Self::SimpleError(s) => {
                out.push(b'-');
                out.extend_from_slice(s);
                out.extend_from_slice(b"\r\n");
            }
            Self::Integer(n) => {
                out.extend_from_slice(format!(":{n}\r\n").as_bytes());
            }
            Self::BulkString(d) => {
                out.extend_from_slice(format!("${}\r\n", d.len()).as_bytes());
                out.extend_from_slice(d);
                out.extend_from_slice(b"\r\n");
            }
            Self::Null => out.extend_from_slice(b"_\r\n"),
            Self::Boolean(b) => {
                out.extend_from_slice(if *b { b"#t\r\n" } else { b"#f\r\n" });
            }
            Self::Double(d) => out.extend_from_slice(&d.to_bytes()),
            Self::BigNumber(bn) => {
                out.push(b'(');
                out.extend_from_slice(&bn.0);
                out.extend_from_slice(b"\r\n");
            }
            Self::BulkError(d) => {
                out.extend_from_slice(format!("!{}\r\n", d.len()).as_bytes());
                out.extend_from_slice(d);
                out.extend_from_slice(b"\r\n");
            }
            Self::VerbatimString { encoding, data } => {
                let wire_len = 4 + data.len(); // "enc:" = 3 + 1
                out.extend_from_slice(format!("={wire_len}\r\n").as_bytes());
                out.extend_from_slice(encoding);
                out.push(b':');
                out.extend_from_slice(data);
                out.extend_from_slice(b"\r\n");
            }
            Self::ZeroLenBulkString => {
                out.extend_from_slice(b"$0\r\n\r\n");
            }
            Self::StreamedString => out.extend_from_slice(b"$?\r\n"),
            Self::Chunk(d) => {
                out.extend_from_slice(format!(";{}\r\n", d.len()).as_bytes());
                out.extend_from_slice(d);
                out.extend_from_slice(b"\r\n");
            }
            Self::EndOfStream => out.extend_from_slice(b".\r\n"),
            Self::StreamedArray => out.extend_from_slice(b"*?\r\n"),
            Self::StreamedMap => out.extend_from_slice(b"%?\r\n"),
            Self::StreamedSet => out.extend_from_slice(b"~?\r\n"),
            Self::Array(elems) => {
                out.extend_from_slice(format!("*{}\r\n", elems.len()).as_bytes());
                for e in elems {
                    e.encode_into(out);
                }
            }
            Self::Map(pairs) => {
                out.extend_from_slice(format!("%{}\r\n", pairs.len()).as_bytes());
                for (k, v) in pairs {
                    k.encode_into(out);
                    v.encode_into(out);
                }
            }
            Self::Set(elems) => {
                out.extend_from_slice(format!("~{}\r\n", elems.len()).as_bytes());
                for e in elems {
                    e.encode_into(out);
                }
            }
            Self::Push(elems) => {
                out.extend_from_slice(format!(">{}\r\n", elems.len()).as_bytes());
                for e in elems {
                    e.encode_into(out);
                }
            }
            Self::Attribute(pairs) => {
                out.extend_from_slice(format!("|{}\r\n", pairs.len()).as_bytes());
                for (k, v) in pairs {
                    k.encode_into(out);
                    v.encode_into(out);
                }
            }
        }
    }

    fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode_into(&mut out);
        out
    }
}

// ---------------------------------------------------------------------------
// VecWriter: a Write impl that appends to a Vec<u8>.
// ---------------------------------------------------------------------------

struct VecWriter(Vec<u8>);

impl tiny_resp3::Write for VecWriter {
    type Error = core::convert::Infallible;

    fn write_all(&mut self, buf: &[u8]) -> Result<(), Self::Error> {
        self.0.extend_from_slice(buf);
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// reencode: decode one frame from `buf`, re-encode it to `out`, and return
// the total number of bytes consumed from `buf` (header + all children for
// aggregates). This recursive design correctly advances past entire subtrees,
// not just aggregate headers.
// ---------------------------------------------------------------------------

fn reencode(buf: &[u8], out: &mut Vec<u8>) -> usize {
    let (v, header_consumed) = Value::decode(buf).expect("reencode: decode failed");

    let mut w = VecWriter(std::mem::take(out));
    tiny_resp3::encode(&v, &mut w).unwrap();
    *out = w.0;

    let (data, child_count): (&[u8], usize) = match &v {
        Value::Array { data, len } => (data, *len),
        Value::Set { data, len } => (data, *len),
        Value::Push { data, len } => (data, *len),
        Value::Map { data, len } => (data, len * 2),
        Value::Attribute { data, len } => (data, len * 2),
        _ => return header_consumed,
    };

    let mut children_buf: &[u8] = data;
    let mut children_total = 0usize;
    for _ in 0..child_count {
        let child_consumed = reencode(children_buf, out);
        children_buf = &children_buf[child_consumed..];
        children_total += child_consumed;
    }

    header_consumed + children_total
}

// ---------------------------------------------------------------------------
// Fuzz target
// ---------------------------------------------------------------------------

fuzz_target!(|owned: OwnedValue| {
    let bytes = owned.to_bytes();

    // First verify decode succeeds on what we generated
    match Value::decode(&bytes) {
        Ok(_) => {}
        Err(e) => panic!("decode failed on valid input: {e:?}\nbytes={bytes:?}"),
    }

    // Re-encode by decoding and re-encoding every frame recursively
    let mut re_encoded = Vec::new();
    let consumed = reencode(&bytes, &mut re_encoded);

    assert_eq!(
        consumed,
        bytes.len(),
        "not all bytes consumed: consumed={consumed}, total={}",
        bytes.len()
    );
    assert_eq!(
        re_encoded, bytes,
        "roundtrip mismatch\noriginal:   {bytes:?}\nre-encoded: {re_encoded:?}"
    );
});
