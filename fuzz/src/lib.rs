use arbitrary::{Arbitrary, Unstructured};

// ---------------------------------------------------------------------------
// OwnedDouble: only whole numbers and infinities to avoid f64 precision issues.
// Fractional doubles are exercised by the `decode` fuzzer on arbitrary bytes.
// ---------------------------------------------------------------------------

#[derive(Debug, Arbitrary)]
pub enum OwnedDouble {
    PosInf,
    NegInf,
    Whole(i32), // i32 range: always exactly representable in f64; no fractional part
}

impl OwnedDouble {
    pub fn to_bytes(&self) -> Vec<u8> {
        match self {
            OwnedDouble::PosInf => b",inf\r\n".to_vec(),
            OwnedDouble::NegInf => b",-inf\r\n".to_vec(),
            OwnedDouble::Whole(n) => {
                let mut buf = ryu::Buffer::new();
                format!(",{}\r\n", buf.format_finite(*n as f64)).into_bytes()
            }
        }
    }
}

// ---------------------------------------------------------------------------
// BigNumber: decimal digit strings with optional leading '-'.
// The decoder stores BigNumber bytes verbatim, so we must produce valid decimals
// to ensure the re-encoded bytes match.
// ---------------------------------------------------------------------------

pub struct OwnedBigNumber(pub Vec<u8>);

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
// VecWriter: a Write impl that appends to a Vec<u8>.
// ---------------------------------------------------------------------------

pub struct VecWriter(pub Vec<u8>);

impl tiny_resp3::Write for VecWriter {
    type Error = core::convert::Infallible;
    fn write_all(&mut self, buf: &[u8]) -> Result<(), Self::Error> {
        self.0.extend_from_slice(buf);
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Frame utilities
// ---------------------------------------------------------------------------

use tiny_resp3::types::{Frame, Value};

/// Recursively calculates the total number of bytes consumed by a complete
/// RESP3 frame (including all children for aggregate types). Returns
/// `Ok(Some(n))` if the frame is complete, `Ok(None)` if incomplete.
pub fn full_consumed(buf: &[u8]) -> Result<Option<usize>, tiny_resp3::error::Resp3Error> {
    let (v, header_consumed) = match Value::decode(buf)? {
        Frame::Complete(v, n) => (v, n),
        Frame::Incomplete => return Ok(None),
    };

    let (tail, child_count): (&[u8], usize) = match &v {
        Value::Array { tail, len } => (tail, *len),
        Value::Set { tail, len } => (tail, *len),
        Value::Push { tail, len } => (tail, *len),
        Value::Map { tail, len } => (tail, len * 2),
        Value::Attribute { tail, len } => (tail, len * 2 + 1),
        _ => return Ok(Some(header_consumed)),
    };

    let mut children_buf = tail;
    let mut children_total = 0;
    for _ in 0..child_count {
        match full_consumed(children_buf)? {
            Some(n) => {
                children_buf = &children_buf[n..];
                children_total += n;
            }
            None => return Ok(None),
        }
    }
    Ok(Some(header_consumed + children_total))
}

/// Decode one frame from `buf`, re-encode it to `out`, and return
/// the total number of bytes consumed from `buf` (header + all children for
/// aggregates). This recursive design correctly advances past entire subtrees.
pub fn reencode(buf: &[u8], out: &mut Vec<u8>) -> usize {
    let (v, header_consumed) = Value::decode(buf)
        .expect("reencode: decode failed")
        .complete()
        .expect("reencode: expected Complete, got Incomplete");

    let mut w = VecWriter(std::mem::take(out));
    tiny_resp3::encode(&v, &mut w).unwrap();
    *out = w.0;

    let (tail, child_count): (&[u8], usize) = match &v {
        Value::Array { tail, len } => (tail, *len),
        Value::Set { tail, len } => (tail, *len),
        Value::Push { tail, len } => (tail, *len),
        Value::Map { tail, len } => (tail, len * 2),
        Value::Attribute { tail, len } => (tail, len * 2 + 1),
        _ => return header_consumed,
    };

    let mut children_buf: &[u8] = tail;
    let mut children_total = 0usize;
    for _ in 0..child_count {
        let child_consumed = reencode(children_buf, out);
        children_buf = &children_buf[child_consumed..];
        children_total += child_consumed;
    }
    header_consumed + children_total
}

use tiny_resp3::Tree;

/// Recursively convert a materialized Tree back into an OwnedValue.
pub fn tree_to_owned(tree: &Tree<'_, '_>) -> OwnedValue {
    match tree {
        Tree::Leaf(v) => match v {
            tiny_resp3::types::Value::SimpleString(s) => OwnedValue::SimpleString(s.to_vec()),
            tiny_resp3::types::Value::SimpleError(s) => OwnedValue::SimpleError(s.to_vec()),
            tiny_resp3::types::Value::Integer(n) => OwnedValue::Integer(*n),
            tiny_resp3::types::Value::BulkString(d) => OwnedValue::BulkString(d.to_vec()),
            tiny_resp3::types::Value::Null => OwnedValue::Null,
            tiny_resp3::types::Value::Boolean(b) => OwnedValue::Boolean(*b),
            tiny_resp3::types::Value::Double(d) => {
                if d.is_infinite() {
                    if d.is_sign_positive() {
                        OwnedValue::Double(crate::OwnedDouble::PosInf)
                    } else {
                        OwnedValue::Double(crate::OwnedDouble::NegInf)
                    }
                } else {
                    OwnedValue::Double(crate::OwnedDouble::Whole(*d as i32))
                }
            }
            tiny_resp3::types::Value::BigNumber(n) => {
                OwnedValue::BigNumber(crate::OwnedBigNumber(n.to_vec()))
            }
            tiny_resp3::types::Value::BulkError(d) => OwnedValue::BulkError(d.to_vec()),
            tiny_resp3::types::Value::VerbatimString { encoding, data } => {
                OwnedValue::VerbatimString {
                    encoding: **encoding,
                    data: data.to_vec(),
                }
            }
            tiny_resp3::types::Value::StreamedString => OwnedValue::StreamedString,
            tiny_resp3::types::Value::Chunk(d) => OwnedValue::Chunk(d.to_vec()),
            tiny_resp3::types::Value::EndOfStream => OwnedValue::EndOfStream,
            tiny_resp3::types::Value::StreamedArray => OwnedValue::StreamedArray,
            tiny_resp3::types::Value::StreamedMap => OwnedValue::StreamedMap,
            tiny_resp3::types::Value::StreamedSet => OwnedValue::StreamedSet,
            _ => unreachable!("Value::decode should not return other variants in this context"),
        },
        Tree::Array(children) => OwnedValue::Array(children.iter().map(tree_to_owned).collect()),
        Tree::Set(children) => OwnedValue::Set(children.iter().map(tree_to_owned).collect()),
        Tree::Push(children) => OwnedValue::Push(children.iter().map(tree_to_owned).collect()),
        Tree::Map(pairs) => OwnedValue::Map(
            pairs
                .iter()
                .map(|(k, v)| (tree_to_owned(k), tree_to_owned(v)))
                .collect(),
        ),
        Tree::Attribute { attribs, inner } => OwnedValue::Attribute {
            attribs: attribs
                .iter()
                .map(|(k, v)| (tree_to_owned(k), tree_to_owned(v)))
                .collect(),
            inner: Box::new(tree_to_owned(inner)),
        },
    }
}

// ---------------------------------------------------------------------------
// Helper: remove \r and \n from bytes (needed for SimpleString / SimpleError,
// which are terminated by the first CRLF in the stream).
// ---------------------------------------------------------------------------

pub fn clean_line_bytes(raw: Vec<u8>) -> Vec<u8> {
    raw.into_iter()
        .filter(|&b| b != b'\r' && b != b'\n')
        .collect()
}

// ---------------------------------------------------------------------------
// OwnedValue: owned mirror of Value<'a> for structured fuzzing.
// ---------------------------------------------------------------------------

pub const MAX_DEPTH: u8 = 4;
pub const MAX_CHILDREN: usize = 8;

#[derive(Debug)]
pub enum OwnedValue {
    SimpleString(Vec<u8>),
    SimpleError(Vec<u8>),
    Integer(i64),
    BulkString(Vec<u8>),
    Null,
    Boolean(bool),
    Double(OwnedDouble),
    BigNumber(OwnedBigNumber),
    BulkError(Vec<u8>),
    VerbatimString {
        encoding: [u8; 3],
        data: Vec<u8>,
    },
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
    Attribute {
        attribs: Vec<(OwnedValue, OwnedValue)>,
        inner: Box<OwnedValue>,
    },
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
    pub fn make(u: &mut Unstructured<'_>, depth: u8) -> arbitrary::Result<Self> {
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
            21 => Ok(Self::Attribute {
                attribs: make_pairs(u, depth)?,
                inner: Box::new(Self::make(u, depth + 1)?),
            }),
            _ => unreachable!(),
        }
    }

    pub fn encode_into(&self, out: &mut Vec<u8>) {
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
                if !d.is_empty() {
                    out.extend_from_slice(d);
                    out.extend_from_slice(b"\r\n");
                }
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
            Self::Attribute { attribs, inner } => {
                out.extend_from_slice(format!("|{}\r\n", attribs.len()).as_bytes());
                for (k, v) in attribs {
                    k.encode_into(out);
                    v.encode_into(out);
                }
                inner.encode_into(out);
            }
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode_into(&mut out);
        out
    }
}
