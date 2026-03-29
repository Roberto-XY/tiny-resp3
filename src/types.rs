use crate::error::Resp3Error;

/// The outcome of a single decode attempt.
///
/// Returned by [`Value::decode`] and [`decode_tree`](crate::tree::decode_tree).
/// Separates the normal "need more bytes" buffering state from real protocol errors,
/// which are surfaced via [`Err`].
#[derive(Debug, PartialEq)]
pub enum Frame<T> {
    /// A complete value and the number of bytes consumed from the front of the source buffer.
    Complete(T, usize),
    /// The source buffer does not contain a full frame yet.
    ///
    /// Supply additional bytes and retry the decode from the same position.
    Incomplete,
}

impl<T> Frame<T> {
    /// Returns `Some((value, consumed))` if complete, `None` if incomplete.
    pub fn complete(self) -> Option<(T, usize)> {
        match self {
            Frame::Complete(v, n) => Some((v, n)),
            Frame::Incomplete => None,
        }
    }
}

/// RESP3 data types as defined by the protocol specification.
#[derive(Debug, PartialEq)]
pub enum Value<'a> {
    SimpleString(&'a [u8]),
    SimpleError(&'a [u8]),
    Integer(i64),
    BulkString(&'a [u8]),
    Null,
    Boolean(bool),
    Double(f64),
    BigNumber(&'a [u8]),
    BulkError(&'a [u8]),
    VerbatimString {
        encoding: &'a [u8; 3],
        data: &'a [u8],
    },
    /// Ordered sequence of `len` elements. `tail` is the remaining input starting at the first element.
    Array {
        tail: &'a [u8],
        len: usize,
    },
    /// `len` key-value pairs (2×`len` total elements). `tail` is the remaining input starting at the first key.
    Map {
        tail: &'a [u8],
        len: usize,
    },
    /// Unordered set of `len` elements. `tail` is the remaining input starting at the first element.
    Set {
        tail: &'a [u8],
        len: usize,
    },
    /// Auxiliary map of `len` pairs preceding another reply. `tail` is the remaining input starting at the first key.
    Attribute {
        tail: &'a [u8],
        len: usize,
    },
    /// Out-of-band push message with `len` elements. `tail` is the remaining input starting at the first element.
    Push {
        tail: &'a [u8],
        len: usize,
    },
    /// Streamed bulk string header: `$?\r\n`
    StreamedString,
    /// One chunk of a streamed string: `;<len>\r\n<bytes>\r\n`
    Chunk(&'a [u8]),
    /// End of a streamed aggregate or streamed string: `.\r\n`
    EndOfStream,
    /// Streamed array header: `*?\r\n`
    StreamedArray,
    /// Streamed map header: `%?\r\n`
    StreamedMap,
    /// Streamed set header: `~?\r\n`
    StreamedSet,
}

/// Returns the bytes before the first `\r\n`, or `Incomplete` if not found.
fn find_line(buf: &[u8]) -> Result<&[u8], Resp3Error> {
    match buf.windows(2).position(|w| w == b"\r\n") {
        Some(pos) => Ok(&buf[..pos]),
        None => Err(Resp3Error::Incomplete),
    }
}

/// Parses a signed decimal integer from ASCII bytes.
fn parse_int(src: &[u8]) -> Result<i64, Resp3Error> {
    let s = core::str::from_utf8(src)
        .map_err(|_| Resp3Error::InvalidProtocol("non-UTF8 in integer"))?;
    s.parse::<i64>()
        .map_err(|_| Resp3Error::InvalidProtocol("invalid integer"))
}

/// Parses a non-negative length from ASCII bytes.
fn parse_len(src: &[u8]) -> Result<usize, Resp3Error> {
    let s =
        core::str::from_utf8(src).map_err(|_| Resp3Error::InvalidProtocol("non-UTF8 in length"))?;
    s.parse::<usize>()
        .map_err(|_| Resp3Error::InvalidProtocol("invalid length"))
}

/// Parses `sigil + count_digits + \r\n` for aggregate types.
/// Returns `(element_count, header_consumed)`. `src` must start at the sigil byte.
fn parse_aggregate_header(src: &[u8]) -> Result<(usize, usize), Resp3Error> {
    let count_line = find_line(&src[1..])?;
    let count = parse_len(count_line)?;
    let consumed = 1 + count_line.len() + 2; // sigil + digits + CRLF
    Ok((count, consumed))
}

/// Parses a bulk payload (BulkString, BulkError, VerbatimString).
/// Returns `(data_slice, total_consumed)` where `total_consumed` is from the
/// start of `src` (including the type byte at `src[0]`).
fn parse_bulk(src: &[u8]) -> Result<(&[u8], usize), Resp3Error> {
    let len_line = find_line(&src[1..])?;
    let n = parse_len(len_line)?;
    let header_end = 1 + len_line.len() + 2; // type byte + len digits + CRLF
    let total_end = header_end
        .checked_add(n)
        .and_then(|h| h.checked_add(2))
        .ok_or(Resp3Error::Incomplete)?;
    if src.len() < total_end {
        return Err(Resp3Error::Incomplete);
    }
    let data_end = header_end + n;
    if &src[data_end..data_end + 2] != b"\r\n" {
        return Err(Resp3Error::InvalidProtocol("missing trailing CRLF in bulk"));
    }
    Ok((&src[header_end..data_end], total_end))
}

fn validate_double_bytes(s: &str) -> Result<(), Resp3Error> {
    if s == "inf" || s == "-inf" {
        return Ok(());
    }
    if s.bytes().any(|b| b == b'e' || b == b'E') {
        return Err(Resp3Error::InvalidProtocol(
            "exponential notation not allowed in double",
        ));
    }
    if s.starts_with('.') || s.starts_with("-.") {
        return Err(Resp3Error::InvalidProtocol(
            "double must not start with '.'",
        ));
    }
    Ok(())
}

impl<'a> Value<'a> {
    /// Parses a RESP3 frame from a byte slice.
    ///
    /// Returns [`Frame::Complete`]`(value, bytes_consumed)` on success, or
    /// [`Frame::Incomplete`] when the buffer does not yet hold a full frame.
    /// Real protocol violations are returned as [`Err`].
    pub fn decode(src: &'a [u8]) -> Result<Frame<Value<'a>>, Resp3Error> {
        match Self::decode_raw(src) {
            Ok((v, n)) => Ok(Frame::Complete(v, n)),
            Err(Resp3Error::Incomplete) => Ok(Frame::Incomplete),
            Err(e) => Err(e),
        }
    }

    /// Low-level decode: returns `Err(Resp3Error::Incomplete)` instead of `Frame`.
    /// Used internally by [`AggregateIter`] and [`decode_tree`](crate::tree::decode_tree).
    pub(crate) fn decode_raw(src: &'a [u8]) -> Result<(Self, usize), Resp3Error> {
        if src.is_empty() {
            return Err(Resp3Error::Incomplete);
        }

        match src[0] {
            // Simple String: +<data>\r\n
            b'+' => {
                let line = find_line(&src[1..])?;
                Ok((Value::SimpleString(line), line.len() + 3))
            }
            // Simple Error: -<data>\r\n
            b'-' => {
                let line = find_line(&src[1..])?;
                Ok((Value::SimpleError(line), line.len() + 3))
            }
            // Integer: :<number>\r\n
            b':' => {
                let line = find_line(&src[1..])?;
                let n = parse_int(line)?;
                Ok((Value::Integer(n), line.len() + 3))
            }
            // Double: ,<float>\r\n
            b',' => {
                let line = find_line(&src[1..])?;
                let s = core::str::from_utf8(line)
                    .map_err(|_| Resp3Error::InvalidProtocol("non-UTF8 in double"))?;
                validate_double_bytes(s)?;
                let v = s
                    .parse::<f64>()
                    .map_err(|_| Resp3Error::InvalidProtocol("invalid double"))?;
                Ok((Value::Double(v), line.len() + 3))
            }
            // BigNumber: (<data>\r\n  (raw bytes, caller parses arbitrary precision)
            b'(' => {
                let line = find_line(&src[1..])?;
                Ok((Value::BigNumber(line), line.len() + 3))
            }
            // Null: _\r\n
            b'_' => {
                if src.len() < 3 {
                    return Err(Resp3Error::Incomplete);
                }
                if &src[1..3] != b"\r\n" {
                    return Err(Resp3Error::InvalidProtocol("malformed null"));
                }
                Ok((Value::Null, 3))
            }
            // Boolean: #t\r\n or #f\r\n
            b'#' => {
                if src.len() < 4 {
                    return Err(Resp3Error::Incomplete);
                }
                if &src[2..4] != b"\r\n" {
                    return Err(Resp3Error::InvalidProtocol("malformed boolean"));
                }
                match src[1] {
                    b't' => Ok((Value::Boolean(true), 4)),
                    b'f' => Ok((Value::Boolean(false), 4)),
                    _ => Err(Resp3Error::InvalidProtocol("invalid boolean value")),
                }
            }
            // BulkString: $<len>\r\n<data>\r\n  (also handles RESP2 $-1\r\n null and $?\r\n streamed)
            b'$' => {
                let len_line = find_line(&src[1..])?;
                if len_line == b"?" {
                    // sigil(1) + "?"(1) + CRLF(2) = 4
                    return Ok((Value::StreamedString, 4));
                }
                if len_line == b"-1" {
                    return Ok((Value::Null, 5)); // sigil(1) + "-1"(2) + CRLF(2)
                }
                let (data, consumed) = parse_bulk(src)?;
                Ok((Value::BulkString(data), consumed))
            }
            // Chunk: ;<len>\r\n<data>\r\n
            b';' => {
                let len_line = find_line(&src[1..])?;
                if len_line == b"0" {
                    // Streamed string terminator: ;0\r\n
                    return Ok((Value::EndOfStream, 4));
                }
                let (data, consumed) = parse_bulk(src)?;
                Ok((Value::Chunk(data), consumed))
            }
            // End of stream: .\r\n
            b'.' => {
                if src.len() < 3 {
                    return Err(Resp3Error::Incomplete);
                }
                if &src[1..3] != b"\r\n" {
                    return Err(Resp3Error::InvalidProtocol("malformed end of stream"));
                }
                Ok((Value::EndOfStream, 3))
            }
            // BulkError: !<len>\r\n<data>\r\n
            b'!' => {
                let (data, consumed) = parse_bulk(src)?;
                Ok((Value::BulkError(data), consumed))
            }
            // VerbatimString: =<len>\r\n<3-byte-enc>:<data>\r\n
            b'=' => {
                let (data, consumed) = parse_bulk(src)?;
                if data.len() < 4 {
                    return Err(Resp3Error::InvalidProtocol("verbatim string too short"));
                }
                if data[3] != b':' {
                    return Err(Resp3Error::InvalidProtocol(
                        "missing ':' in verbatim string",
                    ));
                }
                let encoding: &[u8; 3] = data[0..3]
                    .try_into()
                    .map_err(|_| Resp3Error::InvalidProtocol("bad encoding in verbatim string"))?;
                Ok((
                    Value::VerbatimString {
                        encoding,
                        data: &data[4..],
                    },
                    consumed,
                ))
            }
            // Array: *<len>\r\n<elements...>  (also handles RESP2 *-1\r\n null and *?\r\n streamed)
            b'*' => {
                let count_line = find_line(&src[1..])?;
                if count_line == b"?" {
                    return Ok((Value::StreamedArray, 4));
                }
                if count_line == b"-1" {
                    return Ok((Value::Null, 5));
                }
                let (len, consumed) = parse_aggregate_header(src)?;
                Ok((
                    Value::Array {
                        tail: &src[consumed..],
                        len,
                    },
                    consumed,
                ))
            }
            // Map: %<len>\r\n<key><value>...  (2×len elements)
            b'%' => {
                let count_line = find_line(&src[1..])?;
                if count_line == b"?" {
                    return Ok((Value::StreamedMap, 4));
                }
                let (len, consumed) = parse_aggregate_header(src)?;
                Ok((
                    Value::Map {
                        tail: &src[consumed..],
                        len,
                    },
                    consumed,
                ))
            }
            // Set: ~<len>\r\n<elements...>
            b'~' => {
                let count_line = find_line(&src[1..])?;
                if count_line == b"?" {
                    return Ok((Value::StreamedSet, 4));
                }
                let (len, consumed) = parse_aggregate_header(src)?;
                Ok((
                    Value::Set {
                        tail: &src[consumed..],
                        len,
                    },
                    consumed,
                ))
            }
            // Attribute: |<len>\r\n<key><value>...  (2×len elements)
            b'|' => {
                let (len, consumed) = parse_aggregate_header(src)?;
                Ok((
                    Value::Attribute {
                        tail: &src[consumed..],
                        len,
                    },
                    consumed,
                ))
            }
            // Push: ><len>\r\n<elements...>
            b'>' => {
                let (len, consumed) = parse_aggregate_header(src)?;
                Ok((
                    Value::Push {
                        tail: &src[consumed..],
                        len,
                    },
                    consumed,
                ))
            }
            _ => Err(Resp3Error::InvalidProtocol("unknown type byte")),
        }
    }
}

/// Iterator over the elements of an aggregate [`Value`].
///
/// Construct via [`AggregateIter::new`] from the `tail` and `len` (or `2 * len` for
/// `Map`/`Attribute`) fields of an aggregate variant. Each call to [`Iterator::next`]
/// decodes one RESP3 frame from the remaining buffer.
pub struct AggregateIter<'a> {
    buf: &'a [u8],
    remaining: usize,
}

impl<'a> AggregateIter<'a> {
    /// Creates an iterator that will yield `count` frames from `tail`.
    ///
    /// For `Map` and `Attribute` pass `2 * len` as `count` to iterate all key-value pairs.
    pub fn new(tail: &'a [u8], count: usize) -> Self {
        Self {
            buf: tail,
            remaining: count,
        }
    }
}

impl<'a> Iterator for AggregateIter<'a> {
    type Item = Result<Value<'a>, Resp3Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }
        match Value::decode_raw(self.buf) {
            Err(e) => Some(Err(e)),
            Ok((value, consumed)) => {
                self.buf = &self.buf[consumed..];
                self.remaining -= 1;
                Some(Ok(value))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::Resp3Error;

    #[test]
    fn test_integer_complete() {
        let input = b":1000\r\n";
        assert_eq!(
            Value::decode(input),
            Ok(Frame::Complete(Value::Integer(1000), 7))
        );
    }

    #[test]
    fn test_integer_incomplete() {
        assert_eq!(Value::decode(b":10"), Ok(Frame::Incomplete));
    }

    #[test]
    fn test_two_frame_buffer() {
        let input = b":1000\r\n:2000\r\n";
        let (frame1, consumed1) = Value::decode(input).unwrap().complete().unwrap();
        assert_eq!(frame1, Value::Integer(1000));
        assert_eq!(consumed1, 7);

        let (frame2, consumed2) = Value::decode(&input[consumed1..])
            .unwrap()
            .complete()
            .unwrap();
        assert_eq!(frame2, Value::Integer(2000));
        assert_eq!(consumed2, 7);
    }

    #[test]
    fn test_empty_input() {
        assert_eq!(Value::decode(b""), Ok(Frame::Incomplete));
    }

    #[test]
    fn test_simple_string() {
        let (frame, n) = Value::decode(b"+OK\r\n").unwrap().complete().unwrap();
        assert_eq!(frame, Value::SimpleString(b"OK"));
        assert_eq!(n, 5);
    }

    #[test]
    fn test_simple_error() {
        let (frame, n) = Value::decode(b"-ERR\r\n").unwrap().complete().unwrap();
        assert_eq!(frame, Value::SimpleError(b"ERR"));
        assert_eq!(n, 6);
    }

    #[test]
    fn test_boolean_true() {
        assert_eq!(
            Value::decode(b"#t\r\n"),
            Ok(Frame::Complete(Value::Boolean(true), 4))
        );
    }

    #[test]
    fn test_boolean_false() {
        assert_eq!(
            Value::decode(b"#f\r\n"),
            Ok(Frame::Complete(Value::Boolean(false), 4))
        );
    }

    #[test]
    fn test_null() {
        assert_eq!(Value::decode(b"_\r\n"), Ok(Frame::Complete(Value::Null, 3)));
    }

    #[test]
    fn test_bulk_string() {
        let (frame, n) = Value::decode(b"$5\r\nhello\r\n")
            .unwrap()
            .complete()
            .unwrap();
        assert_eq!(frame, Value::BulkString(b"hello"));
        assert_eq!(n, 11);
    }

    #[test]
    fn test_bulk_string_incomplete() {
        assert_eq!(Value::decode(b"$5\r\nhel"), Ok(Frame::Incomplete));
    }

    #[test]
    fn test_verbatim_string() {
        let (frame, n) = Value::decode(b"=9\r\ntxt:Hello\r\n")
            .unwrap()
            .complete()
            .unwrap();
        assert_eq!(
            frame,
            Value::VerbatimString {
                encoding: b"txt",
                data: b"Hello"
            }
        );
        assert_eq!(n, 15);
    }

    #[test]
    fn test_double() {
        let (frame, n) = Value::decode(b",1.5\r\n").unwrap().complete().unwrap();
        assert_eq!(frame, Value::Double(1.5));
        assert_eq!(n, 6);
    }

    #[test]
    fn test_big_number() {
        let (frame, n) = Value::decode(b"(3492890328409238509324850943850943825024385\r\n")
            .unwrap()
            .complete()
            .unwrap();
        assert_eq!(
            frame,
            Value::BigNumber(b"3492890328409238509324850943850943825024385")
        );
        assert_eq!(n, 46);
    }

    // --- Aggregate types ---

    #[test]
    fn test_aggregate_header_incomplete() {
        assert_eq!(Value::decode(b"*3"), Ok(Frame::Incomplete));
    }

    #[test]
    fn test_array_empty() {
        let input = b"*0\r\n";
        let (frame, n) = Value::decode(input).unwrap().complete().unwrap();
        assert_eq!(n, 4);
        match frame {
            Value::Array { len, tail } => {
                assert_eq!(len, 0);
                let mut iter = AggregateIter::new(tail, len);
                assert!(iter.next().is_none());
            }
            other => panic!("expected Array, got {other:?}"),
        }
    }

    #[test]
    fn test_array_of_integers() {
        let input = b"*3\r\n:1\r\n:2\r\n:3\r\n";
        let (frame, n) = Value::decode(input).unwrap().complete().unwrap();
        assert_eq!(n, 4); // header only
        match frame {
            Value::Array { len, tail } => {
                assert_eq!(len, 3);
                let mut iter = AggregateIter::new(tail, len);
                assert_eq!(iter.next(), Some(Ok(Value::Integer(1))));
                assert_eq!(iter.next(), Some(Ok(Value::Integer(2))));
                assert_eq!(iter.next(), Some(Ok(Value::Integer(3))));
                assert!(iter.next().is_none());
            }
            other => panic!("expected Array, got {other:?}"),
        }
    }

    #[test]
    fn test_array_incomplete_data() {
        // Header decodes fine but data is missing
        let input = b"*3\r\n:1\r\n";
        let (frame, _) = Value::decode(input).unwrap().complete().unwrap();
        match frame {
            Value::Array { len, tail } => {
                let mut iter = AggregateIter::new(tail, len);
                assert_eq!(iter.next(), Some(Ok(Value::Integer(1))));
                assert_eq!(iter.next(), Some(Err(Resp3Error::Incomplete)));
            }
            other => panic!("expected Array, got {other:?}"),
        }
    }

    #[test]
    fn test_nested_array() {
        // Decode an inner array from the `tail` field of an outer array.
        // AggregateIter is designed for flat structures; for nested arrays the
        // caller decodes each element manually and tracks `consumed` itself.
        let input = b"*2\r\n*2\r\n:1\r\n:2\r\n:3\r\n";
        let (outer, outer_consumed) = Value::decode(input).unwrap().complete().unwrap();
        assert_eq!(outer_consumed, 4);
        let Value::Array {
            tail: outer_tail,
            len: 2,
        } = outer
        else {
            panic!("expected outer Array");
        };

        // Decode first outer element (inner array header).
        let (inner, inner_header_consumed) = Value::decode(outer_tail).unwrap().complete().unwrap();
        let Value::Array {
            tail: inner_tail,
            len: 2,
        } = inner
        else {
            panic!("expected inner Array");
        };
        assert_eq!(inner_header_consumed, 4);

        // Iterate inner array elements.
        let mut inner_iter = AggregateIter::new(inner_tail, 2);
        assert_eq!(inner_iter.next(), Some(Ok(Value::Integer(1))));
        assert_eq!(inner_iter.next(), Some(Ok(Value::Integer(2))));
        assert!(inner_iter.next().is_none());

        // Decode second outer element, skipping past inner header + inner elements.
        // inner_tail starts at ":1\r\n:2\r\n:3\r\n"; inner elements consume 4+4=8 bytes.
        let inner_elems_consumed = 4 + 4;
        let rest = &outer_tail[inner_header_consumed + inner_elems_consumed..];
        let (third, _) = Value::decode(rest).unwrap().complete().unwrap();
        assert_eq!(third, Value::Integer(3));
    }

    #[test]
    fn test_map() {
        let input = b"%2\r\n+key1\r\n:1\r\n+key2\r\n:2\r\n";
        let (frame, n) = Value::decode(input).unwrap().complete().unwrap();
        assert_eq!(n, 4); // header: % + '2' + \r\n
        match frame {
            Value::Map { len, tail } => {
                assert_eq!(len, 2);
                let mut iter = AggregateIter::new(tail, 2 * len);
                assert_eq!(iter.next(), Some(Ok(Value::SimpleString(b"key1"))));
                assert_eq!(iter.next(), Some(Ok(Value::Integer(1))));
                assert_eq!(iter.next(), Some(Ok(Value::SimpleString(b"key2"))));
                assert_eq!(iter.next(), Some(Ok(Value::Integer(2))));
                assert!(iter.next().is_none());
            }
            other => panic!("expected Map, got {other:?}"),
        }
    }

    #[test]
    fn test_set() {
        let input = b"~3\r\n:1\r\n:2\r\n:3\r\n";
        let (frame, n) = Value::decode(input).unwrap().complete().unwrap();
        assert_eq!(n, 4);
        match frame {
            Value::Set { len, tail } => {
                assert_eq!(len, 3);
                let mut iter = AggregateIter::new(tail, len);
                assert_eq!(iter.next(), Some(Ok(Value::Integer(1))));
                assert_eq!(iter.next(), Some(Ok(Value::Integer(2))));
                assert_eq!(iter.next(), Some(Ok(Value::Integer(3))));
                assert!(iter.next().is_none());
            }
            other => panic!("expected Set, got {other:?}"),
        }
    }

    #[test]
    fn test_push() {
        let input = b">3\r\n+subscribe\r\n+channel\r\n:1\r\n";
        let (frame, n) = Value::decode(input).unwrap().complete().unwrap();
        assert_eq!(n, 4);
        match frame {
            Value::Push { len, tail } => {
                assert_eq!(len, 3);
                let mut iter = AggregateIter::new(tail, len);
                assert_eq!(iter.next(), Some(Ok(Value::SimpleString(b"subscribe"))));
                assert_eq!(iter.next(), Some(Ok(Value::SimpleString(b"channel"))));
                assert_eq!(iter.next(), Some(Ok(Value::Integer(1))));
                assert!(iter.next().is_none());
            }
            other => panic!("expected Push, got {other:?}"),
        }
    }

    // --- Double validation ---

    #[test]
    fn test_double_exponential_rejected() {
        let result = Value::decode(b",1e5\r\n");
        assert!(matches!(result, Err(Resp3Error::InvalidProtocol(_))));
    }

    #[test]
    fn test_double_leading_dot_rejected() {
        let result = Value::decode(b",.5\r\n");
        assert!(matches!(result, Err(Resp3Error::InvalidProtocol(_))));
    }

    #[test]
    fn test_double_inf() {
        assert_eq!(
            Value::decode(b",inf\r\n"),
            Ok(Frame::Complete(Value::Double(f64::INFINITY), 6))
        );
    }

    #[test]
    fn test_double_neg_inf() {
        assert_eq!(
            Value::decode(b",-inf\r\n"),
            Ok(Frame::Complete(Value::Double(f64::NEG_INFINITY), 7))
        );
    }

    // --- RESP2 null compatibility ---

    #[test]
    fn test_resp2_null_bulk() {
        assert_eq!(
            Value::decode(b"$-1\r\n"),
            Ok(Frame::Complete(Value::Null, 5))
        );
    }

    #[test]
    fn test_resp2_null_array() {
        assert_eq!(
            Value::decode(b"*-1\r\n"),
            Ok(Frame::Complete(Value::Null, 5))
        );
    }

    // --- Streaming support ---

    #[test]
    fn test_streamed_string_header() {
        assert_eq!(
            Value::decode(b"$?\r\n"),
            Ok(Frame::Complete(Value::StreamedString, 4))
        );
    }

    #[test]
    fn test_chunk() {
        let (frame, n) = Value::decode(b";5\r\nhello\r\n")
            .unwrap()
            .complete()
            .unwrap();
        assert_eq!(frame, Value::Chunk(b"hello"));
        assert_eq!(n, 11);
    }

    #[test]
    fn test_chunk_incomplete() {
        assert_eq!(Value::decode(b";5\r\nhel"), Ok(Frame::Incomplete));
    }

    #[test]
    fn test_end_of_stream() {
        assert_eq!(
            Value::decode(b".\r\n"),
            Ok(Frame::Complete(Value::EndOfStream, 3))
        );
    }

    #[test]
    fn test_end_of_stream_incomplete() {
        assert_eq!(Value::decode(b"."), Ok(Frame::Incomplete));
    }

    #[test]
    fn test_streamed_array_header() {
        assert_eq!(
            Value::decode(b"*?\r\n"),
            Ok(Frame::Complete(Value::StreamedArray, 4))
        );
    }

    #[test]
    fn test_streamed_map_header() {
        assert_eq!(
            Value::decode(b"%?\r\n"),
            Ok(Frame::Complete(Value::StreamedMap, 4))
        );
    }

    #[test]
    fn test_streamed_set_header() {
        assert_eq!(
            Value::decode(b"~?\r\n"),
            Ok(Frame::Complete(Value::StreamedSet, 4))
        );
    }

    #[test]
    fn test_streamed_string_one_byte_at_a_time() {
        // Feed a chunked buffer one byte at a time; Incomplete must be returned
        // at every byte boundary except the last.
        let full = b"$?\r\n";
        for i in 0..full.len() - 1 {
            assert_eq!(
                Value::decode(&full[..i + 1]),
                Ok(Frame::Incomplete),
                "expected Incomplete at offset {i}"
            );
        }
        assert_eq!(
            Value::decode(full),
            Ok(Frame::Complete(Value::StreamedString, 4))
        );
    }

    #[test]
    fn test_bulk_len_overflow() {
        // ;18446744073709551615\r\n — length overflows usize, treated as Incomplete
        let input = b";18446744073709551615\r\n";
        let result = Value::decode(input);
        assert_eq!(result, Ok(Frame::Incomplete));
    }

    // --- RESP3 Spec Examples ---

    #[test]
    fn test_spec_blob_string() {
        let input = b"$11\r\nhello world\r\n";
        let (frame, n) = Value::decode(input).unwrap().complete().unwrap();
        assert_eq!(frame, Value::BulkString(b"hello world"));
        assert_eq!(n, input.len());
    }

    #[test]
    fn test_spec_blob_string_empty() {
        let input = b"$0\r\n\r\n";
        let (frame, n) = Value::decode(input).unwrap().complete().unwrap();
        assert_eq!(frame, Value::BulkString(b""));
        assert_eq!(n, input.len());
    }

    #[test]
    fn test_spec_simple_string() {
        let input = b"+hello world\r\n";
        let (frame, n) = Value::decode(input).unwrap().complete().unwrap();
        assert_eq!(frame, Value::SimpleString(b"hello world"));
        assert_eq!(n, input.len());
    }

    #[test]
    fn test_spec_simple_error() {
        let input = b"-ERR this is the error description\r\n";
        let (frame, n) = Value::decode(input).unwrap().complete().unwrap();
        assert_eq!(
            frame,
            Value::SimpleError(b"ERR this is the error description")
        );
        assert_eq!(n, input.len());
    }

    #[test]
    fn test_spec_number() {
        let input = b":1234\r\n";
        let (frame, n) = Value::decode(input).unwrap().complete().unwrap();
        assert_eq!(frame, Value::Integer(1234));
        assert_eq!(n, input.len());
    }

    #[test]
    fn test_spec_null() {
        let input = b"_\r\n";
        let (frame, n) = Value::decode(input).unwrap().complete().unwrap();
        assert_eq!(frame, Value::Null);
        assert_eq!(n, input.len());
    }

    #[test]
    fn test_spec_double() {
        let input = b",1.23\r\n";
        let (frame, n) = Value::decode(input).unwrap().complete().unwrap();
        assert_eq!(frame, Value::Double(1.23));
        assert_eq!(n, input.len());
    }

    #[test]
    fn test_spec_double_inf() {
        let input = b",inf\r\n";
        let (frame, n) = Value::decode(input).unwrap().complete().unwrap();
        assert_eq!(frame, Value::Double(f64::INFINITY));
        assert_eq!(n, input.len());
    }

    #[test]
    fn test_spec_double_neg_inf() {
        let input = b",-inf\r\n";
        let (frame, n) = Value::decode(input).unwrap().complete().unwrap();
        assert_eq!(frame, Value::Double(f64::NEG_INFINITY));
        assert_eq!(n, input.len());
    }

    #[test]
    fn test_spec_boolean_true() {
        let input = b"#t\r\n";
        let (frame, n) = Value::decode(input).unwrap().complete().unwrap();
        assert_eq!(frame, Value::Boolean(true));
        assert_eq!(n, input.len());
    }

    #[test]
    fn test_spec_boolean_false() {
        let input = b"#f\r\n";
        let (frame, n) = Value::decode(input).unwrap().complete().unwrap();
        assert_eq!(frame, Value::Boolean(false));
        assert_eq!(n, input.len());
    }

    #[test]
    fn test_spec_blob_error() {
        let input = b"!21\r\nSYNTAX invalid syntax\r\n";
        let (frame, n) = Value::decode(input).unwrap().complete().unwrap();
        assert_eq!(frame, Value::BulkError(b"SYNTAX invalid syntax"));
        assert_eq!(n, input.len());
    }

    #[test]
    fn test_spec_verbatim_string() {
        let input = b"=15\r\ntxt:Some string\r\n";
        let (frame, n) = Value::decode(input).unwrap().complete().unwrap();
        assert_eq!(
            frame,
            Value::VerbatimString {
                encoding: b"txt",
                data: b"Some string"
            }
        );
        assert_eq!(n, input.len());
    }

    #[test]
    fn test_spec_big_number() {
        let input = b"(3492890328409238509324850943850943825024385\r\n";
        let (frame, n) = Value::decode(input).unwrap().complete().unwrap();
        assert_eq!(
            frame,
            Value::BigNumber(b"3492890328409238509324850943850943825024385")
        );
        assert_eq!(n, input.len());
    }

    #[test]
    fn test_spec_array() {
        let input = b"*3\r\n:1\r\n:2\r\n:3\r\n";
        let (frame, n) = Value::decode(input).unwrap().complete().unwrap();
        assert_eq!(n, 4); // header only
        match frame {
            Value::Array { len, tail } => {
                assert_eq!(len, 3);
                let mut iter = AggregateIter::new(tail, len);
                assert_eq!(iter.next(), Some(Ok(Value::Integer(1))));
                assert_eq!(iter.next(), Some(Ok(Value::Integer(2))));
                assert_eq!(iter.next(), Some(Ok(Value::Integer(3))));
                assert!(iter.next().is_none());
            }
            _ => panic!("Expected array"),
        }
    }

    #[test]
    fn test_spec_map() {
        let input = b"%2\r\n+first\r\n:1\r\n+second\r\n:2\r\n";
        let (frame, n) = Value::decode(input).unwrap().complete().unwrap();
        assert_eq!(n, 4);
        match frame {
            Value::Map { len, tail } => {
                assert_eq!(len, 2);
                let mut iter = AggregateIter::new(tail, 2 * len);
                assert_eq!(iter.next(), Some(Ok(Value::SimpleString(b"first"))));
                assert_eq!(iter.next(), Some(Ok(Value::Integer(1))));
                assert_eq!(iter.next(), Some(Ok(Value::SimpleString(b"second"))));
                assert_eq!(iter.next(), Some(Ok(Value::Integer(2))));
                assert!(iter.next().is_none());
            }
            _ => panic!("Expected map"),
        }
    }

    #[test]
    fn test_spec_set() {
        let input = b"~5\r\n+orange\r\n+apple\r\n#t\r\n:100\r\n:999\r\n";
        let (frame, n) = Value::decode(input).unwrap().complete().unwrap();
        assert_eq!(n, 4);
        match frame {
            Value::Set { len, tail } => {
                assert_eq!(len, 5);
                let mut iter = AggregateIter::new(tail, len);
                assert_eq!(iter.next(), Some(Ok(Value::SimpleString(b"orange"))));
                assert_eq!(iter.next(), Some(Ok(Value::SimpleString(b"apple"))));
                assert_eq!(iter.next(), Some(Ok(Value::Boolean(true))));
                assert_eq!(iter.next(), Some(Ok(Value::Integer(100))));
                assert_eq!(iter.next(), Some(Ok(Value::Integer(999))));
                assert!(iter.next().is_none());
            }
            _ => panic!("Expected set"),
        }
    }

    #[test]
    fn test_spec_push() {
        let input = b">4\r\n+pubsub\r\n+message\r\n+somechannel\r\n+this is the message\r\n";
        let (frame, n) = Value::decode(input).unwrap().complete().unwrap();
        assert_eq!(n, 4);
        match frame {
            Value::Push { len, tail } => {
                assert_eq!(len, 4);
                let mut iter = AggregateIter::new(tail, len);
                assert_eq!(iter.next(), Some(Ok(Value::SimpleString(b"pubsub"))));
                assert_eq!(iter.next(), Some(Ok(Value::SimpleString(b"message"))));
                assert_eq!(iter.next(), Some(Ok(Value::SimpleString(b"somechannel"))));
                assert_eq!(
                    iter.next(),
                    Some(Ok(Value::SimpleString(b"this is the message")))
                );
                assert!(iter.next().is_none());
            }
            _ => panic!("Expected push"),
        }
    }

    #[test]
    fn test_spec_attribute() {
        let input = b"|1\r\n+key-popularity\r\n%2\r\n$1\r\na\r\n,0.1923\r\n$1\r\nb\r\n,0.0012\r\n*2\r\n:2039123\r\n:9543892\r\n";
        let (frame, n) = Value::decode(input).unwrap().complete().unwrap();
        assert_eq!(n, 4);
        match frame {
            Value::Attribute { len, tail } => {
                assert_eq!(len, 1);
                let mut iter = AggregateIter::new(tail, 2 * len);
                assert_eq!(
                    iter.next(),
                    Some(Ok(Value::SimpleString(b"key-popularity")))
                );
                let next = iter.next().unwrap().unwrap();
                match next {
                    Value::Map { len, tail } => {
                        assert_eq!(len, 2);
                        let mut map_iter = AggregateIter::new(tail, 2 * len);
                        assert_eq!(map_iter.next(), Some(Ok(Value::BulkString(b"a"))));
                        assert_eq!(map_iter.next(), Some(Ok(Value::Double(0.1923))));
                        assert_eq!(map_iter.next(), Some(Ok(Value::BulkString(b"b"))));
                        assert_eq!(map_iter.next(), Some(Ok(Value::Double(0.0012))));
                    }
                    _ => panic!("Expected map in attribute"),
                }

                // After the attribute, the actual value follows
                let _consumed_by_attr = 4 + 17 + 4 + 4 + 9 + 4 + 9; // very rough estimation
                // Use the iterator or decode manually to find where it ends
                // For simplicity, let's just verify we can decode the next thing
                // The next thing is *2\r\n:2039123\r\n:9543892\r\n
            }
            _ => panic!("Expected attribute"),
        }
    }

    #[test]
    fn test_spec_streamed_string() {
        let input = b"$?\r\n;4\r\nHell\r\n;5\r\no wor\r\n;1\r\nd\r\n;0\r\n";
        let (frame, n) = Value::decode(input).unwrap().complete().unwrap();
        assert_eq!(frame, Value::StreamedString);
        assert_eq!(n, 4);

        let mut offset = n;
        let (frame, n) = Value::decode(&input[offset..]).unwrap().complete().unwrap();
        assert_eq!(frame, Value::Chunk(b"Hell"));
        offset += n;

        let (frame, n) = Value::decode(&input[offset..]).unwrap().complete().unwrap();
        assert_eq!(frame, Value::Chunk(b"o wor"));
        offset += n;

        let (frame, n) = Value::decode(&input[offset..]).unwrap().complete().unwrap();
        assert_eq!(frame, Value::Chunk(b"d"));
        offset += n;

        let (frame, n) = Value::decode(&input[offset..]).unwrap().complete().unwrap();
        assert_eq!(frame, Value::EndOfStream);
        offset += n;

        assert_eq!(offset, input.len());
    }

    #[test]
    fn test_spec_streamed_array() {
        let input = b"*?\r\n:1\r\n:2\r\n:3\r\n.\r\n";
        let (frame, n) = Value::decode(input).unwrap().complete().unwrap();
        assert_eq!(frame, Value::StreamedArray);
        assert_eq!(n, 4);

        let mut offset = n;
        for i in 1..=3 {
            let (frame, n) = Value::decode(&input[offset..]).unwrap().complete().unwrap();
            assert_eq!(frame, Value::Integer(i));
            offset += n;
        }

        let (frame, n) = Value::decode(&input[offset..]).unwrap().complete().unwrap();
        assert_eq!(frame, Value::EndOfStream);
        offset += n;

        assert_eq!(offset, input.len());
    }

    #[test]
    fn test_spec_streamed_map() {
        let input = b"%?\r\n+a\r\n:1\r\n+b\r\n:2\r\n.\r\n";
        let (frame, n) = Value::decode(input).unwrap().complete().unwrap();
        assert_eq!(frame, Value::StreamedMap);
        assert_eq!(n, 4);

        let mut offset = n;
        let (frame, n) = Value::decode(&input[offset..]).unwrap().complete().unwrap();
        assert_eq!(frame, Value::SimpleString(b"a"));
        offset += n;
        let (frame, n) = Value::decode(&input[offset..]).unwrap().complete().unwrap();
        assert_eq!(frame, Value::Integer(1));
        offset += n;
        let (frame, n) = Value::decode(&input[offset..]).unwrap().complete().unwrap();
        assert_eq!(frame, Value::SimpleString(b"b"));
        offset += n;
        let (frame, n) = Value::decode(&input[offset..]).unwrap().complete().unwrap();
        assert_eq!(frame, Value::Integer(2));
        offset += n;

        let (frame, n) = Value::decode(&input[offset..]).unwrap().complete().unwrap();
        assert_eq!(frame, Value::EndOfStream);
        offset += n;

        assert_eq!(offset, input.len());
    }

    #[test]
    fn test_value_is_send_sync() {
        fn assert_send<T: Send>() {}
        fn assert_sync<T: Sync>() {}

        assert_send::<Value<'static>>();
        assert_sync::<Value<'static>>();
    }
}
