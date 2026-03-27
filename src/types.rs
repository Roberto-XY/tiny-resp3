use crate::error::Resp3Error;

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

/// Parses a bulk payload (BulkString, BulkError, VerbatimString).
/// Returns `(data_slice, total_consumed)` where `total_consumed` is from the
/// start of `src` (including the type byte at `src[0]`).
fn parse_bulk(src: &[u8]) -> Result<(&[u8], usize), Resp3Error> {
    let len_line = find_line(&src[1..])?;
    let n = parse_len(len_line)?;
    let header_end = 1 + len_line.len() + 2; // type byte + len digits + CRLF
    let data_end = header_end + n;
    if src.len() < data_end + 2 {
        return Err(Resp3Error::Incomplete);
    }
    if &src[data_end..data_end + 2] != b"\r\n" {
        return Err(Resp3Error::InvalidProtocol("missing trailing CRLF in bulk"));
    }
    Ok((&src[header_end..data_end], data_end + 2))
}

impl<'a> Value<'a> {
    /// Parses a RESP3 frame from a byte slice.
    /// Returns the `Value` (holding references into `src`) and the number of bytes consumed.
    pub fn decode(src: &'a [u8]) -> Result<(Self, usize), Resp3Error> {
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
            // BulkString: $<len>\r\n<data>\r\n
            b'$' => {
                let (data, consumed) = parse_bulk(src)?;
                Ok((Value::BulkString(data), consumed))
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
            _ => Err(Resp3Error::InvalidProtocol("unknown type byte")),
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
        assert_eq!(Value::decode(input), Ok((Value::Integer(1000), 7)));
    }

    #[test]
    fn test_integer_incomplete() {
        assert_eq!(Value::decode(b":10"), Err(Resp3Error::Incomplete));
    }

    #[test]
    fn test_two_frame_buffer() {
        let input = b":1000\r\n:2000\r\n";
        let (frame1, consumed1) = Value::decode(input).unwrap();
        assert_eq!(frame1, Value::Integer(1000));
        assert_eq!(consumed1, 7);

        let (frame2, consumed2) = Value::decode(&input[consumed1..]).unwrap();
        assert_eq!(frame2, Value::Integer(2000));
        assert_eq!(consumed2, 7);
    }

    #[test]
    fn test_empty_input() {
        assert_eq!(Value::decode(b""), Err(Resp3Error::Incomplete));
    }

    #[test]
    fn test_simple_string() {
        let (frame, n) = Value::decode(b"+OK\r\n").unwrap();
        assert_eq!(frame, Value::SimpleString(b"OK"));
        assert_eq!(n, 5);
    }

    #[test]
    fn test_simple_error() {
        let (frame, n) = Value::decode(b"-ERR\r\n").unwrap();
        assert_eq!(frame, Value::SimpleError(b"ERR"));
        assert_eq!(n, 6);
    }

    #[test]
    fn test_boolean_true() {
        assert_eq!(Value::decode(b"#t\r\n"), Ok((Value::Boolean(true), 4)));
    }

    #[test]
    fn test_boolean_false() {
        assert_eq!(Value::decode(b"#f\r\n"), Ok((Value::Boolean(false), 4)));
    }

    #[test]
    fn test_null() {
        assert_eq!(Value::decode(b"_\r\n"), Ok((Value::Null, 3)));
    }

    #[test]
    fn test_bulk_string() {
        let (frame, n) = Value::decode(b"$5\r\nhello\r\n").unwrap();
        assert_eq!(frame, Value::BulkString(b"hello"));
        assert_eq!(n, 11);
    }

    #[test]
    fn test_bulk_string_incomplete() {
        assert_eq!(Value::decode(b"$5\r\nhel"), Err(Resp3Error::Incomplete));
    }

    #[test]
    fn test_verbatim_string() {
        let (frame, n) = Value::decode(b"=9\r\ntxt:Hello\r\n").unwrap();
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
        let (frame, n) = Value::decode(b",1.5\r\n").unwrap();
        assert_eq!(frame, Value::Double(1.5));
        assert_eq!(n, 6);
    }

    #[test]
    fn test_big_number() {
        let (frame, n) =
            Value::decode(b"(3492890328409238509324850943850943825024385\r\n").unwrap();
        assert_eq!(
            frame,
            Value::BigNumber(b"3492890328409238509324850943850943825024385")
        );
        assert_eq!(n, 46);
    }
}
