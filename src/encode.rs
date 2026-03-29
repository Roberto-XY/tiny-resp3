use crate::types::Value;

/// A minimal byte-sink trait for no_std environments.
pub trait Write {
    type Error;
    fn write_all(&mut self, buf: &[u8]) -> Result<(), Self::Error>;
}

/// Writes a u64 as decimal ASCII into a stack buffer and calls write_all.
fn write_u64<W: Write>(mut n: u64, w: &mut W) -> Result<(), W::Error> {
    let mut buf = [0u8; 20];
    let mut pos = 20usize;
    if n == 0 {
        pos -= 1;
        buf[pos] = b'0';
    } else {
        while n > 0 {
            pos -= 1;
            buf[pos] = b'0' + (n % 10) as u8;
            n /= 10;
        }
    }
    w.write_all(&buf[pos..])
}

/// Writes an i64 as decimal ASCII into a stack buffer and calls write_all.
fn write_i64<W: Write>(n: i64, w: &mut W) -> Result<(), W::Error> {
    if n < 0 {
        w.write_all(b"-")?;
        // Use i128 to avoid overflow for i64::MIN
        write_u64(-(n as i128) as u64, w)
    } else {
        write_u64(n as u64, w)
    }
}

/// Writes a usize as decimal ASCII into a stack buffer.
fn write_usize<W: Write>(n: usize, w: &mut W) -> Result<(), W::Error> {
    write_u64(n as u64, w)
}

/// Encodes a RESP3 `Value` to the given writer.
///
/// For aggregate header variants (`Array`, `Map`, `Set`, `Attribute`, `Push`)
/// only the header is encoded. The caller is responsible for encoding each element.
pub fn encode<W: Write>(value: &Value<'_>, w: &mut W) -> Result<(), W::Error> {
    match value {
        Value::SimpleString(s) => {
            w.write_all(b"+")?;
            w.write_all(s)?;
            w.write_all(b"\r\n")
        }
        Value::SimpleError(s) => {
            w.write_all(b"-")?;
            w.write_all(s)?;
            w.write_all(b"\r\n")
        }
        Value::Integer(n) => {
            w.write_all(b":")?;
            write_i64(*n, w)?;
            w.write_all(b"\r\n")
        }
        Value::Null => w.write_all(b"_\r\n"),
        Value::Boolean(b) => {
            if *b {
                w.write_all(b"#t\r\n")
            } else {
                w.write_all(b"#f\r\n")
            }
        }
        Value::Double(f) => {
            w.write_all(b",")?;
            if f.is_infinite() && f.is_sign_positive() {
                w.write_all(b"inf")?;
            } else if f.is_infinite() && f.is_sign_negative() {
                w.write_all(b"-inf")?;
            } else if f.is_nan() {
                w.write_all(b"nan")?;
            } else {
                let mut buf = ryu::Buffer::new();
                w.write_all(buf.format_finite(*f).as_bytes())?;
            }
            w.write_all(b"\r\n")
        }
        Value::BigNumber(b) => {
            w.write_all(b"(")?;
            w.write_all(b)?;
            w.write_all(b"\r\n")
        }
        Value::BulkString(data) => {
            w.write_all(b"$")?;
            write_usize(data.len(), w)?;
            w.write_all(b"\r\n")?;
            w.write_all(data)?;
            w.write_all(b"\r\n")
        }
        Value::BulkError(data) => {
            w.write_all(b"!")?;
            write_usize(data.len(), w)?;
            w.write_all(b"\r\n")?;
            w.write_all(data)?;
            w.write_all(b"\r\n")
        }
        Value::VerbatimString { encoding, data } => {
            // wire length = 3 (enc) + 1 (':') + data.len()
            w.write_all(b"=")?;
            let total_len = data.len() as u64 + 4;
            write_u64(total_len, w)?;
            w.write_all(b"\r\n")?;
            w.write_all(encoding.as_slice())?;
            w.write_all(b":")?;
            w.write_all(data)?;
            w.write_all(b"\r\n")
        }
        Value::Array { len, .. } => {
            w.write_all(b"*")?;
            write_usize(*len, w)?;
            w.write_all(b"\r\n")
        }
        Value::Map { len, .. } => {
            w.write_all(b"%")?;
            write_usize(*len, w)?;
            w.write_all(b"\r\n")
        }
        Value::Set { len, .. } => {
            w.write_all(b"~")?;
            write_usize(*len, w)?;
            w.write_all(b"\r\n")
        }
        Value::Attribute { len, .. } => {
            w.write_all(b"|")?;
            write_usize(*len, w)?;
            w.write_all(b"\r\n")
        }
        Value::Push { len, .. } => {
            w.write_all(b">")?;
            write_usize(*len, w)?;
            w.write_all(b"\r\n")
        }
        Value::StreamedString => w.write_all(b"$?\r\n"),
        Value::Chunk(data) => {
            w.write_all(b";")?;
            write_usize(data.len(), w)?;
            w.write_all(b"\r\n")?;
            if !data.is_empty() {
                w.write_all(data)?;
                w.write_all(b"\r\n")?;
            }
            Ok(())
        }
        Value::EndOfStream => w.write_all(b".\r\n"),
        Value::StreamedArray => w.write_all(b"*?\r\n"),
        Value::StreamedMap => w.write_all(b"%?\r\n"),
        Value::StreamedSet => w.write_all(b"~?\r\n"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::Value;

    struct Buf {
        data: [u8; 256],
        len: usize,
    }
    impl Buf {
        fn new() -> Self {
            Self {
                data: [0; 256],
                len: 0,
            }
        }
        fn as_bytes(&self) -> &[u8] {
            &self.data[..self.len]
        }
    }
    impl Write for Buf {
        type Error = ();
        fn write_all(&mut self, buf: &[u8]) -> Result<(), ()> {
            let end = self.len + buf.len();
            if end > self.data.len() {
                return Err(());
            }
            self.data[self.len..end].copy_from_slice(buf);
            self.len = end;
            Ok(())
        }
    }

    fn roundtrip(input: &[u8]) {
        let (value, _) = Value::decode(input)
            .expect("decode failed")
            .complete()
            .expect("incomplete");
        let mut buf = Buf::new();
        encode(&value, &mut buf).expect("encode failed");
        assert_eq!(buf.as_bytes(), input, "roundtrip failed for {:?}", input);
    }

    #[test]
    fn encode_overflow_buf() {
        let mut buf = Buf::new();
        let data = [0u8; 300];
        let val = Value::BulkString(&data);
        assert!(encode(&val, &mut buf).is_err());
    }

    #[test]
    fn rt_simple_string() {
        roundtrip(b"+OK\r\n");
    }
    #[test]
    fn rt_simple_error() {
        roundtrip(b"-ERR\r\n");
    }
    #[test]
    fn rt_integer() {
        roundtrip(b":1000\r\n");
    }
    #[test]
    fn rt_integer_negative() {
        roundtrip(b":-42\r\n");
    }
    #[test]
    fn rt_null() {
        roundtrip(b"_\r\n");
    }
    #[test]
    fn rt_boolean_true() {
        roundtrip(b"#t\r\n");
    }
    #[test]
    fn rt_boolean_false() {
        roundtrip(b"#f\r\n");
    }
    #[test]
    fn rt_big_number() {
        roundtrip(b"(3492890328409238509324850943850943825024385\r\n");
    }
    #[test]
    fn rt_bulk_string() {
        roundtrip(b"$5\r\nhello\r\n");
    }
    #[test]
    fn rt_bulk_error() {
        roundtrip(b"!5\r\nhello\r\n");
    }
    #[test]
    fn rt_verbatim_string() {
        roundtrip(b"=9\r\ntxt:Hello\r\n");
    }
    #[test]
    fn rt_streamed_string() {
        roundtrip(b"$?\r\n");
    }
    #[test]
    fn rt_chunk() {
        roundtrip(b";5\r\nhello\r\n");
    }
    #[test]
    fn rt_end_of_stream() {
        roundtrip(b".\r\n");
    }
    #[test]
    fn rt_streamed_array() {
        roundtrip(b"*?\r\n");
    }
    #[test]
    fn rt_streamed_map() {
        roundtrip(b"%?\r\n");
    }
    #[test]
    fn rt_streamed_set() {
        roundtrip(b"~?\r\n");
    }

    // Aggregate headers (only header roundtrips since data field is not encoded)
    #[test]
    fn encode_array_header() {
        let value = Value::Array {
            tail: b":1\r\n",
            len: 1,
        };
        let mut buf = Buf::new();
        encode(&value, &mut buf).unwrap();
        assert_eq!(buf.as_bytes(), b"*1\r\n");
    }

    #[test]
    fn encode_double_inf() {
        let mut buf = Buf::new();
        encode(&Value::Double(f64::INFINITY), &mut buf).unwrap();
        assert_eq!(buf.as_bytes(), b",inf\r\n");
    }

    #[test]
    fn encode_double_neg_inf() {
        let mut buf = Buf::new();
        encode(&Value::Double(f64::NEG_INFINITY), &mut buf).unwrap();
        assert_eq!(buf.as_bytes(), b",-inf\r\n");
    }

    #[test]
    fn encode_integer_zero() {
        let mut buf = Buf::new();
        encode(&Value::Integer(0), &mut buf).unwrap();
        assert_eq!(buf.as_bytes(), b":0\r\n");
    }

    #[test]
    fn encode_integer_min() {
        let mut buf = Buf::new();
        encode(&Value::Integer(i64::MIN), &mut buf).unwrap();
        // i64::MIN = -9223372036854775808
        assert_eq!(buf.as_bytes(), b":-9223372036854775808\r\n");
    }

    #[test]
    fn encode_double_negative_small() {
        let mut buf = Buf::new();
        encode(&Value::Double(-0.5), &mut buf).unwrap();
        assert_eq!(buf.as_bytes(), b",-0.5\r\n");
    }

    #[test]
    fn encode_double_nan() {
        let mut buf = Buf::new();
        encode(&Value::Double(f64::NAN), &mut buf).unwrap();
        assert_eq!(buf.as_bytes(), b",nan\r\n");
    }

    #[test]
    fn encode_aggregate_headers() {
        let cases = [
            (Value::Map { tail: b"", len: 2 }, b"%2\r\n"),
            (Value::Set { tail: b"", len: 3 }, b"~3\r\n"),
            (Value::Attribute { tail: b"", len: 1 }, b"|1\r\n"),
            (Value::Push { tail: b"", len: 4 }, b">4\r\n"),
        ];
        for (val, expected) in cases {
            let mut buf = Buf::new();
            encode(&val, &mut buf).unwrap();
            assert_eq!(buf.as_bytes(), expected);
        }
    }

    #[test]
    fn encode_empty_chunk() {
        let mut buf = Buf::new();
        encode(&Value::Chunk(b""), &mut buf).unwrap();
        assert_eq!(buf.as_bytes(), b";0\r\n");
    }

    #[test]
    fn encode_overflow() {
        struct SmallBuf {
            data: [u8; 2],
            len: usize,
        }
        impl Write for SmallBuf {
            type Error = ();
            fn write_all(&mut self, buf: &[u8]) -> Result<(), ()> {
                let end = self.len + buf.len();
                if end > self.data.len() {
                    return Err(());
                }
                self.len = end;
                Ok(())
            }
        }
        let mut buf = SmallBuf {
            data: [0; 2],
            len: 0,
        };
        // Trying to encode "+OK\r\n" into 2 bytes should fail.
        assert!(encode(&Value::SimpleString(b"OK"), &mut buf).is_err());
    }

    // Redis ZSCORE / ZINCRBY return RESP3 double types with fractional values.
    // These roundtrip tests capture the bug where the manual digit-extraction
    // loop produces extra digits for non-exact f64 representations.
    #[test]
    fn rt_double_one_point_one() {
        roundtrip(b",1.1\r\n");
    }

    #[test]
    fn rt_double_three_point_fourteen() {
        roundtrip(b",3.14\r\n");
    }

    // Redis may return doubles in scientific notation (e.g. very large ZADD
    // scores formatted via C's %.17g).  The decoder must accept them, and the
    // encoder must produce the canonical ryu form (no '+' in exponent).
    #[test]
    fn rt_double_scientific_notation() {
        roundtrip(b",1e20\r\n");
    }

    // The decoder must also accept the '+'-signed exponent form that Redis
    // emits via C's %.17g (e.g. "1e+20").  After decode→encode it normalises
    // to the ryu canonical form without the '+'.
    #[test]
    fn decode_double_scientific_notation_with_plus() {
        let (value, _) = Value::decode(b",1e+20\r\n")
            .expect("decode failed")
            .complete()
            .expect("incomplete");
        assert_eq!(value, Value::Double(1e20_f64));
    }
}
