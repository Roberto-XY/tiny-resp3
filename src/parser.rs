use crate::error::Resp3Error;
use crate::types::Frame;

/// A single atomic element in a RESP3 stream.
#[derive(Debug, PartialEq)]
pub enum Token<'a> {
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
    ArrayStart(usize),
    MapStart(usize),
    SetStart(usize),
    AttributeStart(usize),
    PushStart(usize),
    StreamedStringStart,
    Chunk(&'a [u8]),
    StreamedArrayStart,
    StreamedMapStart,
    StreamedSetStart,
    EndOfStream,
}

/// A pull-style RESP3 parser.
#[derive(Debug, Clone)]
pub struct Parser<'a> {
    src: &'a [u8],
    cursor: usize,
}

impl<'a> Parser<'a> {
    pub fn new(src: &'a [u8]) -> Self {
        Self { src, cursor: 0 }
    }

    pub fn consumed(&self) -> usize {
        self.cursor
    }

    pub fn remaining(&self) -> &'a [u8] {
        &self.src[self.cursor..]
    }

    /// Yield the next [`Token`] from the stream.
    pub fn next_token(&mut self) -> Result<Frame<Token<'a>>, Resp3Error> {
        let src = self.remaining();
        if src.is_empty() {
            return Ok(Frame::Incomplete);
        }

        let res = match src[0] {
            // Simple types: still need to find CRLF, but we do it once.
            b'+' => self.read_line().map(|f| f.map(Token::SimpleString)),
            b'-' => self.read_line().map(|f| f.map(Token::SimpleError)),
            b'(' => self.read_line().and_then(|f| match f {
                Frame::Complete(line, n) => {
                    if line.is_empty() {
                        return Err(Resp3Error::InvalidProtocol("empty big number"));
                    }
                    let mut start = 0;
                    if line[0] == b'+' || line[0] == b'-' {
                        start = 1;
                    }
                    if start == line.len() {
                        return Err(Resp3Error::InvalidProtocol("missing big number digits"));
                    }
                    for &b in &line[start..] {
                        if !b.is_ascii_digit() {
                            return Err(Resp3Error::InvalidProtocol("invalid big number digit"));
                        }
                    }
                    Ok(Frame::Complete(Token::BigNumber(line), n))
                }
                Frame::Incomplete => Ok(Frame::Incomplete),
            }),

            // Integers and Length-prefixed types: Surgical Single Pass
            b':' => self.read_int().map(|f| f.map(Token::Integer)),

            b'$' => self.read_bulk(Token::BulkString, Token::StreamedStringStart),
            b'!' => self.read_bulk(Token::BulkError, Token::Null), // Null isn't valid for !, but read_bulk handles it
            b'=' => self.read_verbatim(),

            b'*' => self.read_agg(Token::ArrayStart, Token::StreamedArrayStart),
            b'%' => self.read_agg(Token::MapStart, Token::StreamedMapStart),
            b'~' => self.read_agg(Token::SetStart, Token::StreamedSetStart),
            b'|' => self.read_len().map(|f| f.map(Token::AttributeStart)),
            b'>' => self.read_len().map(|f| f.map(Token::PushStart)),

            b',' => self.read_double(),
            b'_' => self.read_null(),
            b'#' => self.read_bool(),
            b';' => self.read_chunk(),
            b'.' => self.read_eos(),

            _ => Err(Resp3Error::InvalidProtocol("unknown type byte")),
        }?;

        if let Frame::Complete(_, n) = res {
            self.cursor += n;
        }
        Ok(res)
    }

    /// Finds the next CRLF and returns the slice BEFORE it. (Pass 1)
    fn read_line(&self) -> Result<Frame<&'a [u8]>, Resp3Error> {
        let src = &self.remaining()[1..];
        match src.windows(2).position(|w| w == b"\r\n") {
            Some(pos) => Ok(Frame::Complete(&src[..pos], pos + 3)),
            None => Ok(Frame::Incomplete),
        }
    }

    /// Parses an integer while looking for CRLF. (True Single Pass)
    fn read_int(&self) -> Result<Frame<i64>, Resp3Error> {
        let src = self.remaining();
        let mut i = 1;
        let mut val = 0i128;
        let mut neg = false;
        let mut has_digits = false;

        if src.len() < 2 {
            return Ok(Frame::Incomplete);
        }
        if src[1] == b'-' {
            neg = true;
            i += 1;
        } else if src[1] == b'+' {
            i += 1;
        }

        while i < src.len() {
            match src[i] {
                b'0'..=b'9' => {
                    val = val * 10 + (src[i] - b'0') as i128;
                    has_digits = true;
                    // Check bounds for i64
                    if (!neg && val > i64::MAX as i128) || (neg && val > (-(i64::MIN as i128))) {
                        return Err(Resp3Error::InvalidProtocol("integer overflow"));
                    }
                }
                b'\r' => {
                    if !has_digits {
                        return Err(Resp3Error::InvalidProtocol("missing integer digits"));
                    }
                    if i + 1 < src.len() {
                        if src[i + 1] == b'\n' {
                            let final_val = if neg { -(val) } else { val } as i64;
                            return Ok(Frame::Complete(final_val, i + 2));
                        }
                        return Err(Resp3Error::InvalidProtocol(
                            "missing newline after carriage return",
                        ));
                    }
                    return Ok(Frame::Incomplete);
                }
                _ => return Err(Resp3Error::InvalidProtocol("invalid character in integer")),
            }
            i += 1;
        }
        Ok(Frame::Incomplete)
    }

    /// Parses a length (usize) while looking for CRLF. (True Single Pass)
    fn read_len(&self) -> Result<Frame<usize>, Resp3Error> {
        let src = self.remaining();
        let mut i = 1;
        let mut val = 0usize;
        let mut has_digits = false;

        while i < src.len() {
            match src[i] {
                b'0'..=b'9' => {
                    val = val
                        .checked_mul(10)
                        .and_then(|v| v.checked_add((src[i] - b'0') as usize))
                        .ok_or(Resp3Error::InvalidProtocol("length overflow"))?;
                    has_digits = true;
                }
                b'\r' => {
                    if !has_digits {
                        return Err(Resp3Error::InvalidProtocol("missing length digits"));
                    }
                    if i + 1 < src.len() {
                        if src[i + 1] == b'\n' {
                            return Ok(Frame::Complete(val, i + 2));
                        }
                        return Err(Resp3Error::InvalidProtocol(
                            "missing newline after carriage return",
                        ));
                    }
                    return Ok(Frame::Incomplete);
                }
                _ => return Err(Resp3Error::InvalidProtocol("invalid character in length")),
            }
            i += 1;
        }
        Ok(Frame::Incomplete)
    }

    fn read_bulk(
        &self,
        f: fn(&'a [u8]) -> Token<'a>,
        streamed: Token<'a>,
    ) -> Result<Frame<Token<'a>>, Resp3Error> {
        let src = self.remaining();
        if src.len() >= 4 && &src[1..4] == b"?\r\n" {
            return Ok(Frame::Complete(streamed, 4));
        }
        if src.len() >= 5 && &src[1..5] == b"-1\r\n" {
            return Ok(Frame::Complete(Token::Null, 5));
        }

        match self.read_len()? {
            Frame::Complete(len, header_len) => {
                let total_len = header_len
                    .checked_add(len)
                    .and_then(|v| v.checked_add(2))
                    .ok_or(Resp3Error::InvalidProtocol("bulk length overflow"))?;
                if src.len() < total_len {
                    return Ok(Frame::Incomplete);
                }
                if &src[header_len + len..total_len] != b"\r\n" {
                    return Err(Resp3Error::InvalidProtocol("missing bulk trailing CRLF"));
                }
                Ok(Frame::Complete(
                    f(&src[header_len..header_len + len]),
                    total_len,
                ))
            }
            Frame::Incomplete => Ok(Frame::Incomplete),
        }
    }

    fn read_chunk(&self) -> Result<Frame<Token<'a>>, Resp3Error> {
        let src = self.remaining();
        if src.len() >= 4 && &src[1..4] == b"0\r\n" {
            return Ok(Frame::Complete(Token::Chunk(&[]), 4));
        }
        self.read_bulk(Token::Chunk, Token::Null)
    }

    fn read_verbatim(&self) -> Result<Frame<Token<'a>>, Resp3Error> {
        match self.read_bulk(Token::BulkString, Token::Null)? {
            Frame::Complete(Token::BulkString(data), n) => {
                if data.len() < 4 || data[3] != b':' {
                    return Err(Resp3Error::InvalidProtocol("malformed verbatim string"));
                }
                let encoding = data[0..3]
                    .try_into()
                    .map_err(|_| Resp3Error::InvalidProtocol("bad verbatim encoding"))?;
                Ok(Frame::Complete(
                    Token::VerbatimString {
                        encoding,
                        data: &data[4..],
                    },
                    n,
                ))
            }
            Frame::Complete(_, _) => Err(Resp3Error::InvalidProtocol(
                "verbatim string cannot be null or streamed",
            )),
            Frame::Incomplete => Ok(Frame::Incomplete),
        }
    }

    fn read_agg(
        &self,
        f: fn(usize) -> Token<'a>,
        streamed: Token<'a>,
    ) -> Result<Frame<Token<'a>>, Resp3Error> {
        let src = self.remaining();
        if src.len() >= 4 && &src[1..4] == b"?\r\n" {
            return Ok(Frame::Complete(streamed, 4));
        }
        if src.len() >= 5 && &src[1..5] == b"-1\r\n" {
            return Ok(Frame::Complete(Token::Null, 5));
        }
        Ok(self.read_len()?.map(f))
    }

    fn read_double(&self) -> Result<Frame<Token<'a>>, Resp3Error> {
        match self.read_line()? {
            Frame::Complete(line, n) => {
                let s = core::str::from_utf8(line)
                    .map_err(|_| Resp3Error::InvalidProtocol("non-UTF8 double"))?;
                if s == "inf" {
                    return Ok(Frame::Complete(Token::Double(f64::INFINITY), n));
                }
                if s == "-inf" {
                    return Ok(Frame::Complete(Token::Double(f64::NEG_INFINITY), n));
                }
                if s.starts_with('.') || s.starts_with("-.") || s.starts_with("+.") {
                    return Err(Resp3Error::InvalidProtocol("invalid double format"));
                }
                let val = s
                    .parse()
                    .map_err(|_| Resp3Error::InvalidProtocol("failed to parse double"))?;
                Ok(Frame::Complete(Token::Double(val), n))
            }
            Frame::Incomplete => Ok(Frame::Incomplete),
        }
    }

    fn read_bool(&self) -> Result<Frame<Token<'a>>, Resp3Error> {
        let src = self.remaining();
        if src.len() < 4 {
            return Ok(Frame::Incomplete);
        }
        if &src[2..4] != b"\r\n" {
            return Err(Resp3Error::InvalidProtocol("malformed boolean"));
        }
        match src[1] {
            b't' => Ok(Frame::Complete(Token::Boolean(true), 4)),
            b'f' => Ok(Frame::Complete(Token::Boolean(false), 4)),
            _ => Err(Resp3Error::InvalidProtocol("invalid boolean value")),
        }
    }

    fn read_null(&self) -> Result<Frame<Token<'a>>, Resp3Error> {
        let src = self.remaining();
        if src.len() < 3 {
            return Ok(Frame::Incomplete);
        }
        if &src[1..3] != b"\r\n" {
            return Err(Resp3Error::InvalidProtocol("malformed null"));
        }
        Ok(Frame::Complete(Token::Null, 3))
    }

    fn read_eos(&self) -> Result<Frame<Token<'a>>, Resp3Error> {
        let src = self.remaining();
        if src.len() < 3 {
            return Ok(Frame::Incomplete);
        }
        if &src[1..3] != b"\r\n" {
            return Err(Resp3Error::InvalidProtocol("malformed end of stream"));
        }
        Ok(Frame::Complete(Token::EndOfStream, 3))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parser_basic() {
        let src = b":1\r\n+OK\r\n";
        let mut p = Parser::new(src);
        assert_eq!(
            p.next_token().unwrap(),
            Frame::Complete(Token::Integer(1), 4)
        );
        assert_eq!(
            p.next_token().unwrap(),
            Frame::Complete(Token::SimpleString(b"OK"), 5)
        );
    }

    #[test]
    fn test_parser_complex() {
        let src = b"|1\r\n+a\r\n*2\r\n:1\r\n:2\r\n";
        let mut p = Parser::new(src);
        assert_eq!(
            p.next_token().unwrap(),
            Frame::Complete(Token::AttributeStart(1), 4)
        );
        assert_eq!(
            p.next_token().unwrap(),
            Frame::Complete(Token::SimpleString(b"a"), 4)
        );
        assert_eq!(
            p.next_token().unwrap(),
            Frame::Complete(Token::ArrayStart(2), 4)
        );
        assert_eq!(
            p.next_token().unwrap(),
            Frame::Complete(Token::Integer(1), 4)
        );
        assert_eq!(
            p.next_token().unwrap(),
            Frame::Complete(Token::Integer(2), 4)
        );
    }

    #[test]
    fn test_fuzzer_regressions() {
        // 1. i64::MIN parsing
        let src = b":-9223372036854775808\r\n";
        let mut p = Parser::new(src);
        assert_eq!(
            p.next_token().unwrap(),
            Frame::Complete(Token::Integer(i64::MIN), 23)
        );

        // 2. Bulk length overflow
        // Use a very large length that would overflow header_len + len + 2
        let src = b"$18446744073709551610\r\n";
        let mut p = Parser::new(src);
        assert!(matches!(
            p.next_token(),
            Err(Resp3Error::InvalidProtocol("bulk length overflow"))
        ));

        // 3. Verbatim invalid types (null/streamed)
        // Verbatim null: =-1\r\n
        let src = b"=-1\r\n";
        let mut p = Parser::new(src);
        assert!(matches!(
            p.next_token(),
            Err(Resp3Error::InvalidProtocol(
                "verbatim string cannot be null or streamed"
            ))
        ));

        // 4. Streamed terminator ;0\r\n
        let src = b";0\r\n";
        let mut p = Parser::new(src);
        assert_eq!(
            p.next_token().unwrap(),
            Frame::Complete(Token::Chunk(&[]), 4)
        );
    }

    #[test]
    fn test_reject_empty_digits() {
        let src = b":\r\n";
        let mut p = Parser::new(src);
        assert_eq!(
            p.next_token().unwrap_err(),
            Resp3Error::InvalidProtocol("missing integer digits")
        );

        let src = b"$\r\n";
        let mut p = Parser::new(src);
        assert_eq!(
            p.next_token().unwrap_err(),
            Resp3Error::InvalidProtocol("missing length digits")
        );
    }

    #[test]
    fn test_reject_plus_leading_dot_double() {
        let src = b",+.5\r\n";
        let mut p = Parser::new(src);
        assert_eq!(
            p.next_token().unwrap_err(),
            Resp3Error::InvalidProtocol("invalid double format")
        );
    }

    #[test]
    fn test_reject_empty_big_number() {
        let src = b"(\r\n";
        let mut p = Parser::new(src);
        assert_eq!(
            p.next_token().unwrap_err(),
            Resp3Error::InvalidProtocol("empty big number")
        );

        let src = b"(+\r\n";
        let mut p = Parser::new(src);
        assert_eq!(
            p.next_token().unwrap_err(),
            Resp3Error::InvalidProtocol("missing big number digits")
        );
    }

    #[test]
    fn test_parser_error_paths() {
        // Unknown byte
        assert!(matches!(
            Parser::new(b"Z\r\n").next_token(),
            Err(Resp3Error::InvalidProtocol("unknown type byte"))
        ));

        // Incomplete
        assert_eq!(Parser::new(b"").next_token().unwrap(), Frame::Incomplete);
        assert_eq!(Parser::new(b":1").next_token().unwrap(), Frame::Incomplete);
        assert_eq!(
            Parser::new(b":1\r").next_token().unwrap(),
            Frame::Incomplete
        );
        assert_eq!(
            Parser::new(b"$1\r\n").next_token().unwrap(),
            Frame::Incomplete
        );
        assert_eq!(Parser::new(b"(\r").next_token().unwrap(), Frame::Incomplete);
        assert_eq!(Parser::new(b":").next_token().unwrap(), Frame::Incomplete);
        assert_eq!(Parser::new(b"*1").next_token().unwrap(), Frame::Incomplete);
        assert_eq!(Parser::new(b"#t").next_token().unwrap(), Frame::Incomplete);
        assert_eq!(Parser::new(b"_\r").next_token().unwrap(), Frame::Incomplete);
        assert_eq!(Parser::new(b".\r").next_token().unwrap(), Frame::Incomplete);

        // Positive sign in integer
        assert_eq!(
            Parser::new(b":+42\r\n").next_token().unwrap(),
            Frame::Complete(Token::Integer(42), 6)
        );

        // Null aggregates
        assert_eq!(
            Parser::new(b"*-1\r\n").next_token().unwrap(),
            Frame::Complete(Token::Null, 5)
        );
        assert_eq!(
            Parser::new(b"%-1\r\n").next_token().unwrap(),
            Frame::Complete(Token::Null, 5)
        );
        assert_eq!(
            Parser::new(b"~-1\r\n").next_token().unwrap(),
            Frame::Complete(Token::Null, 5)
        );

        // Integer overflow
        assert!(matches!(
            Parser::new(b":9223372036854775808\r\n").next_token(),
            Err(Resp3Error::InvalidProtocol("integer overflow"))
        ));
        assert!(matches!(
            Parser::new(b":-9223372036854775809\r\n").next_token(),
            Err(Resp3Error::InvalidProtocol("integer overflow"))
        ));

        // Invalid integer character
        assert!(matches!(
            Parser::new(b":1a\r\n").next_token(),
            Err(Resp3Error::InvalidProtocol("invalid character in integer"))
        ));

        assert_eq!(Parser::new(b"*1\r").next_token().unwrap(), Frame::Incomplete);
        assert_eq!(Parser::new(b"$1").next_token().unwrap(), Frame::Incomplete);
        assert_eq!(Parser::new(b"=1").next_token().unwrap(), Frame::Incomplete);
        assert_eq!(Parser::new(b",1.2").next_token().unwrap(), Frame::Incomplete);

        // Verbatim cannot be streamed or null
        assert!(matches!(
            Parser::new(b"=?\r\n").next_token(),
            Err(Resp3Error::InvalidProtocol(
                "verbatim string cannot be null or streamed"
            ))
        ));
        assert!(matches!(
            Parser::new(b"=-1\r\n").next_token(),
            Err(Resp3Error::InvalidProtocol(
                "verbatim string cannot be null or streamed"
            ))
        ));

        // Bulk length overflow
        assert!(matches!(
            Parser::new(b"$18446744073709551615\r\n").next_token(),
            Err(Resp3Error::InvalidProtocol("bulk length overflow"))
        ));

        // Missing newline after CR
        assert!(matches!(
            Parser::new(b":1\rX").next_token(),
            Err(Resp3Error::InvalidProtocol(
                "missing newline after carriage return"
            ))
        ));
        assert!(matches!(
            Parser::new(b"*1\rX").next_token(),
            Err(Resp3Error::InvalidProtocol(
                "missing newline after carriage return"
            ))
        ));

        // Length overflow
        assert!(matches!(
            Parser::new(b"*18446744073709551616\r\n").next_token(),
            Err(Resp3Error::InvalidProtocol("length overflow"))
        ));

        // Invalid length character
        assert!(matches!(
            Parser::new(b"*1a\r\n").next_token(),
            Err(Resp3Error::InvalidProtocol("invalid character in length"))
        ));

        // Malformed big number
        assert!(matches!(
            Parser::new(b"(12a\r\n").next_token(),
            Err(Resp3Error::InvalidProtocol("invalid big number digit"))
        ));

        // Bulk missing trailing CRLF
        assert!(matches!(
            Parser::new(b"$1\r\nA\rX").next_token(),
            Err(Resp3Error::InvalidProtocol("missing bulk trailing CRLF"))
        ));

        // Verbatim malformed
        assert!(matches!(
            Parser::new(b"=3\r\ntxt\r\n").next_token(),
            Err(Resp3Error::InvalidProtocol("malformed verbatim string"))
        ));
        assert!(matches!(
            Parser::new(b"=4\r\ntxtA\r\n").next_token(),
            Err(Resp3Error::InvalidProtocol("malformed verbatim string"))
        ));

        // Double errors
        assert!(matches!(
            Parser::new(b",invalid\r\n").next_token(),
            Err(Resp3Error::InvalidProtocol("failed to parse double"))
        ));
        assert!(matches!(
            Parser::new(b",.5\r\n").next_token(),
            Err(Resp3Error::InvalidProtocol("invalid double format"))
        ));
        assert!(matches!(
            Parser::new(b",-.5\r\n").next_token(),
            Err(Resp3Error::InvalidProtocol("invalid double format"))
        ));
        // Non-UTF8 double
        assert!(matches!(
            Parser::new(b",\xff\r\n").next_token(),
            Err(Resp3Error::InvalidProtocol("non-UTF8 double"))
        ));

        // Boolean errors
        assert!(matches!(
            Parser::new(b"#x\r\n").next_token(),
            Err(Resp3Error::InvalidProtocol("invalid boolean value"))
        ));
        assert!(matches!(
            Parser::new(b"#t\rX").next_token(),
            Err(Resp3Error::InvalidProtocol("malformed boolean"))
        ));

        // Null errors
        assert!(matches!(
            Parser::new(b"_\rX").next_token(),
            Err(Resp3Error::InvalidProtocol("malformed null"))
        ));

        // EOS errors
        assert!(matches!(
            Parser::new(b".\rX").next_token(),
            Err(Resp3Error::InvalidProtocol("malformed end of stream"))
        ));
    }

    #[test]
    fn test_double_inf_variants() {
        assert_eq!(
            Parser::new(b",inf\r\n").next_token().unwrap(),
            Frame::Complete(Token::Double(f64::INFINITY), 6)
        );
        assert_eq!(
            Parser::new(b",-inf\r\n").next_token().unwrap(),
            Frame::Complete(Token::Double(f64::NEG_INFINITY), 7)
        );
    }
}
