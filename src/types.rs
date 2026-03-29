use crate::error::Resp3Error;
use crate::parser::{Parser, Token};

/// The outcome of a single decode attempt.
#[derive(Debug, PartialEq)]
pub enum Frame<T> {
    Complete(T, usize),
    Incomplete,
}

impl<T> Frame<T> {
    pub fn complete(self) -> Option<(T, usize)> {
        match self {
            Frame::Complete(v, n) => Some((v, n)),
            Frame::Incomplete => None,
        }
    }

    pub fn map<U, F: FnOnce(T) -> U>(self, f: F) -> Frame<U> {
        match self {
            Frame::Complete(v, n) => Frame::Complete(f(v), n),
            Frame::Incomplete => Frame::Incomplete,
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
    Array {
        tail: &'a [u8],
        len: usize,
    },
    Map {
        tail: &'a [u8],
        len: usize,
    },
    Set {
        tail: &'a [u8],
        len: usize,
    },
    Attribute {
        tail: &'a [u8],
        len: usize,
    },
    Push {
        tail: &'a [u8],
        len: usize,
    },
    StreamedString,
    Chunk(&'a [u8]),
    EndOfStream,
    StreamedArray,
    StreamedMap,
    StreamedSet,
}

impl<'a> Value<'a> {
    /// Parses a RESP3 frame from a byte slice.
    pub fn decode(src: &'a [u8]) -> Result<Frame<Value<'a>>, Resp3Error> {
        match Self::decode_raw(src) {
            Ok((v, n)) => Ok(Frame::Complete(v, n)),
            Err(Resp3Error::Incomplete) => Ok(Frame::Incomplete),
            Err(e) => Err(e),
        }
    }

    /// Low-level decode: returns `Err(Resp3Error::Incomplete)` instead of `Frame`.
    pub(crate) fn decode_raw(src: &'a [u8]) -> Result<(Self, usize), Resp3Error> {
        let mut p = Parser::new(src);
        let token = match p.next_token()? {
            Frame::Complete(t, _) => t,
            Frame::Incomplete => return Err(Resp3Error::Incomplete),
        };

        let val = match token {
            Token::SimpleString(s) => Value::SimpleString(s),
            Token::SimpleError(s) => Value::SimpleError(s),
            Token::Integer(i) => Value::Integer(i),
            Token::BulkString(b) => Value::BulkString(b),
            Token::Null => Value::Null,
            Token::Boolean(b) => Value::Boolean(b),
            Token::Double(d) => Value::Double(d),
            Token::BigNumber(b) => Value::BigNumber(b),
            Token::BulkError(b) => Value::BulkError(b),
            Token::VerbatimString { encoding, data } => Value::VerbatimString { encoding, data },
            Token::ArrayStart(len) => Value::Array {
                tail: p.remaining(),
                len,
            },
            Token::MapStart(len) => Value::Map {
                tail: p.remaining(),
                len,
            },
            Token::SetStart(len) => Value::Set {
                tail: p.remaining(),
                len,
            },
            Token::AttributeStart(len) => Value::Attribute {
                tail: p.remaining(),
                len,
            },
            Token::PushStart(len) => Value::Push {
                tail: p.remaining(),
                len,
            },
            Token::StreamedStringStart => Value::StreamedString,
            Token::Chunk(b) => Value::Chunk(b),
            Token::EndOfStream => Value::EndOfStream,
            Token::StreamedArrayStart => Value::StreamedArray,
            Token::StreamedMapStart => Value::StreamedMap,
            Token::StreamedSetStart => Value::StreamedSet,
        };

        Ok((val, p.consumed()))
    }
}

/// Iterator over the elements of an aggregate [`Value`].
pub struct AggregateIter<'a> {
    buf: &'a [u8],
    remaining: usize,
}

impl<'a> AggregateIter<'a> {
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
            Err(e) => {
                self.remaining = 0; // stop on error
                Some(Err(e))
            }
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

    #[test]
    fn test_frame_map() {
        let f = Frame::Complete(42, 5);
        assert_eq!(f.complete(), Some((42, 5)));

        let f = Frame::Complete(42, 5);
        assert_eq!(f.map(|x| x * 2), Frame::Complete(84, 5));

        let f: Frame<i32> = Frame::Incomplete;
        assert_eq!(f.complete(), None);

        let f: Frame<i32> = Frame::Incomplete;
        assert_eq!(f.map(|x| x * 2), Frame::Incomplete);
    }

    #[test]
    fn test_value_decode_aggregate_headers() {
        let src = b"*3\r\n";
        let (v, n) = Value::decode(src).unwrap().complete().unwrap();
        assert_eq!(n, 4);
        assert!(matches!(v, Value::Array { len: 3, .. }));

        let src = b"%2\r\n";
        let (v, _) = Value::decode(src).unwrap().complete().unwrap();
        assert!(matches!(v, Value::Map { len: 2, .. }));

        let src = b"~10\r\n";
        let (v, _) = Value::decode(src).unwrap().complete().unwrap();
        assert!(matches!(v, Value::Set { len: 10, .. }));

        let src = b"|5\r\n";
        let (v, _) = Value::decode(src).unwrap().complete().unwrap();
        assert!(matches!(v, Value::Attribute { len: 5, .. }));

        let src = b">1\r\n";
        let (v, _) = Value::decode(src).unwrap().complete().unwrap();
        assert!(matches!(v, Value::Push { len: 1, .. }));
    }

    #[test]
    fn test_value_decode_stream_headers() {
        assert!(matches!(
            Value::decode(b"$?\r\n").unwrap().complete().unwrap().0,
            Value::StreamedString
        ));
        assert!(matches!(
            Value::decode(b"*?\r\n").unwrap().complete().unwrap().0,
            Value::StreamedArray
        ));
        assert!(matches!(
            Value::decode(b"%?\r\n").unwrap().complete().unwrap().0,
            Value::StreamedMap
        ));
        assert!(matches!(
            Value::decode(b"~?\r\n").unwrap().complete().unwrap().0,
            Value::StreamedSet
        ));
        assert!(matches!(
            Value::decode(b";5\r\nhello\r\n")
                .unwrap()
                .complete()
                .unwrap()
                .0,
            Value::Chunk(b"hello")
        ));
        assert!(matches!(
            Value::decode(b".\r\n").unwrap().complete().unwrap().0,
            Value::EndOfStream
        ));
    }

    #[test]
    fn test_aggregate_iter() {
        let src = b":1\r\n:2\r\n:3\r\n";
        let mut iter = AggregateIter::new(src, 3);
        assert_eq!(iter.next().unwrap().unwrap(), Value::Integer(1));
        assert_eq!(iter.next().unwrap().unwrap(), Value::Integer(2));
        assert_eq!(iter.next().unwrap().unwrap(), Value::Integer(3));
        assert!(iter.next().is_none());
    }

    #[test]
    fn test_aggregate_iter_error() {
        let src = b":1\r\nINVALID";
        let mut iter = AggregateIter::new(src, 2);
        assert_eq!(iter.next().unwrap().unwrap(), Value::Integer(1));
        assert!(iter.next().unwrap().is_err());
        assert!(iter.next().is_none());

        // Incomplete in iter
        let src = b":1\r\n:2";
        let mut iter = AggregateIter::new(src, 2);
        assert_eq!(iter.next().unwrap().unwrap(), Value::Integer(1));
        assert_eq!(iter.next().unwrap().unwrap_err(), Resp3Error::Incomplete);
    }

    #[test]
    fn test_value_decode_errors() {
        // Incomplete
        assert_eq!(Value::decode(b":1").unwrap(), Frame::Incomplete);
        // Error
        assert!(Value::decode(b"Z\r\n").is_err());
    }
}
