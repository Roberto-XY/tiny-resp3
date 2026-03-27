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
    VerbatimString { encoding: &'a [u8; 3], data: &'a [u8] },
}
