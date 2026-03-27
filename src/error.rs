#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Error {
    UnexpectedEof,
    InvalidType(u8),
    InvalidFormat,
    Overflow,
}
