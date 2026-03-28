#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Resp3Error {
    /// The buffer doesn't contain a full frame yet.
    Incomplete,
    /// The bytes are present but violate the RESP3 spec.
    InvalidProtocol(&'static str),
    /// The recursion depth limit was exceeded while decoding a nested aggregate.
    DepthLimitExceeded,
    /// The bump arena's backing buffer was exhausted.
    ArenaFull,
}
