#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Resp3Error {
    /// The buffer doesn't contain a full frame yet.
    ///
    /// **Not returned by the public [`Value::decode`] or [`decode_tree`] functions** —
    /// those surface incompleteness as [`Frame::Incomplete`] instead of an error.
    /// This variant is exposed only for internal use and for [`AggregateIter`].
    ///
    /// [`Value::decode`]: crate::types::Value::decode
    /// [`decode_tree`]: crate::tree::decode_tree
    /// [`Frame::Incomplete`]: crate::types::Frame::Incomplete
    /// [`AggregateIter`]: crate::types::AggregateIter
    #[doc(hidden)]
    Incomplete,
    /// The bytes are present but violate the RESP3 spec.
    InvalidProtocol(&'static str),
    /// The recursion depth limit was exceeded while decoding a nested aggregate.
    DepthLimitExceeded,
    /// The bump arena's backing buffer was exhausted.
    ArenaFull,
}
