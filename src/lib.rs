#![no_std]

pub mod encode;
pub mod error;
pub mod parser;
pub mod types;

#[cfg(feature = "alloc")]
pub mod arena;

#[cfg(feature = "alloc")]
pub mod tree;

pub use encode::{Write, encode};
pub use parser::{Parser, Token};
pub use types::{AggregateIter, Frame, Value};

#[cfg(feature = "alloc")]
pub use arena::BumpArena;

#[cfg(feature = "alloc")]
pub use tree::{Tree, decode_tree};
