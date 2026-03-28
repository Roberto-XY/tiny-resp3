#![no_std]

pub mod encode;
pub mod error;
pub mod types;

pub use encode::{encode, Write};
pub use types::AggregateIter;
