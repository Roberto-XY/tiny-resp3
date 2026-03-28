#![no_std]

pub mod encode;
pub mod error;
pub mod types;

pub use encode::{Write, encode};
pub use types::AggregateIter;
