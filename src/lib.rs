// SPDX-License-Identifier: GPL-3.0-only
//! Sklapati: a strict, sound-by-construction Android DEX compiler backend.

pub mod debug;
pub mod dex;
pub mod error;
pub mod ir;
pub mod lint;
pub mod mutf8;
pub mod opcode;
pub mod opt;
pub mod pipeline;
pub mod verify;

pub use error::{Error, Result};

#[cfg(test)]
mod test_support;
#[cfg(test)]
mod tests;
