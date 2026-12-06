//! Static analysis: file typing, format parsers, signatures, RAT heuristics,
//! configuration extraction and archive unpacking.

#[cfg(test)]
mod testdata;

pub mod archive;
pub mod dotnet;
pub mod elf;
pub mod filetype;
pub mod macho;
pub mod models;
pub mod pe;
pub mod signatures;
