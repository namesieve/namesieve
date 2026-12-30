//! Block decisions for namesieve. This crate has no network code.
#![forbid(unsafe_code)]

mod anchor;
pub mod client;
pub mod config;
pub mod domain;
pub mod engine;
pub mod index;
pub mod lease;
pub mod list;
pub mod pihole_dns;
pub mod records;
pub mod zones;
