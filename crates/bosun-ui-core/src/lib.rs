//! bosun-ui-core — the shared, non-rendering core of the bosun
//! front ends (bosun-tui, bosun-gui). One theme definition, one
//! settings store, one data model over the server's inventory and
//! gate, so the two front ends cannot drift apart in what they
//! show or how they look. Rendering lives in the front-end crates;
//! everything testable without a display lives here.

#![forbid(unsafe_code)]

pub mod model;
pub mod settings;
pub mod theme;
