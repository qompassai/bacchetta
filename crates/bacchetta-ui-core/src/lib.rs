//! bacchetta-ui-core — the shared, non-rendering core of the bacchetta
//! front ends (bacchetta-tui, bacchetta-gui). One theme definition, one
//! settings store, one data model over the server's inventory and
//! gate, so the two front ends cannot drift apart in what they
//! show or how they look. Rendering lives in the front-end crates;
//! everything testable without a display lives here.

#![forbid(unsafe_code)]

pub mod console;
pub mod intune;
pub mod model;
pub mod settings;
pub mod theme;
