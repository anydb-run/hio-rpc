//! End-to-end QUIC suites over loopback UDP.
//!
//! Each module builds a server and a client endpoint on the current core,
//! drives both loops as tasks and observes only the public handle API.

mod common;
mod handshake;
mod lifecycle;
mod path;
mod stream;
