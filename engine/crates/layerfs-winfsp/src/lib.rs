//! WinFsp native filesystem route over the layerfs-vfs mount ports.
//!
//! Windows only: this crate binds WinFsp's native API
//! (`FSP_FILE_SYSTEM_INTERFACE`) through its own minimal FFI. On other
//! platforms it compiles empty.
#![cfg(windows)]
#![allow(unsafe_code)]

pub mod ffi;
pub mod hello;
pub mod ports;
pub mod spike;
pub mod workspace_fs;
