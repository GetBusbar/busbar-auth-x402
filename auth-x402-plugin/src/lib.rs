// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Exported `busbar_plugin` cdylib entrypoint for the x402 v2 auth plugin (`module: x402`).
#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]
#![deny(missing_docs)]

pub use busbar_auth_x402::{PLUGIN, SETTINGS_SCHEMA, X402Auth};

#[cfg(feature = "dropped-in")]
busbar_plugin_sdk::export!(busbar_auth_x402::PLUGIN);
