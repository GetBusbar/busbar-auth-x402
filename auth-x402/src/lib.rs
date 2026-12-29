// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `busbar-auth-x402`: HTTP 402 payment protocol (x402 v2) auth plugin for Busbar.
//!
//! Provides:
//! - [`scheme`]: pluggable HTTP 402 payment-scheme seam so x402 v2 and adjacent HTTP 402 challenge
//!   protocols (such as RFC 7235 Machine Payments Protocol / MPP) share one gateway boundary.
//! - [`wire`]: normative x402 v2 schemas (`PaymentRequired`, `PaymentPayload`, `VerifyResponse`,
//!   `SettleResponse`, `SupportedResponse`) and strict validators.
//! - [`x402`]: x402 v2 implementation of [`scheme::PaymentScheme`].
//! - [`settings`]: fail-closed boot-time configuration parsing and validation.
//! - [`resource`]: transport-neutral HTTP 402 paywall state machine, replay guard, and outbound
//!   spend governance evaluator.
//! - [`plugin`]: Busbar 1.6.0-ABI `Auth` plugin implementation exporting [`PLUGIN`].

#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]
#![deny(missing_docs)]

pub mod plugin;
pub mod resource;
pub mod scheme;
pub mod settings;
pub mod wire;
pub mod x402;

pub use plugin::{PLUGIN, SETTINGS_SCHEMA, X402Auth};
