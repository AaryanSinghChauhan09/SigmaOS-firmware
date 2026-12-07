//! SigmaOS-firmware — firmware model.
//!
//! Models firmware interfaces: UEFI, BIOS, firmware volumes,
//! TPM (Trusted Platform Module), and secure boot state.
//! Deterministic and std-only (no actual hardware access).

pub mod bios;
pub mod secureboot;
pub mod tpm;
pub mod uefi;
pub mod volume;

pub use bios::{BiosChecksum, BiosRegion};
pub use secureboot::{DbEntry, SecureBootState};
pub use tpm::{TpmPcr, TpmState, TpmVersion};
pub use uefi::{UefiProtocol, UefiTable};
pub use volume::{FirmwareVolume, FvBlock};
