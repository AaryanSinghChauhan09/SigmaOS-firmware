# SigmaOS-firmware — Development Plan

> **Last Updated:** 2027-01-02 · **Domain:** Kernel, Bootloader & Hardware Abstraction · **Maturity:** `Implemented`

## 1. Current State & Contract

- **Description:** Firmware detection CLI — reports firmware type (UEFI/BIOS), SecureBoot state, TPM presence, DMI BIOS info, microcode version, EFI variable listing; ARM device-tree board model, compatible strings, and firmware summary
- **Language / Scope:** `Rust` (8 source files, 1176 non-empty LOC, 0 test files)
- **Provides:** `firmware-detection`, `uefi-detection`, `secureboot-state`, `tpm-pcr`, `efivar-list`, `dmi-bios-info`, `microcode-version`, `arm-dt-board-detection`, `firmware-summary`, `known-board-lookup`
- **Depends On:** None declared
- **Test Evidence:** cargo test: 28 tests pass (23 lib: sysfs/secureboot/tpm/bios/uefi/volume/dt-board-model/dt-compatible/dt-absent/firmware-summary + 5 known_board: rpi5/rk3588/no-match/fallback/empty; 5 CLI); fmt/clippy clean; known_board_from_compatible added with 30-entry database (RPi3/4/5, RK3588 boards, RK3399, Allwinner, Amlogic, Qualcomm SC8280XP, RISC-V); dt subcommand shows known_board field; --json includes known_board

## 2. Open-Source OS Parity Benchmarks

External distributions are referenced strictly as engineering benchmarks; shipped `SigmaOS-firmware` code and docs remain 100% SigmaOS-branded (`GPL-3.0-or-later`).

- **Fleet Domain Benchmarks:** Arch/Linux LTS & hardened kernels, FreeBSD/OpenBSD kernel isolation, Redox/seL4 capability microkernel & Tock capsule patterns, systemd-boot/GRUB/Limine.
- **Debian / Stable Baseline:** Debian `linux-image` / `initramfs-tools` / GRUB2 `trixie` packaging & `usrmerge` layout
- **Cross-Distro Inspiration:** Arch `mkinitcpio`/UKI, CachyOS BORE/LTO scheduler tuning, Mint `mintdrivers`, Pop!_OS `kernelstub`/`system76-power`, and Gentoo `dist-kernel`
- **Domain Engineering Rule:** Validate partition UUIDs, kernel cmdlines, and initramfs hooks fail-fast; support swappable boot entries and power/GPU/scheduler profiles.

## 3. Phased Development Roadmap

### Phase 1 — Active Milestone
- EFI variable write support

### Phase 2 — Open-Source OS Parity & Hardening
- Verify swappable kernel/bootloader contract in `COMPONENT.toml` and `tools-sigmaos.sh`.
- Add deterministic parser/config validation tests (including malformed boot entries and failure paths).
- Document hardware/QEMU boot verification evidence in `STATUS.md` and `wiki/`.

### Phase 3 — Fleet Integration & Release Readiness
- Keep `COMPONENT.toml` (`provides`/`depends_on`) and `tools-sigmaos.sh` synced with `SigmaOS/COMPONENTS.toml`.
- Maintain AAA + FIRST unit and `tests/` CLI integration tests (including deterministic failure-path tests).
- Sync `STATUS.md`, `CHANGELOG.md`, and `wiki/` to `origin/main` and `<repo>.wiki.git`.

## 4. Verification Gate

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo build
cargo test
```

## 5. See Also

- [Home](Home.md)
- [README](../README.md) · [STATUS](../STATUS.md) · [COMPONENT.toml](../COMPONENT.toml)
- [Future Plan: Linux & BSD Parity](https://github.com/AaryanSinghChauhan09/SigmaOS/wiki/Future-Plan-Linux-and-BSD-Parity)
- [Competitor Parity & Gap Matrix](https://github.com/AaryanSinghChauhan09/SigmaOS/wiki/Competitor-Parity-And-Gap-Matrix)
