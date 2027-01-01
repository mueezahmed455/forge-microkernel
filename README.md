# forge-microkernel

[![CI](https://github.com/mueezahmed455/forge-microkernel/actions/workflows/ci.yml/badge.svg)](https://github.com/mueezahmed455/forge-microkernel/actions/workflows/ci.yml)

Pure Rust (`edition = "2024"`, zero external crates) `no_std` x86_64 microkernel primitives verified on host.

## Scope

This repository ships and tests the real core primitives in `src/lib.rs` (`#![cfg_attr(not(test), no_std)]`, `core`-only) plus a host-runnable demo binary (`src/main.rs`):

- `src/paging.rs` — x86_64 4-level virtual address decomposition (`pml4`, `pdpt`, `pd`, `pt`, `offset`), bit-47 sign-extension canonical check, and `PageEntry` flags (`PRESENT`, `WRITABLE`, `USER`, `WRITE_THROUGH`, `NO_CACHE`, `GLOBAL`, `NO_EXECUTE`) with physical frame address packing/unpacking (bits `12..52`).
- `src/frame.rs` — fixed-capacity, zero-allocation `BitmapFrameAllocator<const WORDS: usize>` for 4 KiB physical frames with reserved region marking, exhaustion, alignment, range, and double-free checks.
- `src/ipc.rs` — deny-by-default capability-checked IPC syscall gate (`CapRights`: `READ`, `WRITE`, `SEND`, `EXEC`, `ADMIN`) scoped to `(task, endpoint)` with a fixed-size audit ring buffer.
- `src/sched.rs` — fixed-capacity preemptive priority round-robin scheduler (`Ready`, `Running`, `Blocked`, `Exited`), tick quantum preemption, and deterministic wake/unblock FIFO ordering.

Not yet implemented (next steps): UEFI bootloader, hardware page-table switching/interrupts, virtio drivers, and a QEMU bootable image.

## Verify

```sh
cargo clippy --all-targets -- -D warnings
cargo test
cargo run
```
