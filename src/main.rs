use forge_microkernel::frame::{BitmapFrameAllocator, FRAME_SIZE};
use forge_microkernel::ipc::{CapRights, IpcGate, SyscallOp};
use forge_microkernel::paging::{PageEntry, is_canonical, split_vaddr};
use forge_microkernel::sched::PriorityRrScheduler;

fn main() {
    println!("=== forge-microkernel (host verification demo) ===");

    // 1. x86_64 4-level paging
    let higher_half = 0xFFFF_8000_0020_1ABC_u64;
    let non_canonical = 0x0000_8000_0000_0000_u64;
    let idx = split_vaddr(higher_half).expect("higher-half address is canonical");
    let entry = PageEntry::new(
        0x0020_0000,
        PageEntry::PRESENT | PageEntry::WRITABLE | PageEntry::GLOBAL | PageEntry::NO_EXECUTE,
    )
    .expect("valid page entry");
    println!(
        "\n[paging] {higher_half:#018x} canonical={} -> pml4={} pdpt={} pd={} pt={} off={:#x}",
        is_canonical(higher_half),
        idx.pml4,
        idx.pdpt,
        idx.pd,
        idx.pt,
        idx.offset
    );
    println!(
        "[paging] {non_canonical:#018x} canonical={}",
        is_canonical(non_canonical)
    );
    println!(
        "[paging] pte={:#018x} frame={:#x} nx={} user={}",
        entry.raw(),
        entry.frame_addr(),
        entry.has_flag(PageEntry::NO_EXECUTE),
        entry.has_flag(PageEntry::USER)
    );

    // 2. Bitmap physical frame allocator (2 * 64 = 128 frames = 512 KiB)
    let mut frames = BitmapFrameAllocator::<2>::new();
    let reserved = frames
        .reserve_range(0, FRAME_SIZE * 4)
        .expect("reserve low 4 frames");
    let f1 = frames.alloc().expect("alloc f1");
    let f2 = frames.alloc().expect("alloc f2");
    println!(
        "\n[frames] reserved={reserved} alloc=({f1:#x}, {f2:#x}) free={}/{}",
        frames.free_count(),
        frames.capacity()
    );
    frames.free(f1).expect("free f1");
    println!(
        "[frames] double-free({f1:#x}) -> {:?} | free={}",
        frames.free(f1),
        frames.free_count()
    );

    // 3. Capability-checked IPC syscall gate
    let mut ipc = IpcGate::<8, 8>::new();
    ipc.grant(1, 10, CapRights::READ.union(CapRights::SEND))
        .expect("grant task 1");
    let allowed = ipc.dispatch(1, 10, SyscallOp::Send);
    let denied_op = ipc.dispatch(1, 10, SyscallOp::Write);
    let denied_ep = ipc.dispatch(1, 99, SyscallOp::Read);
    println!(
        "\n[ipc] send@10={allowed:?} write@10={denied_op:?} read@99={denied_ep:?} dispatched={}",
        ipc.dispatch_count()
    );
    println!("[ipc] audit entries ({}):", ipc.audit_len());
    for i in 0..ipc.audit_len() {
        let e = ipc.audit_entry(i).expect("audit entry");
        println!(
            "  seq={} task={} ep={} op={:?} decision={:?}",
            e.seq, e.task, e.endpoint, e.op, e.decision
        );
    }

    // 4. Preemptive priority round-robin scheduler (quantum = 2 ticks)
    let mut sched = PriorityRrScheduler::<8>::new(2);
    let t_idle = sched.spawn(1).expect("spawn idle");
    let t_a = sched.spawn(5).expect("spawn worker A");
    let t_b = sched.spawn(5).expect("spawn worker B");
    print!("\n[sched] ticks (idle={t_idle}, a={t_a}, b={t_b}, quantum=2):");
    for t in 0..7 {
        let cur = sched.tick().expect("runnable task");
        print!(" t{t}:T{cur}");
    }
    println!();
}
