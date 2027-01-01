//! Capability-checked IPC syscall gate with a fixed-size audit ring buffer.

pub type TaskId = u16;
pub type EndpointId = u16;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(transparent)]
pub struct CapRights(u8);

impl CapRights {
    pub const NONE: Self = Self(0);
    pub const READ: Self = Self(1 << 0);
    pub const WRITE: Self = Self(1 << 1);
    pub const SEND: Self = Self(1 << 2);
    pub const EXEC: Self = Self(1 << 3);
    pub const ADMIN: Self = Self(1 << 4);

    #[inline]
    pub const fn bits(self) -> u8 {
        self.0
    }

    #[inline]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    #[inline]
    pub const fn contains(self, required: Self) -> bool {
        (self.0 & required.0) == required.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyscallOp {
    Read,
    Write,
    Send,
    Exec,
    Admin,
}

impl SyscallOp {
    #[inline]
    pub const fn required_right(self) -> CapRights {
        match self {
            Self::Read => CapRights::READ,
            Self::Write => CapRights::WRITE,
            Self::Send => CapRights::SEND,
            Self::Exec => CapRights::EXEC,
            Self::Admin => CapRights::ADMIN,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Capability {
    pub task: TaskId,
    pub endpoint: EndpointId,
    pub rights: CapRights,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditDecision {
    Allowed,
    Denied,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditEntry {
    pub seq: u64,
    pub task: TaskId,
    pub endpoint: EndpointId,
    pub op: SyscallOp,
    pub decision: AuditDecision,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpcError {
    TableFull,
    CapabilityDenied {
        task: TaskId,
        endpoint: EndpointId,
        op: SyscallOp,
    },
}

pub struct IpcGate<const MAX_CAPS: usize, const AUDIT_LEN: usize> {
    caps: [Option<Capability>; MAX_CAPS],
    audit: [Option<AuditEntry>; AUDIT_LEN],
    audit_head: usize,
    audit_count: usize,
    next_seq: u64,
    dispatched: u64,
}

impl<const MAX_CAPS: usize, const AUDIT_LEN: usize> Default for IpcGate<MAX_CAPS, AUDIT_LEN> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_CAPS: usize, const AUDIT_LEN: usize> IpcGate<MAX_CAPS, AUDIT_LEN> {
    pub const fn new() -> Self {
        Self {
            caps: [None; MAX_CAPS],
            audit: [None; AUDIT_LEN],
            audit_head: 0,
            audit_count: 0,
            next_seq: 0,
            dispatched: 0,
        }
    }

    pub fn grant(
        &mut self,
        task: TaskId,
        endpoint: EndpointId,
        rights: CapRights,
    ) -> Result<(), IpcError> {
        for cap in self.caps.iter_mut().flatten() {
            if cap.task == task && cap.endpoint == endpoint {
                cap.rights = cap.rights.union(rights);
                return Ok(());
            }
        }
        for slot in &mut self.caps {
            if slot.is_none() {
                *slot = Some(Capability {
                    task,
                    endpoint,
                    rights,
                });
                return Ok(());
            }
        }
        Err(IpcError::TableFull)
    }

    pub fn revoke(&mut self, task: TaskId, endpoint: EndpointId) -> bool {
        for slot in &mut self.caps {
            if let Some(cap) = *slot
                && cap.task == task
                && cap.endpoint == endpoint
            {
                *slot = None;
                return true;
            }
        }
        false
    }

    /// Deny-by-default check: exact `(task, endpoint)` match and explicit right bit required.
    pub fn check(&self, task: TaskId, endpoint: EndpointId, op: SyscallOp) -> bool {
        let required = op.required_right();
        self.caps
            .iter()
            .flatten()
            .any(|cap| cap.task == task && cap.endpoint == endpoint && cap.rights.contains(required))
    }

    pub fn dispatch(
        &mut self,
        task: TaskId,
        endpoint: EndpointId,
        op: SyscallOp,
    ) -> Result<(), IpcError> {
        self.dispatch_with(task, endpoint, op, || ())
    }

    /// Checks capability before executing `handler` and always records a ring audit entry.
    pub fn dispatch_with<F, R>(
        &mut self,
        task: TaskId,
        endpoint: EndpointId,
        op: SyscallOp,
        handler: F,
    ) -> Result<R, IpcError>
    where
        F: FnOnce() -> R,
    {
        if !self.check(task, endpoint, op) {
            self.record_audit(task, endpoint, op, AuditDecision::Denied);
            return Err(IpcError::CapabilityDenied { task, endpoint, op });
        }
        self.dispatched += 1;
        self.record_audit(task, endpoint, op, AuditDecision::Allowed);
        Ok(handler())
    }

    #[inline]
    pub const fn dispatch_count(&self) -> u64 {
        self.dispatched
    }

    #[inline]
    pub const fn audit_len(&self) -> usize {
        self.audit_count
    }

    /// Returns retained audit entries ordered from oldest (`0`) to newest (`audit_len() - 1`).
    pub fn audit_entry(&self, index_from_oldest: usize) -> Option<AuditEntry> {
        if index_from_oldest >= self.audit_count || AUDIT_LEN == 0 {
            return None;
        }
        let oldest = (self.audit_head + AUDIT_LEN - self.audit_count) % AUDIT_LEN;
        self.audit[(oldest + index_from_oldest) % AUDIT_LEN]
    }

    fn record_audit(
        &mut self,
        task: TaskId,
        endpoint: EndpointId,
        op: SyscallOp,
        decision: AuditDecision,
    ) {
        let seq = self.next_seq;
        self.next_seq += 1;
        if AUDIT_LEN == 0 {
            return;
        }
        self.audit[self.audit_head] = Some(AuditEntry {
            seq,
            task,
            endpoint,
            op,
            decision,
        });
        self.audit_head = (self.audit_head + 1) % AUDIT_LEN;
        if self.audit_count < AUDIT_LEN {
            self.audit_count += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deny_by_default_and_no_dispatch_on_denial() {
        let mut gate = IpcGate::<4, 4>::new();
        let mut called = false;
        let res = gate.dispatch_with(1, 10, SyscallOp::Send, || {
            called = true;
            42
        });
        assert_eq!(
            res,
            Err(IpcError::CapabilityDenied {
                task: 1,
                endpoint: 10,
                op: SyscallOp::Send,
            })
        );
        assert!(!called);
        assert_eq!(gate.dispatch_count(), 0);
        assert_eq!(gate.audit_len(), 1);
        assert_eq!(
            gate.audit_entry(0).unwrap().decision,
            AuditDecision::Denied
        );
    }

    #[test]
    fn scoped_rights_wrong_endpoint_and_admin_not_wildcard() {
        let mut gate = IpcGate::<4, 8>::new();
        gate.grant(1, 10, CapRights::READ.union(CapRights::SEND))
            .unwrap();
        gate.grant(2, 10, CapRights::ADMIN).unwrap();

        assert_eq!(gate.dispatch(1, 10, SyscallOp::Read), Ok(()));
        assert_eq!(gate.dispatch(1, 10, SyscallOp::Send), Ok(()));
        assert!(matches!(
            gate.dispatch(1, 10, SyscallOp::Write),
            Err(IpcError::CapabilityDenied { .. })
        ));
        assert!(matches!(
            gate.dispatch(1, 99, SyscallOp::Send),
            Err(IpcError::CapabilityDenied { .. })
        ));
        // ADMIN does not implicitly grant READ/EXEC.
        assert_eq!(gate.dispatch(2, 10, SyscallOp::Admin), Ok(()));
        assert!(matches!(
            gate.dispatch(2, 10, SyscallOp::Exec),
            Err(IpcError::CapabilityDenied { .. })
        ));

        assert!(gate.revoke(1, 10));
        assert!(matches!(
            gate.dispatch(1, 10, SyscallOp::Read),
            Err(IpcError::CapabilityDenied { .. })
        ));
    }

    #[test]
    fn audit_ring_wraps_keeping_newest_entries() {
        let mut gate = IpcGate::<2, 3>::new();
        gate.grant(1, 1, CapRights::READ).unwrap();

        for i in 0..5 {
            if i % 2 == 0 {
                let _ = gate.dispatch(1, 1, SyscallOp::Read);
            } else {
                let _ = gate.dispatch(1, 1, SyscallOp::Write);
            }
        }
        assert_eq!(gate.audit_len(), 3);
        let seqs: [u64; 3] = [
            gate.audit_entry(0).unwrap().seq,
            gate.audit_entry(1).unwrap().seq,
            gate.audit_entry(2).unwrap().seq,
        ];
        assert_eq!(seqs, [2, 3, 4]);
        assert_eq!(
            gate.audit_entry(1).unwrap().decision,
            AuditDecision::Denied
        );
        assert_eq!(gate.audit_entry(3), None);
    }
}
