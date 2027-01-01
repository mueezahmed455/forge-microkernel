//! Fixed-capacity preemptive priority round-robin scheduler (higher `priority` runs first).

pub type Tid = usize;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskState {
    Ready,
    Running,
    Blocked,
    Exited,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TaskControlBlock {
    pub id: Tid,
    pub priority: u8,
    pub state: TaskState,
    pub ticks_run: u64,
    pub quantum_used: u32,
    ready_seq: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchedError {
    TableFull,
    InvalidTask(Tid),
    InvalidTransition {
        id: Tid,
        from: TaskState,
        to: TaskState,
    },
}

pub struct PriorityRrScheduler<const MAX_TASKS: usize> {
    tasks: [Option<TaskControlBlock>; MAX_TASKS],
    current: Option<Tid>,
    quantum: u32,
    next_ready_seq: u64,
}

impl<const MAX_TASKS: usize> PriorityRrScheduler<MAX_TASKS> {
    pub const fn new(quantum: u32) -> Self {
        assert!(quantum > 0, "scheduler quantum must be >= 1");
        Self {
            tasks: [None; MAX_TASKS],
            current: None,
            quantum,
            next_ready_seq: 0,
        }
    }

    pub fn spawn(&mut self, priority: u8) -> Result<Tid, SchedError> {
        let seq = self.alloc_seq();
        for (id, slot) in self.tasks.iter_mut().enumerate() {
            if slot.is_none() {
                *slot = Some(TaskControlBlock {
                    id,
                    priority,
                    state: TaskState::Ready,
                    ticks_run: 0,
                    quantum_used: 0,
                    ready_seq: seq,
                });
                return Ok(id);
            }
        }
        Err(SchedError::TableFull)
    }

    #[inline]
    pub fn task(&self, id: Tid) -> Option<TaskControlBlock> {
        self.tasks.get(id).copied().flatten()
    }

    #[inline]
    pub const fn current(&self) -> Option<Tid> {
        self.current
    }

    /// Advances one timer tick, preempting on quantum expiry or a higher-priority ready task.
    pub fn tick(&mut self) -> Option<Tid> {
        if let Some(cur_id) = self.current {
            let cur_prio = {
                let cur = self.tasks[cur_id].as_mut()?;
                cur.ticks_run += 1;
                cur.quantum_used += 1;
                cur.priority
            };
            let expired = self.tasks[cur_id].as_ref()?.quantum_used >= self.quantum;
            let higher_ready = self
                .pick_next_ready()
                .and_then(|id| self.tasks[id].as_ref())
                .is_some_and(|t| t.priority > cur_prio);

            if expired || higher_ready {
                let seq = self.alloc_seq();
                if let Some(cur) = self.tasks[cur_id].as_mut() {
                    cur.state = TaskState::Ready;
                    cur.quantum_used = 0;
                    cur.ready_seq = seq;
                }
                self.current = None;
                return self.dispatch_next();
            }
            return Some(cur_id);
        }

        self.dispatch_next()
    }

    pub fn block(&mut self, id: Tid) -> Result<(), SchedError> {
        let task = self
            .tasks
            .get_mut(id)
            .and_then(Option::as_mut)
            .ok_or(SchedError::InvalidTask(id))?;
        match task.state {
            TaskState::Ready | TaskState::Running => {
                task.state = TaskState::Blocked;
                task.quantum_used = 0;
                if self.current == Some(id) {
                    self.current = None;
                    let _ = self.dispatch_next();
                }
                Ok(())
            }
            from => Err(SchedError::InvalidTransition {
                id,
                from,
                to: TaskState::Blocked,
            }),
        }
    }

    /// Deterministic unblock: appends the woken task to the FIFO tail of its priority level.
    pub fn wake(&mut self, id: Tid) -> Result<(), SchedError> {
        let state = self
            .tasks
            .get(id)
            .and_then(Option::as_ref)
            .ok_or(SchedError::InvalidTask(id))?
            .state;
        if state != TaskState::Blocked {
            return Err(SchedError::InvalidTransition {
                id,
                from: state,
                to: TaskState::Ready,
            });
        }
        let seq = self.alloc_seq();
        let task = self.tasks[id].as_mut().unwrap();
        task.state = TaskState::Ready;
        task.quantum_used = 0;
        task.ready_seq = seq;
        Ok(())
    }

    pub fn exit(&mut self, id: Tid) -> Result<(), SchedError> {
        let task = self
            .tasks
            .get_mut(id)
            .and_then(Option::as_mut)
            .ok_or(SchedError::InvalidTask(id))?;
        if task.state == TaskState::Exited {
            return Err(SchedError::InvalidTransition {
                id,
                from: TaskState::Exited,
                to: TaskState::Exited,
            });
        }
        task.state = TaskState::Exited;
        task.quantum_used = 0;
        if self.current == Some(id) {
            self.current = None;
            let _ = self.dispatch_next();
        }
        Ok(())
    }

    fn alloc_seq(&mut self) -> u64 {
        let seq = self.next_ready_seq;
        self.next_ready_seq += 1;
        seq
    }

    fn pick_next_ready(&self) -> Option<Tid> {
        self.tasks
            .iter()
            .flatten()
            .filter(|t| t.state == TaskState::Ready)
            .max_by(|a, b| a.priority.cmp(&b.priority).then(b.ready_seq.cmp(&a.ready_seq)))
            .map(|t| t.id)
    }

    fn dispatch_next(&mut self) -> Option<Tid> {
        let next_id = self.pick_next_ready()?;
        let task = self.tasks[next_id].as_mut()?;
        task.state = TaskState::Running;
        self.current = Some(next_id);
        Some(next_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn equal_priority_round_robin_quantum_fairness() {
        let mut sched = PriorityRrScheduler::<4>::new(2);
        let a = sched.spawn(5).unwrap();
        let b = sched.spawn(5).unwrap();
        let c = sched.spawn(5).unwrap();

        // First tick dispatches A; ticks 1 and 2 finish A's quantum and switch to B.
        let mut trace = [0usize; 7];
        trace[0] = sched.tick().unwrap(); // dispatch A
        for slot in &mut trace[1..] {
            *slot = sched.tick().unwrap();
        }
        assert_eq!(trace, [a, a, b, b, c, c, a]);
        assert_eq!(sched.task(a).unwrap().ticks_run, 2);
        assert_eq!(sched.task(b).unwrap().ticks_run, 2);
        assert_eq!(sched.task(c).unwrap().ticks_run, 2);
    }

    #[test]
    fn higher_priority_preempts_and_yields_on_block() {
        let mut sched = PriorityRrScheduler::<4>::new(3);
        let low = sched.spawn(1).unwrap();
        let high = sched.spawn(10).unwrap();

        assert_eq!(sched.tick(), Some(high));
        sched.block(high).unwrap();
        assert_eq!(sched.task(high).unwrap().state, TaskState::Blocked);
        assert_eq!(sched.current(), Some(low));

        // Waking high preempts low on the next tick.
        sched.wake(high).unwrap();
        assert_eq!(sched.tick(), Some(high));
        assert_eq!(sched.task(low).unwrap().ticks_run, 1);

        sched.exit(high).unwrap();
        assert_eq!(sched.task(high).unwrap().state, TaskState::Exited);
        assert_eq!(sched.current(), Some(low));
        assert_eq!(
            sched.wake(high),
            Err(SchedError::InvalidTransition {
                id: high,
                from: TaskState::Exited,
                to: TaskState::Ready,
            })
        );
    }

    #[test]
    fn deterministic_wake_order_among_equal_priority() {
        let mut sched = PriorityRrScheduler::<4>::new(1);
        let a = sched.spawn(4).unwrap();
        let b = sched.spawn(4).unwrap();
        sched.block(a).unwrap();
        sched.block(b).unwrap();

        // Wake B before A; B must run before A.
        sched.wake(b).unwrap();
        sched.wake(a).unwrap();
        assert_eq!(sched.tick(), Some(b));
        assert_eq!(sched.tick(), Some(a));
    }
}
