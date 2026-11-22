//! G3 Windows 桌面最小闭环模型（Sprint 04 L2）。
//!
//! 本模块是**内存态模型**，不是真实 Windows 实现：它不调用 DXGI、
//! 不调用 Media Foundation / H.264 编码器、不做真实网络传输、不注入
//! 真实输入。模型通过不通过，不能证明真机上的采集、编码、传输或
//! 注入已完成；真机验收状态见
//! `docs/G3-WINDOWS-DESKTOP-CLOSED-LOOP-v1.md` §7（BLOCKED）。
//!
//! 模型覆盖的闭环环节（与设计文档 §2、§3 对应）：
//! * 一次建连尝试的四段验收：建连成功 → 首帧在 15 秒内解出 →
//!   输入往返成功 → 干净关闭；任一段失败即整次尝试失败，并按
//!   [`LoopFailureKind`] 分类；
//! * 连续 10 次建连验收：[`ClosedLoopTracker`] 只计**连续**成功，
//!   一次失败即清零（`record_failure` 后 `consecutive_successes`
//!   回 0），10/10 连续成功才算通过；
//! * 每段中断的重试上限与退避：沿用状态机契约 F-04——每段中断
//!   最多 3 次恢复尝试，退避 1 s / 2 s / 4 s
//!   （[`RECOVERY_MAX_ATTEMPTS`] / [`RECOVERY_BACKOFF_MS`]）；
//! * 首帧超时：进入 `TransportReady` 起 15 秒
//!   （[`FIRST_FRAME_TIMEOUT_MS`]），`now >= deadline` 即超时；
//! * 输入能力与租约联动：输入只在 `InputReady`、租约未过期、且
//!   授权快照授予对应能力时才允许（[`input_allowed`]）；
//! * 采集／编码失败分类：[`DesktopPipeline`] 区分采集失败与编码
//!   失败，二者都不产生帧、不推进 `frame_seq`。
//!
//! 计时器取值全部引用已冻结的六计时器（SESSION-AUTHORIZATION-v1
//! 六计时器统一定义，ADR-009 F-06）：建连 30 秒、首帧 15 秒、租约
//! 最长 30 秒、续期每 10 秒、空闲 120 秒。本模块不新设定时器。

use crate::{
    SessionState, FIRST_FRAME_TIMEOUT_MS, LEASE_MAX_MS, RECOVERY_BACKOFF_MS, RECOVERY_MAX_ATTEMPTS,
};

/// 连续建连验收的目标次数（设计文档 §4）：10 次连续成功。
pub const CLOSED_LOOP_TARGET: u32 = 10;

/// 一次建连尝试失败的分类。分类是验收记录的一部分：每次失败
/// 必须归入恰好一类，不得记为笼统的“失败”。
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub enum LoopFailureKind {
    /// 传输层失败：连接超时（30 秒）、传输丢失且恢复耗尽。
    Network,
    /// 鉴别／授权失败：凭据校验失败、重放、代次不符、永久拒绝。
    Authentication,
    /// 桌面采集失败：DXGI 复制帧失败、输出丢失、采集源不可用。
    Capture,
    /// 编码失败：H.264 编码器初始化／编码帧失败。
    Encode,
    /// 首帧超时：进入 `TransportReady` 后 15 秒内未解出首帧。
    FirstFrameTimeout,
    /// 租约失败：建连或输入往返期间租约到期、续期被拒。
    Lease,
    /// 撤销：建连或会话期间授权被撤销（服务端撤权／解绑）。
    Revocation,
    /// 输入失败：输入通道未就绪、能力未授予、序号违规。
    Input,
}

impl LoopFailureKind {
    /// 验收记录用的稳定字符串。
    pub const fn as_str(self) -> &'static str {
        match self {
            LoopFailureKind::Network => "NETWORK",
            LoopFailureKind::Authentication => "AUTHENTICATION",
            LoopFailureKind::Capture => "CAPTURE",
            LoopFailureKind::Encode => "ENCODE",
            LoopFailureKind::FirstFrameTimeout => "FIRST_FRAME_TIMEOUT",
            LoopFailureKind::Lease => "LEASE",
            LoopFailureKind::Revocation => "REVOCATION",
            LoopFailureKind::Input => "INPUT",
        }
    }
}

/// 一次建连尝试的结果：四段验收全部通过才算成功。
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum AttemptOutcome {
    /// 建连＋首帧＋输入往返＋干净关闭，四段全过。
    Success,
    /// 任一段失败，携带分类。
    Failed(LoopFailureKind),
}

/// 一条建连尝试记录（验收日志的一行）。
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct AttemptRecord {
    /// 第几次尝试（从 1 开始，单调递增，失败不重编号）。
    pub attempt_no: u32,
    /// 本次尝试的结果。
    pub outcome: AttemptOutcome,
}

impl AttemptRecord {
    /// 该次尝试是否成功。
    pub const fn succeeded(self) -> bool {
        matches!(self.outcome, AttemptOutcome::Success)
    }

    /// 该次尝试的失败分类；成功时为 `None`。
    pub const fn failure_kind(self) -> Option<LoopFailureKind> {
        match self.outcome {
            AttemptOutcome::Success => None,
            AttemptOutcome::Failed(kind) => Some(kind),
        }
    }
}

/// 连续 10 次建连验收的记分器。
///
/// * 成功：`consecutive_successes + 1`；失败：连续计数清零，
///   总尝试数照常递增，失败按 [`LoopFailureKind`] 记入分类计数；
/// * 10 次连续成功即 [`ClosedLoopTracker::is_complete`] 为真；
/// * 记分器本身不限总尝试次数：重试上限由调用方按
///   [`retry_allowed`] / [`next_backoff_ms`] 执行（每段中断
///   最多 3 次恢复尝试，见设计文档 §3.3）。
#[derive(Debug, Clone, Default)]
pub struct ClosedLoopTracker {
    records: Vec<AttemptRecord>,
    consecutive_successes: u32,
    failures_by_kind: [u32; 8],
}

impl ClosedLoopTracker {
    /// 新的空记分器。
    pub fn new() -> Self {
        Self::default()
    }

    /// 记录一次成功尝试。
    pub fn record_success(&mut self) -> AttemptRecord {
        let record = AttemptRecord {
            attempt_no: self.records.len() as u32 + 1,
            outcome: AttemptOutcome::Success,
        };
        self.records.push(record);
        self.consecutive_successes += 1;
        record
    }

    /// 记录一次失败尝试：连续成功计数清零，分类计数 +1。
    pub fn record_failure(&mut self, kind: LoopFailureKind) -> AttemptRecord {
        let record = AttemptRecord {
            attempt_no: self.records.len() as u32 + 1,
            outcome: AttemptOutcome::Failed(kind),
        };
        self.records.push(record);
        self.consecutive_successes = 0;
        self.failures_by_kind[kind_index(kind)] += 1;
        record
    }

    /// 当前连续成功次数。
    pub const fn consecutive_successes(&self) -> u32 {
        self.consecutive_successes
    }

    /// 总尝试次数（含成功与失败）。
    pub fn total_attempts(&self) -> u32 {
        self.records.len() as u32
    }

    /// 某类失败累计次数。
    pub const fn failures_of_kind(&self, kind: LoopFailureKind) -> u32 {
        self.failures_by_kind[kind_index(kind)]
    }

    /// 全部尝试记录（按尝试顺序）。
    pub fn records(&self) -> &[AttemptRecord] {
        &self.records
    }

    /// 是否达成 10 次连续成功。
    pub const fn is_complete(&self) -> bool {
        self.consecutive_successes >= CLOSED_LOOP_TARGET
    }
}

const fn kind_index(kind: LoopFailureKind) -> usize {
    match kind {
        LoopFailureKind::Network => 0,
        LoopFailureKind::Authentication => 1,
        LoopFailureKind::Capture => 2,
        LoopFailureKind::Encode => 3,
        LoopFailureKind::FirstFrameTimeout => 4,
        LoopFailureKind::Lease => 5,
        LoopFailureKind::Revocation => 6,
        LoopFailureKind::Input => 7,
    }
}

/// 恢复尝试是否仍在上限内：每段中断最多 3 次
/// （[`RECOVERY_MAX_ATTEMPTS`]，状态机契约 F-04）。
pub const fn retry_allowed(attempts_used: u32) -> bool {
    attempts_used < RECOVERY_MAX_ATTEMPTS
}

/// 第 `attempt_index` 次（从 0 开始）恢复尝试前的退避毫秒数：
/// 1 s / 2 s / 4 s；超出上限返回 `None`（不得再重试）。
pub fn next_backoff_ms(attempt_index: u32) -> Option<u64> {
    match attempt_index {
        0 => Some(RECOVERY_BACKOFF_MS[0]),
        1 => Some(RECOVERY_BACKOFF_MS[1]),
        2 => Some(RECOVERY_BACKOFF_MS[2]),
        _ => None,
    }
}

/// 首帧截止点：进入 `TransportReady` 的时刻 + 15 秒。
pub const fn first_frame_deadline_ms(transport_ready_at_ms: u64) -> u64 {
    transport_ready_at_ms.saturating_add(FIRST_FRAME_TIMEOUT_MS)
}

/// 首帧是否已超时：`now >= deadline` 即超时（六计时器统一定义
/// 的边界语义：达到边界即过期）。
pub const fn first_frame_timed_out(now_ms: u64, deadline_ms: u64) -> bool {
    now_ms >= deadline_ms
}

/// 租约是否仍有效：`now < deadline` 才有效；`None` 表示尚未签发
/// 租约，视为无效（无租约不得输入）。
pub const fn lease_valid(now_ms: u64, lease_deadline_ms: Option<u64>) -> bool {
    match lease_deadline_ms {
        Some(deadline) => now_ms < deadline,
        None => false,
    }
}

/// 租约签发后的到期点：签发时刻 + 最长 30 秒。
pub const fn lease_deadline_ms(issued_at_ms: u64) -> u64 {
    issued_at_ms.saturating_add(LEASE_MAX_MS)
}

/// 输入是否允许：三者缺一不可——会话处于 `InputReady`、租约
/// 未过期、授权快照授予该输入对应的能力。`capability_granted`
/// 由调用方按授权快照（`Session::authorize_action` / 快照
/// `grants`）求值后传入；本函数不做鉴别，只做联动判定。
pub const fn input_allowed(
    state: SessionState,
    now_ms: u64,
    lease_deadline_ms: Option<u64>,
    capability_granted: bool,
) -> bool {
    matches!(state, SessionState::InputReady)
        && lease_valid(now_ms, lease_deadline_ms)
        && capability_granted
}

/// 桌面采集→编码管线模型（设计文档 §2.2）。
///
/// 模型只记录“采集到了帧没有、编码出了帧没有、首帧见到了没有”：
/// 采集失败与编码失败都不产生帧、不推进帧序号；只有采集成功且
/// 编码成功才产出一帧，`frames_produced` +1，首帧为 `frame_seq 0`。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DesktopPipeline {
    frames_produced: u64,
    capture_failures: u64,
    encode_failures: u64,
    first_frame_seen: bool,
}

impl DesktopPipeline {
    /// 新的空管线。
    pub fn new() -> Self {
        Self::default()
    }

    /// 采集一步：成功返回 `Ok(())`；失败记一次采集失败并返回
    /// [`LoopFailureKind::Capture`]，不产帧。
    pub fn capture(&mut self, ok: bool) -> Result<(), LoopFailureKind> {
        if ok {
            Ok(())
        } else {
            self.capture_failures += 1;
            Err(LoopFailureKind::Capture)
        }
    }

    /// 编码一步（仅在采集成功后调用）：成功产出一帧；失败记一次
    /// 编码失败并返回 [`LoopFailureKind::Encode`]，不产帧。
    pub fn encode(&mut self, ok: bool) -> Result<u64, LoopFailureKind> {
        if ok {
            let seq = self.frames_produced;
            self.frames_produced += 1;
            self.first_frame_seen = true;
            Ok(seq)
        } else {
            self.encode_failures += 1;
            Err(LoopFailureKind::Encode)
        }
    }

    /// 已产出帧数（即下一帧的 `frame_seq`）。
    pub const fn frames_produced(&self) -> u64 {
        self.frames_produced
    }

    /// 采集失败累计次数。
    pub const fn capture_failures(&self) -> u64 {
        self.capture_failures
    }

    /// 编码失败累计次数。
    pub const fn encode_failures(&self) -> u64 {
        self.encode_failures
    }

    /// 是否已产出首帧（`frame_seq 0`）。
    pub const fn first_frame_seen(&self) -> bool {
        self.first_frame_seen
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ten_consecutive_successes_complete_the_loop() {
        let mut tracker = ClosedLoopTracker::new();
        for _ in 0..9 {
            tracker.record_success();
            assert!(!tracker.is_complete());
        }
        tracker.record_success();
        assert!(tracker.is_complete());
        assert_eq!(tracker.consecutive_successes(), 10);
        assert_eq!(tracker.total_attempts(), 10);
    }

    #[test]
    fn one_failure_resets_the_consecutive_count() {
        let mut tracker = ClosedLoopTracker::new();
        for _ in 0..9 {
            tracker.record_success();
        }
        let record = tracker.record_failure(LoopFailureKind::Capture);
        assert_eq!(record.attempt_no, 10);
        assert_eq!(record.failure_kind(), Some(LoopFailureKind::Capture));
        assert_eq!(tracker.consecutive_successes(), 0);
        assert!(!tracker.is_complete());
        assert_eq!(tracker.failures_of_kind(LoopFailureKind::Capture), 1);
        assert_eq!(tracker.failures_of_kind(LoopFailureKind::Network), 0);
        assert_eq!(tracker.total_attempts(), 10);
        // 失败后须重新攒满 10 次连续成功。
        for _ in 0..10 {
            tracker.record_success();
        }
        assert!(tracker.is_complete());
        assert_eq!(tracker.total_attempts(), 20);
    }

    #[test]
    fn failure_kinds_are_counted_separately() {
        let mut tracker = ClosedLoopTracker::new();
        tracker.record_failure(LoopFailureKind::Network);
        tracker.record_failure(LoopFailureKind::Authentication);
        tracker.record_failure(LoopFailureKind::Encode);
        tracker.record_failure(LoopFailureKind::FirstFrameTimeout);
        assert_eq!(tracker.failures_of_kind(LoopFailureKind::Network), 1);
        assert_eq!(tracker.failures_of_kind(LoopFailureKind::Authentication), 1);
        assert_eq!(tracker.failures_of_kind(LoopFailureKind::Encode), 1);
        assert_eq!(
            tracker.failures_of_kind(LoopFailureKind::FirstFrameTimeout),
            1
        );
        assert_eq!(tracker.failures_of_kind(LoopFailureKind::Lease), 0);
        assert_eq!(tracker.failures_of_kind(LoopFailureKind::Revocation), 0);
        assert_eq!(tracker.failures_of_kind(LoopFailureKind::Input), 0);
    }

    #[test]
    fn retry_backoff_is_1s_2s_4s_then_exhausted() {
        assert!(retry_allowed(0));
        assert!(retry_allowed(2));
        assert!(!retry_allowed(3));
        assert!(!retry_allowed(4));
        assert_eq!(next_backoff_ms(0), Some(1_000));
        assert_eq!(next_backoff_ms(1), Some(2_000));
        assert_eq!(next_backoff_ms(2), Some(4_000));
        assert_eq!(next_backoff_ms(3), None);
    }

    #[test]
    fn first_frame_timeout_boundary_is_inclusive() {
        let deadline = first_frame_deadline_ms(1_000);
        assert_eq!(deadline, 1_000 + FIRST_FRAME_TIMEOUT_MS);
        assert!(!first_frame_timed_out(deadline - 1, deadline));
        assert!(first_frame_timed_out(deadline, deadline));
        assert!(first_frame_timed_out(deadline + 1, deadline));
    }

    #[test]
    fn lease_validity_boundary_is_inclusive() {
        let deadline = lease_deadline_ms(0);
        assert_eq!(deadline, LEASE_MAX_MS);
        assert!(lease_valid(LEASE_MAX_MS - 1, Some(deadline)));
        assert!(!lease_valid(LEASE_MAX_MS, Some(deadline)));
        assert!(!lease_valid(0, None));
    }

    #[test]
    fn input_allowed_needs_state_lease_and_capability() {
        let deadline = Some(lease_deadline_ms(0));
        assert!(input_allowed(
            SessionState::InputReady,
            1_000,
            deadline,
            true
        ));
        assert!(!input_allowed(
            SessionState::FirstFrame,
            1_000,
            deadline,
            true
        ));
        assert!(!input_allowed(
            SessionState::TransportLost,
            1_000,
            deadline,
            true
        ));
        assert!(!input_allowed(
            SessionState::InputReady,
            LEASE_MAX_MS,
            deadline,
            true
        ));
        assert!(!input_allowed(SessionState::InputReady, 1_000, None, true));
        assert!(!input_allowed(
            SessionState::InputReady,
            1_000,
            deadline,
            false
        ));
    }

    #[test]
    fn pipeline_failures_produce_no_frame() {
        let mut pipeline = DesktopPipeline::new();
        assert_eq!(pipeline.capture(false), Err(LoopFailureKind::Capture));
        assert_eq!(pipeline.encode(false), Err(LoopFailureKind::Encode));
        assert_eq!(pipeline.frames_produced(), 0);
        assert!(!pipeline.first_frame_seen());
        assert_eq!(pipeline.capture_failures(), 1);
        assert_eq!(pipeline.encode_failures(), 1);
        pipeline.capture(true).unwrap();
        assert_eq!(pipeline.encode(true), Ok(0));
        assert_eq!(pipeline.encode(true), Ok(1));
        assert_eq!(pipeline.frames_produced(), 2);
        assert!(pipeline.first_frame_seen());
    }
}
