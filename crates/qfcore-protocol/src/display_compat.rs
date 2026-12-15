//! 多屏与 DPI 基础兼容模型（Sprint 05 P0-5）。
//!
//! 本模块是**纯数学模型**，不是真实显示实现：它不调用任何 OS
//! 显示枚举接口（Windows 上不调用 `EnumDisplayMonitors` / DXGI
//! `EnumOutputs`）、不读取真实 DPI、不做真实指针注入、不做真实
//! 文件拖放。模型通过不通过，不能证明任何真机上的多屏、DPI 或
//! 拖放行为已完成；真机验收状态一律 `NOT_EXECUTED`，见
//! `docs/DISPLAY-COMPAT-v1.md` §8（G3 Windows 真机闭环仍 BLOCKED
//! 的直接后果）。
//!
//! 模型覆盖的范围（与设计文档各节对应）：
//! * 多屏枚举快照：[`DisplaySet`]（显示集合的一次快照，带代次
//!   [`DisplaySet::generation`]；快照内显示矩形以半开区间
//!   `[origin, origin + size)` 描述，边沿重合允许、内部重叠拒绝；
//!   镜像／复制模式不在 v1 模型内，见设计文档 §2.4）；
//! * DPI 感知坐标换算：[`Scale`] 以约分后的有理数表示缩放比
//!   （如 150% = 3/2），物理像素与逻辑像素只在**同一显示器内**
//!   换算，跨屏换算必须经过虚拟屏物理坐标中转
//!   （[`DisplaySet::logical_to_logical`]）；舍入为半向上取整，
//!   往返误差上界 1 物理像素（[`DisplaySet::to_logical`]）；
//! * 跨屏文件拖放落点语义：[`DisplaySet::resolve_drop`] 只做几何
//!   落点判定（落在某显示器内／落在屏间缝隙）；落点坐标只是
//!   选择目标显示器的界面依据，不是授权信号——拖放能否放行仍
//!   须过 G3 §3 的会话门（`InputReady`＋租约＋能力），见设计
//!   文档 §6。
//!
//! 术语复用（不自造冲突术语）：`frame_seq` / `input_seq`、
//! `InputReady`、租约沿用 G3 设计文档
//! (`docs/G3-WINDOWS-DESKTOP-CLOSED-LOOP-v1.md` §2、§3)；本模块
//! 不新设定时器、不新设能力名。

use std::fmt;

/// 显示器在一次枚举快照内的稳定编号。
///
/// 只是快照内的顺序编号，不是硬件句柄、不是设备路径；同一台
/// 机器两次枚举的编号未必相同，调用方不得把编号当作跨快照的
/// 持久标识（设计文档 §2.2）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DisplayId(pub u32);

impl DisplayId {
    /// 编号的数值。
    pub const fn as_u32(self) -> u32 {
        self.0
    }
}

impl fmt::Display for DisplayId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "display:{}", self.0)
    }
}

/// 虚拟屏物理坐标点：以主显示器左上角为原点 (0, 0) 的物理像素。
///
/// 主显示器左边的显示器会出现负坐标，这是合法值；坐标是否落在
/// 某台显示器内由 [`DisplaySet::display_at`] 判定。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PhysicalPoint {
    /// 横坐标（物理像素，可为负）。
    pub x: i32,
    /// 纵坐标（物理像素，可为负）。
    pub y: i32,
}

/// 某台显示器内的逻辑坐标点：以该显示器左上角为原点的逻辑像素。
///
/// 逻辑坐标离开所属显示器即无定义——跨屏比较逻辑坐标是未定义
/// 行为，必须先经 [`DisplaySet::logical_to_logical`] 换算
/// （设计文档 §4.3）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LogicalPoint {
    /// 横坐标（逻辑像素，`>= 0`）。
    pub x: i32,
    /// 纵坐标（逻辑像素，`>= 0`）。
    pub y: i32,
}

/// DPI 缩放比：以约分后的有理数 `num / den` 表示。
///
/// 100% = 1/1，125% = 5/4，150% = 3/2，175% = 7/4，200% = 2/1。
/// 用有理数而不用浮点数：换算结果可复现、无平台浮点差异。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Scale {
    /// 分子（约分后，`> 0`）。
    pub num: u32,
    /// 分母（约分后，`> 0`）。
    pub den: u32,
}

/// 缩放比非法的原因。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScaleError {
    /// 分子为 0。
    ZeroNumerator,
    /// 分母为 0。
    ZeroDenominator,
}

impl ScaleError {
    /// 稳定字符串（验收记录用）。
    pub const fn as_str(self) -> &'static str {
        match self {
            ScaleError::ZeroNumerator => "ZERO_NUMERATOR",
            ScaleError::ZeroDenominator => "ZERO_DENOMINATOR",
        }
    }
}

impl fmt::Display for ScaleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::error::Error for ScaleError {}

const fn gcd(mut a: u32, mut b: u32) -> u32 {
    while b != 0 {
        let r = a % b;
        a = b;
        b = r;
    }
    a
}

impl Scale {
    /// 以 `num / den` 构造缩放比，自动约分；分子分母为 0 时拒绝。
    pub fn new(num: u32, den: u32) -> Result<Self, ScaleError> {
        if num == 0 {
            return Err(ScaleError::ZeroNumerator);
        }
        if den == 0 {
            return Err(ScaleError::ZeroDenominator);
        }
        let g = gcd(num, den);
        Ok(Self {
            num: num / g,
            den: den / g,
        })
    }

    /// 以百分比构造缩放比，如 `from_percent(150)` = 3/2；`0` 拒绝。
    pub fn from_percent(percent: u32) -> Result<Self, ScaleError> {
        Self::new(percent, 100)
    }

    /// 100%（无缩放）。
    pub const fn unity() -> Self {
        Self { num: 1, den: 1 }
    }

    /// 对应的 DPI 值（96 为 100% 的基准），半向上取整。
    pub fn dpi(self) -> u32 {
        let v = (96u64 * self.num as u64 + self.den as u64 / 2) / self.den as u64;
        u32::try_from(v).unwrap_or(u32::MAX)
    }
}

/// 单台显示器的快照描述。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DisplayInfo {
    /// 快照内的编号（[`DisplaySet`] 内唯一）。
    pub id: DisplayId,
    /// 在虚拟屏中的左上角横坐标（物理像素，可为负）。
    pub origin_x: i32,
    /// 在虚拟屏中的左上角纵坐标（物理像素，可为负）。
    pub origin_y: i32,
    /// 物理宽度（像素，`> 0`）。
    pub width_px: u32,
    /// 物理高度（像素，`> 0`）。
    pub height_px: u32,
    /// 本显示器的 DPI 缩放比。
    pub scale: Scale,
}

impl DisplayInfo {
    /// 该显示器矩形的右边界（半开区间，不含），`origin_x + width`。
    ///
    /// 用 `i64` 表示：`i32::MAX + u32::MAX` 会超出 `i32`。
    pub fn right(&self) -> i64 {
        self.origin_x as i64 + self.width_px as i64
    }

    /// 该显示器矩形的下边界（半开区间，不含）。
    pub fn bottom(&self) -> i64 {
        self.origin_y as i64 + self.height_px as i64
    }

    /// 物理点是否落在该显示器内（半开区间）。
    pub fn contains(&self, point: PhysicalPoint) -> bool {
        let x = point.x as i64;
        let y = point.y as i64;
        x >= self.origin_x as i64
            && x < self.right()
            && y >= self.origin_y as i64
            && y < self.bottom()
    }

    /// 本显示器内可表示的逻辑坐标个数（宽／高方向）。
    ///
    /// 逻辑宽度 = `floor((width_px - 1) * den / num) + 1`，即
    /// 经 [`DisplaySet::to_physical`] 舍入后仍落在屏内的逻辑坐标
    /// 数量；合法逻辑横坐标为 `0 .. logical_width`。
    pub fn logical_width(&self) -> i32 {
        let w = (self.width_px as i128 - 1) * self.scale.den as i128 / self.scale.num as i128 + 1;
        i32::try_from(w).unwrap_or(i32::MAX)
    }

    /// 见 [`DisplayInfo::logical_width`]（高方向）。
    pub fn logical_height(&self) -> i32 {
        let h = (self.height_px as i128 - 1) * self.scale.den as i128 / self.scale.num as i128 + 1;
        i32::try_from(h).unwrap_or(i32::MAX)
    }
}

/// 坐标换算被拒绝的原因。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoordinateError {
    /// 物理点不在指定的显示器内。
    OutsideDisplay,
    /// 逻辑点不在指定的显示器逻辑范围内。
    OutsideLogicalRange,
    /// 快照中没有该编号的显示器。
    UnknownDisplay,
    /// 换算结果超出 `i32` 坐标范围。
    OutOfRange,
}

impl CoordinateError {
    /// 稳定字符串（验收记录用）。
    pub const fn as_str(self) -> &'static str {
        match self {
            CoordinateError::OutsideDisplay => "OUTSIDE_DISPLAY",
            CoordinateError::OutsideLogicalRange => "OUTSIDE_LOGICAL_RANGE",
            CoordinateError::UnknownDisplay => "UNKNOWN_DISPLAY",
            CoordinateError::OutOfRange => "OUT_OF_RANGE",
        }
    }
}

impl fmt::Display for CoordinateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::error::Error for CoordinateError {}

/// 显示集合快照非法的原因。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DisplaySetError {
    /// 快照为空：至少要有一台显示器。
    Empty,
    /// 两个显示器共用同一编号。
    DuplicateId,
    /// 没有原点在 (0, 0) 的主显示器。
    MissingPrimary,
    /// 某台显示器的宽或高为 0。
    NonPositiveSize,
    /// 两台显示器的矩形内部重叠（边沿重合不算重叠）。
    OverlappingDisplays,
    /// 缩放比非法。
    InvalidScale(ScaleError),
}

impl DisplaySetError {
    /// 稳定字符串（验收记录用）。
    pub const fn as_str(self) -> &'static str {
        match self {
            DisplaySetError::Empty => "EMPTY",
            DisplaySetError::DuplicateId => "DUPLICATE_ID",
            DisplaySetError::MissingPrimary => "MISSING_PRIMARY",
            DisplaySetError::NonPositiveSize => "NON_POSITIVE_SIZE",
            DisplaySetError::OverlappingDisplays => "OVERLAPPING_DISPLAYS",
            DisplaySetError::InvalidScale(_) => "INVALID_SCALE",
        }
    }
}

impl fmt::Display for DisplaySetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::error::Error for DisplaySetError {}

impl From<ScaleError> for DisplaySetError {
    fn from(err: ScaleError) -> Self {
        DisplaySetError::InvalidScale(err)
    }
}

/// 虚拟屏的外包矩形（半开区间）：全部显示器的并集边界。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct VirtualBounds {
    /// 最小横坐标（含）。
    pub min_x: i32,
    /// 最小纵坐标（含）。
    pub min_y: i32,
    /// 最大横坐标（不含）。
    pub max_x: i32,
    /// 最大纵坐标（不含）。
    pub max_y: i32,
}

impl VirtualBounds {
    /// 外包宽度（物理像素）。
    pub fn width(&self) -> i64 {
        self.max_x as i64 - self.min_x as i64
    }

    /// 外包高度（物理像素）。
    pub fn height(&self) -> i64 {
        self.max_y as i64 - self.min_y as i64
    }
}

/// 拖放落点的几何判定结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DropResolution {
    /// 落点在该显示器内（几何上可落下；能否放行另由会话门决定）。
    OnDisplay(DisplayId),
    /// 落点在屏间缝隙：不属于任何显示器，拖放不得开始、无文件副作用。
    Gap,
}

/// 一次多屏枚举的快照：显示器集合＋代次。
///
/// * 快照是不可变的：显示器插拔或 DPI 变化产生新快照，代次 +1
///   （[`DisplaySet::replacing`]）；旧快照算出的坐标不得拿到新
///   快照上用（设计文档 §5.2）；代次到 `u64::MAX` 时
///   [`DisplaySet::replacing`] 返回 `None`，拒绝回绕。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisplaySet {
    displays: Vec<DisplayInfo>,
    generation: u64,
}

impl DisplaySet {
    /// 以显示器列表构造快照（代次为 1），并校验快照不变式：
    ///
    /// 1. 至少一台显示器；
    /// 2. 编号唯一；
    /// 3. 宽高均 `> 0`；
    /// 4. 恰有一台主显示器：原点在 (0, 0)；
    /// 5. 任意两台矩形内部不重叠（边沿重合允许）。
    pub fn new(displays: Vec<DisplayInfo>) -> Result<Self, DisplaySetError> {
        if displays.is_empty() {
            return Err(DisplaySetError::Empty);
        }
        let mut primary = 0;
        for (i, d) in displays.iter().enumerate() {
            if d.width_px == 0 || d.height_px == 0 {
                return Err(DisplaySetError::NonPositiveSize);
            }
            if d.origin_x == 0 && d.origin_y == 0 {
                primary += 1;
            }
            for other in displays.iter().skip(i + 1) {
                if d.id == other.id {
                    return Err(DisplaySetError::DuplicateId);
                }
                if rects_overlap(d, other) {
                    return Err(DisplaySetError::OverlappingDisplays);
                }
            }
        }
        if primary != 1 {
            return Err(DisplaySetError::MissingPrimary);
        }
        Ok(Self {
            displays,
            generation: 1,
        })
    }

    /// 保留显示器列表，把代次改成对端宣布的值。
    ///
    /// [`DisplaySet::new`] 的代次固定为 1。热插拔通知已经带了代次，
    /// 控制端要原样记下，不能再从 1 另起。`0` 拒绝（代次从 1 起），
    /// 不改列表。
    pub fn with_generation(mut self, generation: u64) -> Option<Self> {
        if generation == 0 {
            None
        } else {
            self.generation = generation;
            Some(self)
        }
    }

    /// 本快照的代次（从 1 开始）。
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// 快照内的显示器数量。
    pub fn len(&self) -> usize {
        self.displays.len()
    }

    /// 快照是否为空（构造时已保证非空，恒为 `false`）。
    pub fn is_empty(&self) -> bool {
        self.displays.is_empty()
    }

    /// 快照内全部显示器（枚举顺序）。
    // Used by agent/controller; the protocol test that includes
    // this file by path does not call it.
    #[allow(dead_code)]
    pub fn displays(&self) -> &[DisplayInfo] {
        &self.displays
    }

    /// 按编号取显示器；无此编号返回 `None`。
    pub fn display(&self, id: DisplayId) -> Option<&DisplayInfo> {
        self.displays.iter().find(|d| d.id == id)
    }

    /// 主显示器（原点在 (0, 0) 的那台；构造时已保证恰有一台）。
    pub fn primary(&self) -> &DisplayInfo {
        self.displays
            .iter()
            .find(|d| d.origin_x == 0 && d.origin_y == 0)
            .expect("DisplaySet::new guarantees exactly one primary display")
    }

    /// 物理点落在快照内哪台显示器上；落在屏间缝隙返回 `None`。
    ///
    /// 矩形用半开区间判定：两台显示器共用的边沿只属于边沿右侧／
    /// 下侧的那台，判定结果唯一（构造时已保证内部不重叠）。
    pub fn display_at(&self, point: PhysicalPoint) -> Option<&DisplayInfo> {
        self.displays.iter().find(|d| d.contains(point))
    }

    /// 全部显示器的虚拟屏外包矩形。
    pub fn virtual_bounds(&self) -> VirtualBounds {
        let mut min_x = i32::MAX;
        let mut min_y = i32::MAX;
        let mut max_x = i32::MIN;
        let mut max_y = i32::MIN;
        for d in &self.displays {
            min_x = min_x.min(d.origin_x);
            min_y = min_y.min(d.origin_y);
            max_x = max_x.max(i32::try_from(d.right()).unwrap_or(i32::MAX));
            max_y = max_y.max(i32::try_from(d.bottom()).unwrap_or(i32::MAX));
        }
        VirtualBounds {
            min_x,
            min_y,
            max_x,
            max_y,
        }
    }

    /// 物理坐标 → 同显示器的逻辑坐标。
    ///
    /// 点必须在该显示器内（否则 [`CoordinateError::OutsideDisplay`]）；
    /// 换算用屏内偏移量（恒 `>= 0`）做半向上取整：
    /// `logical = (offset * den + num / 2) / num`。
    pub fn to_logical(
        &self,
        id: DisplayId,
        point: PhysicalPoint,
    ) -> Result<LogicalPoint, CoordinateError> {
        let d = self.display(id).ok_or(CoordinateError::UnknownDisplay)?;
        if !d.contains(point) {
            return Err(CoordinateError::OutsideDisplay);
        }
        let ox = (point.x as i128 - d.origin_x as i128) * d.scale.den as i128;
        let oy = (point.y as i128 - d.origin_y as i128) * d.scale.den as i128;
        let x = round_half_up_div(ox, d.scale.num as i128)?;
        let y = round_half_up_div(oy, d.scale.num as i128)?;
        Ok(LogicalPoint { x, y })
    }

    /// 逻辑坐标 → 同显示器的物理坐标。
    ///
    /// 逻辑点必须在该显示器的逻辑范围内（否则
    /// [`CoordinateError::OutsideLogicalRange`]）；换算同样半向上
    /// 取整：`offset = (logical * num + den / 2) / den`。
    /// 注意往返：`to_physical(to_logical(p))` 与 `p` 最多差 1 物理
    /// 像素（设计文档 §4.4），不得断言逐像素相等。
    pub fn to_physical(
        &self,
        id: DisplayId,
        point: LogicalPoint,
    ) -> Result<PhysicalPoint, CoordinateError> {
        let d = self.display(id).ok_or(CoordinateError::UnknownDisplay)?;
        if point.x < 0
            || point.y < 0
            || point.x >= d.logical_width()
            || point.y >= d.logical_height()
        {
            return Err(CoordinateError::OutsideLogicalRange);
        }
        let ox = point.x as i128 * d.scale.num as i128;
        let oy = point.y as i128 * d.scale.num as i128;
        let dx = round_half_up_div(ox, d.scale.den as i128)?;
        let dy = round_half_up_div(oy, d.scale.den as i128)?;
        let x = d.origin_x as i128 + dx as i128;
        let y = d.origin_y as i128 + dy as i128;
        Ok(PhysicalPoint {
            x: i32::try_from(x).map_err(|_| CoordinateError::OutOfRange)?,
            y: i32::try_from(y).map_err(|_| CoordinateError::OutOfRange)?,
        })
    }

    /// 逻辑坐标跨屏换算：源显示器的逻辑坐标 → 目标显示器的逻辑坐标。
    ///
    /// 唯一合法路径是经虚拟屏物理坐标中转（物理 → 目标逻辑）；
    /// 两屏逻辑坐标直接相减／直接比较是未定义行为（设计文档 §4.3）。
    pub fn logical_to_logical(
        &self,
        from: DisplayId,
        point: LogicalPoint,
        to: DisplayId,
    ) -> Result<LogicalPoint, CoordinateError> {
        let physical = self.to_physical(from, point)?;
        self.to_logical(to, physical)
    }

    /// 拖放落点的几何判定：落点在某台显示器内，或在屏间缝隙。
    ///
    /// 只判定几何，不判定授权：`OnDisplay` 不等于“允许放下”，
    /// 放行仍须过 G3 §3 的会话门（设计文档 §6）。
    pub fn resolve_drop(&self, point: PhysicalPoint) -> DropResolution {
        match self.display_at(point) {
            Some(d) => DropResolution::OnDisplay(d.id),
            None => DropResolution::Gap,
        }
    }

    /// 以新显示器列表产生下一代快照（代次 +1）。
    ///
    /// 代次已到 `u64::MAX` 时返回 `None`（拒绝回绕）；新列表仍须
    /// 通过 [`DisplaySet::new`] 的全部校验，校验失败返回 `Err`。
    pub fn replacing(
        &self,
        displays: Vec<DisplayInfo>,
    ) -> Option<Result<DisplaySet, DisplaySetError>> {
        let next = self.generation.checked_add(1)?;
        match DisplaySet::new(displays) {
            Ok(mut set) => {
                set.generation = next;
                Some(Ok(set))
            }
            Err(err) => Some(Err(err)),
        }
    }
}

/// 两矩形（半开区间）内部是否重叠；边沿重合不算重叠。
///
/// 用 `i64` 算右／下边界：`i32` 原点加 `u32` 宽高不会超出 `i64`。
fn rects_overlap(a: &DisplayInfo, b: &DisplayInfo) -> bool {
    (a.origin_x as i64) < b.right()
        && (b.origin_x as i64) < a.right()
        && (a.origin_y as i64) < b.bottom()
        && (b.origin_y as i64) < a.bottom()
}
/// 半向上取整除法：`value / divisor`，`value >= 0`，`divisor > 0`。
///
/// 结果超出 `i32` 时返回 [`CoordinateError::OutOfRange`]。
fn round_half_up_div(value: i128, divisor: i128) -> Result<i32, CoordinateError> {
    debug_assert!(
        value >= 0,
        "round_half_up_div requires a non-negative value"
    );
    debug_assert!(divisor > 0, "round_half_up_div requires a positive divisor");
    let q = (value + divisor / 2) / divisor;
    i32::try_from(q).map_err(|_| CoordinateError::OutOfRange)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn primary_100() -> DisplayInfo {
        DisplayInfo {
            id: DisplayId(0),
            origin_x: 0,
            origin_y: 0,
            width_px: 1920,
            height_px: 1080,
            scale: Scale::unity(),
        }
    }

    fn secondary_150_right() -> DisplayInfo {
        DisplayInfo {
            id: DisplayId(1),
            origin_x: 1920,
            origin_y: 0,
            width_px: 1920,
            height_px: 1080,
            scale: Scale::from_percent(150).unwrap(),
        }
    }

    fn left_negative_125() -> DisplayInfo {
        DisplayInfo {
            id: DisplayId(2),
            origin_x: -1280,
            origin_y: 0,
            width_px: 1280,
            height_px: 1024,
            scale: Scale::from_percent(125).unwrap(),
        }
    }

    #[test]
    fn s05_scale_reduces_and_rejects_zero() {
        assert_eq!(Scale::new(150, 100).unwrap(), Scale::new(3, 2).unwrap());
        assert_eq!(Scale::new(96, 96).unwrap(), Scale::unity());
        assert_eq!(Scale::new(0, 2), Err(ScaleError::ZeroNumerator));
        assert_eq!(Scale::new(2, 0), Err(ScaleError::ZeroDenominator));
        assert_eq!(Scale::from_percent(0), Err(ScaleError::ZeroNumerator));
    }

    #[test]
    fn s05_scale_dpi_values() {
        assert_eq!(Scale::unity().dpi(), 96);
        assert_eq!(Scale::from_percent(125).unwrap().dpi(), 120);
        assert_eq!(Scale::from_percent(150).unwrap().dpi(), 144);
        assert_eq!(Scale::from_percent(175).unwrap().dpi(), 168);
        assert_eq!(Scale::from_percent(200).unwrap().dpi(), 192);
    }

    #[test]
    fn s05_to_logical_100_125_150_200_percent() {
        let set = DisplaySet::new(vec![
            primary_100(),
            DisplayInfo {
                id: DisplayId(1),
                origin_x: 1920,
                origin_y: 0,
                width_px: 1000,
                height_px: 1000,
                scale: Scale::from_percent(125).unwrap(),
            },
            DisplayInfo {
                id: DisplayId(2),
                origin_x: 2920,
                origin_y: 0,
                width_px: 1000,
                height_px: 1000,
                scale: Scale::from_percent(150).unwrap(),
            },
            DisplayInfo {
                id: DisplayId(3),
                origin_x: 3920,
                origin_y: 0,
                width_px: 1000,
                height_px: 1000,
                scale: Scale::from_percent(200).unwrap(),
            },
        ])
        .unwrap();
        // 100%：恒等。
        assert_eq!(
            set.to_logical(DisplayId(0), PhysicalPoint { x: 1919, y: 1079 }),
            Ok(LogicalPoint { x: 1919, y: 1079 })
        );
        // 125%：屏内偏移 999 物理像素 -> 799 逻辑像素（半向上取整）。
        assert_eq!(
            set.to_logical(DisplayId(1), PhysicalPoint { x: 2919, y: 999 }),
            Ok(LogicalPoint { x: 799, y: 799 })
        );
        // 150%：屏内偏移 999 物理像素 -> 666 逻辑像素；偏移 750 -> 500。
        assert_eq!(
            set.to_logical(DisplayId(2), PhysicalPoint { x: 3919, y: 750 }),
            Ok(LogicalPoint { x: 666, y: 500 })
        );
        // 200%：屏内偏移 999 物理像素 -> 500 逻辑像素。
        assert_eq!(
            set.to_logical(DisplayId(3), PhysicalPoint { x: 4919, y: 999 }),
            Ok(LogicalPoint { x: 500, y: 500 })
        );
    }

    #[test]
    fn s05_rounding_is_half_up() {
        // 150% 下屏内偏移 1 物理像素：1 * 2 / 3 = 0.666… -> 1（半向上）；
        // 偏移 0 -> 0；偏移 3 -> 2（整除）。
        let set = DisplaySet::new(vec![primary_100(), secondary_150_right()]).unwrap();
        assert_eq!(
            set.to_logical(DisplayId(1), PhysicalPoint { x: 1921, y: 0 }),
            Ok(LogicalPoint { x: 1, y: 0 })
        );
        assert_eq!(
            set.to_logical(DisplayId(1), PhysicalPoint { x: 1920, y: 0 }),
            Ok(LogicalPoint { x: 0, y: 0 })
        );
        assert_eq!(
            set.to_logical(DisplayId(1), PhysicalPoint { x: 1923, y: 0 }),
            Ok(LogicalPoint { x: 2, y: 0 })
        );
    }

    #[test]
    fn s05_display_compat_round_trip_bound_one_px() {
        // 150% 屏：逐个物理点往返，误差恒 <= 1 物理像素（设计文档 §4.4）。
        let set = DisplaySet::new(vec![primary_100(), secondary_150_right()]).unwrap();
        for x in (1920..3840).step_by(7) {
            for y in (0..1080).step_by(13) {
                let p = PhysicalPoint { x, y };
                let logical = set.to_logical(DisplayId(1), p).unwrap();
                let back = set.to_physical(DisplayId(1), logical).unwrap();
                assert!(
                    (back.x - p.x).abs() <= 1 && (back.y - p.y).abs() <= 1,
                    "round-trip drift > 1px at {p:?} -> {logical:?} -> {back:?}"
                );
            }
        }
    }

    #[test]
    fn s05_logical_size_bounds() {
        // 1920 物理像素 @150%：逻辑宽度 = floor(1919 * 2 / 3) + 1 = 1280。
        assert_eq!(secondary_150_right().logical_width(), 1280);
        assert_eq!(secondary_150_right().logical_height(), 720);
        assert_eq!(primary_100().logical_width(), 1920);
        assert_eq!(primary_100().logical_height(), 1080);
    }

    #[test]
    fn s05_to_physical_rejects_outside_logical_range() {
        let set = DisplaySet::new(vec![primary_100(), secondary_150_right()]).unwrap();
        // 150% 屏逻辑宽度 1280：x=1280 越界。
        assert_eq!(
            set.to_physical(DisplayId(1), LogicalPoint { x: 1280, y: 0 }),
            Err(CoordinateError::OutsideLogicalRange)
        );
        assert_eq!(
            set.to_physical(DisplayId(1), LogicalPoint { x: -1, y: 0 }),
            Err(CoordinateError::OutsideLogicalRange)
        );
        // 边界内最大逻辑点可换算，且落在屏内。
        let p = set
            .to_physical(DisplayId(1), LogicalPoint { x: 1279, y: 719 })
            .unwrap();
        assert!(
            secondary_150_right().contains(p),
            "max logical maps inside: {p:?}"
        );
    }

    #[test]
    fn s05_unknown_display_and_outside_display_rejected() {
        let set = DisplaySet::new(vec![primary_100()]).unwrap();
        assert_eq!(
            set.to_logical(DisplayId(9), PhysicalPoint { x: 0, y: 0 }),
            Err(CoordinateError::UnknownDisplay)
        );
        assert_eq!(
            set.to_physical(DisplayId(9), LogicalPoint { x: 0, y: 0 }),
            Err(CoordinateError::UnknownDisplay)
        );
        // 物理点 (1920, 0) 不在 1920 宽的主屏内（半开区间右边界不含）。
        assert_eq!(
            set.to_logical(DisplayId(0), PhysicalPoint { x: 1920, y: 0 }),
            Err(CoordinateError::OutsideDisplay)
        );
    }

    #[test]
    fn s05_display_set_rejects_empty_duplicate_missing_primary() {
        assert_eq!(DisplaySet::new(vec![]), Err(DisplaySetError::Empty));
        let single = DisplaySet::new(vec![primary_100()]).unwrap();
        assert!(!single.is_empty());
        assert_eq!(single.len(), 1);
        assert_eq!(single.primary().id.as_u32(), 0);
        assert_eq!(
            DisplaySet::new(vec![primary_100(), primary_100()]),
            Err(DisplaySetError::DuplicateId)
        );
        // 无主屏（没有原点 (0, 0) 的显示器）。
        assert_eq!(
            DisplaySet::new(vec![DisplayInfo {
                id: DisplayId(0),
                origin_x: 1920,
                origin_y: 0,
                width_px: 1920,
                height_px: 1080,
                scale: Scale::unity(),
            }]),
            Err(DisplaySetError::MissingPrimary)
        );
        // 两台主屏（两个原点 (0, 0)）同样拒绝。
        assert_eq!(
            DisplaySet::new(vec![
                primary_100(),
                DisplayInfo {
                    id: DisplayId(1),
                    origin_x: 0,
                    origin_y: 0,
                    width_px: 800,
                    height_px: 600,
                    scale: Scale::unity(),
                },
            ]),
            Err(DisplaySetError::OverlappingDisplays)
        );
    }

    #[test]
    fn s05_display_set_rejects_zero_size_and_overlap() {
        assert_eq!(
            DisplaySet::new(vec![DisplayInfo {
                id: DisplayId(0),
                origin_x: 0,
                origin_y: 0,
                width_px: 0,
                height_px: 1080,
                scale: Scale::unity(),
            }]),
            Err(DisplaySetError::NonPositiveSize)
        );
        // 内部重叠（副屏左移 1 像素压进主屏）拒绝。
        assert_eq!(
            DisplaySet::new(vec![
                primary_100(),
                DisplayInfo {
                    id: DisplayId(1),
                    origin_x: 1919,
                    origin_y: 0,
                    width_px: 1920,
                    height_px: 1080,
                    scale: Scale::unity(),
                },
            ]),
            Err(DisplaySetError::OverlappingDisplays)
        );
    }

    #[test]
    fn s05_edge_touching_allowed_and_half_open_edge_belongs_right() {
        let set = DisplaySet::new(vec![primary_100(), secondary_150_right()]).unwrap();
        // 共用边沿 x=1920 只属于右侧屏。
        assert_eq!(
            set.display_at(PhysicalPoint { x: 1919, y: 0 })
                .map(|d| d.id),
            Some(DisplayId(0))
        );
        assert_eq!(
            set.display_at(PhysicalPoint { x: 1920, y: 0 })
                .map(|d| d.id),
            Some(DisplayId(1))
        );
    }

    #[test]
    fn s05_negative_origin_display_and_gap() {
        let set = DisplaySet::new(vec![primary_100(), left_negative_125()]).unwrap();
        // 负坐标显示器内的点合法。
        assert_eq!(
            set.display_at(PhysicalPoint { x: -1, y: 500 })
                .map(|d| d.id),
            Some(DisplayId(2))
        );
        assert_eq!(
            set.to_logical(DisplayId(2), PhysicalPoint { x: -1280, y: 0 }),
            Ok(LogicalPoint { x: 0, y: 0 })
        );
        // 两屏之间无缝隙（-1280..0 与 0..1920 紧贴），屏外点是缝隙。
        assert_eq!(set.display_at(PhysicalPoint { x: 1920, y: 0 }), None);
        assert_eq!(
            set.resolve_drop(PhysicalPoint { x: 1920, y: 0 }),
            DropResolution::Gap
        );
        let bounds = set.virtual_bounds();
        assert_eq!(
            (bounds.min_x, bounds.min_y, bounds.max_x, bounds.max_y),
            (-1280, 0, 1920, 1080)
        );
    }

    #[test]
    fn s05_logical_to_logical_requires_physical_transit() {
        let set = DisplaySet::new(vec![primary_100(), secondary_150_right()]).unwrap();
        // 副屏逻辑 (0, 0) 对应物理 (1920, 0)，不在主屏内 -> 拒绝。
        assert_eq!(
            set.logical_to_logical(DisplayId(1), LogicalPoint { x: 0, y: 0 }, DisplayId(0)),
            Err(CoordinateError::OutsideDisplay)
        );
        // 同屏换算恒等。
        assert_eq!(
            set.logical_to_logical(DisplayId(0), LogicalPoint { x: 100, y: 200 }, DisplayId(0)),
            Ok(LogicalPoint { x: 100, y: 200 })
        );
    }

    #[test]
    fn s05_replacing_bumps_generation_and_validates() {
        let set = DisplaySet::new(vec![primary_100(), secondary_150_right()]).unwrap();
        let next = set
            .replacing(vec![primary_100()])
            .expect("generation has room")
            .expect("single primary display is valid");
        assert_eq!(next.generation(), 2);
        assert_eq!(set.generation(), 1);
        // 非法新快照：拒绝，不产生新代次。
        assert_eq!(
            set.replacing(vec![]).expect("generation has room"),
            Err(DisplaySetError::Empty)
        );
        let stamped = next
            .clone()
            .with_generation(9)
            .expect("non-zero generation");
        assert_eq!(stamped.generation(), 9);
        assert_eq!(stamped.displays(), next.displays());
        assert!(next.with_generation(0).is_none());
    }

    #[test]
    fn s05_error_strings_are_stable() {
        assert_eq!(ScaleError::ZeroNumerator.as_str(), "ZERO_NUMERATOR");
        assert_eq!(CoordinateError::OutOfRange.as_str(), "OUT_OF_RANGE");
        assert_eq!(DisplaySetError::MissingPrimary.as_str(), "MISSING_PRIMARY");
        assert_eq!(format!("{}", DisplayId(3)), "display:3");
    }
}
