//! Sprint 05 P0-5：多屏与 DPI 基础兼容，模型验证（集成测试）。
//!
//! 纯数学模型验证：零 OS 调用、零真机调用、零网络调用。真机行为
//! 一律 NOT_EXECUTED（见 `docs/DISPLAY-COMPAT-v1.md` §8），本文件
//! 的通过不代表任何真机多屏／DPI 行为成立。
//!
//! 注意：本文件用 `#[path]` 直接包含
//! `../src/display_compat.rs`，而不走 `qfcore_protocol::display_compat`。
//! 原因是共享工作树里的 `crates/qfcore-protocol/src/lib.rs` 当前带有
//! 其他并行线（P0-2／P0-4）未提交的改动，P0-5 不代他人暂存或提交
//! `lib.rs`；合线时协调人只需在 `lib.rs` 加一行
//! `pub mod display_compat;`，本文件的 `#[path]` 行即可删去。

#[path = "../src/display_compat.rs"]
mod display_compat;

use display_compat::{
    CoordinateError, DisplayId, DisplayInfo, DisplaySet, DisplaySetError, DropResolution,
    LogicalPoint, PhysicalPoint, Scale, ScaleError,
};

/// 两屏混合 DPI 场景（集成测试共用）：
///
/// * 屏 0（主屏）：原点 (0, 0)，1920×1080，100%；
/// * 屏 1：紧贴主屏右侧，原点 (1920, 0)，2560×1440，200%；
/// * 两屏之间无缝隙；屏 1 下方 (1920..4480, y >= 1440) 是缝隙区
///   的一部分（主屏只有 1080 高）。
fn mixed_dpi_set() -> DisplaySet {
    DisplaySet::new(vec![
        DisplayInfo {
            id: DisplayId(0),
            origin_x: 0,
            origin_y: 0,
            width_px: 1920,
            height_px: 1080,
            scale: Scale::unity(),
        },
        DisplayInfo {
            id: DisplayId(1),
            origin_x: 1920,
            origin_y: 0,
            width_px: 2560,
            height_px: 1440,
            scale: Scale::from_percent(200).unwrap(),
        },
    ])
    .unwrap()
}

#[test]
fn s05_mixed_dpi_primary_and_bounds() {
    let set = mixed_dpi_set();
    assert_eq!(set.len(), 2);
    assert_eq!(set.generation(), 1);
    assert_eq!(set.primary().id, DisplayId(0));
    let bounds = set.virtual_bounds();
    assert_eq!(
        (bounds.min_x, bounds.min_y, bounds.max_x, bounds.max_y),
        (0, 0, 4480, 1440)
    );
    assert_eq!((bounds.width(), bounds.height()), (4480, 1440));
}

#[test]
fn s05_mixed_dpi_pointer_path_stays_continuous_across_boundary() {
    // 指针沿 y=500 从主屏横穿到副屏：物理坐标连续递增，所属显示器
    // 在 x=1920 处恰好切换，且共用边沿只属于右侧屏（半开区间）。
    let set = mixed_dpi_set();
    let path = [1919, 1920, 1921, 3000, 4479];
    let owners: Vec<Option<DisplayId>> = path
        .iter()
        .map(|&x| set.display_at(PhysicalPoint { x, y: 500 }).map(|d| d.id))
        .collect();
    assert_eq!(
        owners,
        [
            Some(DisplayId(0)),
            Some(DisplayId(1)),
            Some(DisplayId(1)),
            Some(DisplayId(1)),
            Some(DisplayId(1)),
        ]
    );
}

#[test]
fn s05_mixed_dpi_logical_values_differ_per_display_same_physical() {
    // 同一物理点 (1920, 0) 是副屏逻辑原点；主屏上不存在该物理点。
    // 跨屏换算必须经物理坐标中转：主屏逻辑 (1919, 500) 没有等价的
    // 副屏逻辑坐标（物理点不在副屏内），换算拒绝而非静默平移。
    let set = mixed_dpi_set();
    assert_eq!(
        set.to_logical(DisplayId(1), PhysicalPoint { x: 1920, y: 0 }),
        Ok(LogicalPoint { x: 0, y: 0 })
    );
    assert_eq!(
        set.to_logical(DisplayId(0), PhysicalPoint { x: 1920, y: 0 }),
        Err(CoordinateError::OutsideDisplay)
    );
    assert_eq!(
        set.logical_to_logical(DisplayId(0), LogicalPoint { x: 1919, y: 500 }, DisplayId(1)),
        Err(CoordinateError::OutsideDisplay)
    );
}

#[test]
fn s05_mixed_dpi_cross_display_logical_round_trip() {
    // 副屏逻辑 (640, 360) -> 物理 (1920+1280, 720) -> 主屏逻辑：
    // 物理点 (3200, 720) 不在主屏内，换算拒绝；反向在屏内时成立：
    // 副屏物理 (3200, 720) 对应副屏逻辑 (640, 360)，往返一致。
    let set = mixed_dpi_set();
    let logical = LogicalPoint { x: 640, y: 360 };
    let physical = set.to_physical(DisplayId(1), logical).unwrap();
    assert_eq!(physical, PhysicalPoint { x: 3200, y: 720 });
    assert_eq!(set.to_logical(DisplayId(1), physical), Ok(logical));
    assert_eq!(
        set.logical_to_logical(DisplayId(1), logical, DisplayId(0)),
        Err(CoordinateError::OutsideDisplay)
    );
}

#[test]
fn s05_drop_landing_on_each_display_and_in_gap() {
    let set = mixed_dpi_set();
    // 落在主屏内。
    assert_eq!(
        set.resolve_drop(PhysicalPoint { x: 100, y: 100 }),
        DropResolution::OnDisplay(DisplayId(0))
    );
    // 落在副屏内。
    assert_eq!(
        set.resolve_drop(PhysicalPoint { x: 4000, y: 1000 }),
        DropResolution::OnDisplay(DisplayId(1))
    );
    // 落在副屏下方、主屏右侧的缝隙：y=1440 已是副屏下沿（半开区间不含）。
    assert_eq!(
        set.resolve_drop(PhysicalPoint { x: 3000, y: 1440 }),
        DropResolution::Gap
    );
    // 虚拟屏之外的点同样是缝隙。
    assert_eq!(
        set.resolve_drop(PhysicalPoint { x: -10, y: 100 }),
        DropResolution::Gap
    );
}

#[test]
fn s05_snapshot_generation_increments_on_replace() {
    let set = mixed_dpi_set();
    let next = set
        .replacing(vec![DisplayInfo {
            id: DisplayId(0),
            origin_x: 0,
            origin_y: 0,
            width_px: 1920,
            height_px: 1080,
            scale: Scale::from_percent(125).unwrap(),
        }])
        .expect("generation 1 can be replaced")
        .expect("single 100%-scale display is a valid snapshot");
    assert_eq!(next.generation(), 2);
    assert_eq!(next.primary().scale, Scale::from_percent(125).unwrap());
    // 旧快照不受影响：代次仍为 1。
    assert_eq!(set.generation(), 1);
}

#[test]
fn s05_snapshot_replace_rejects_invalid_layout() {
    let set = mixed_dpi_set();
    // 新快照缺少主屏（无原点 (0, 0) 的显示器）时拒绝。
    let rejected = set
        .replacing(vec![DisplayInfo {
            id: DisplayId(0),
            origin_x: 1920,
            origin_y: 0,
            width_px: 1920,
            height_px: 1080,
            scale: Scale::unity(),
        }])
        .expect("generation 1 can be replaced");
    assert_eq!(rejected, Err(DisplaySetError::MissingPrimary));
}

#[test]
fn s05_scale_from_percent_and_dpi_values() {
    assert_eq!(Scale::from_percent(100).unwrap(), Scale::unity());
    assert_eq!(Scale::from_percent(150).unwrap(), Scale::new(3, 2).unwrap());
    assert_eq!(Scale::from_percent(150).unwrap().dpi(), 144);
    assert_eq!(Scale::from_percent(125).unwrap().dpi(), 120);
    assert_eq!(Scale::from_percent(0), Err(ScaleError::ZeroNumerator));
}
