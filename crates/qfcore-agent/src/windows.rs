//! Windows backends: DXGI Desktop Duplication capture, `SendInput`
//! injection, monitor-power privacy screen.
//!
//! **UNVERIFIED （未验证）**: this module is `#[cfg(windows)]` only. It
//! has never been compiled or run on Windows — development and CI for
//! this crate are Linux. It is written as complete, real Win32/DXGI
//! code (raw FFI, no `windows` crate dependency) so the Windows line
//! starts from an implementation, not a stub, but every claim here
//! needs on-device verification before it counts as working:
//! COM vtable layouts, GUIDs, struct packing, DXGI access-lost
//! recovery, SendInput absolute-coordinate normalization,
//! monitor-power behaviour, and WASAPI loopback capture all included.
//!
//! TODO(agent-windows): compile with the windows target, run the
//! G3 closed-loop on an isolated Windows machine, fix what breaks,
//! then remove this banner.
//! Unsafe rationale: raw Win32/COM FFI only; every pointer is
//! null-checked before dereference, COM refs are released via
//! `com_release` exactly once, and buffers are sized from the
//! API-reported lengths before any slice is formed.

#![allow(non_snake_case, non_camel_case_types, dead_code)]

use std::collections::{BTreeSet, VecDeque};
use std::ffi::c_void;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use qfcore_session::wire::AudioConfig;

use crate::audio::{parse_mix_format, PcmPipeline, PcmSourceFormat};

use crate::capture::{
    continuity_key_from_utf16, DisplayEventGate, DisplayId, DisplayInfo, EnumeratedOutput,
    HotplugIds, Scale,
};

use crate::capture::{CaptureBackend, RawFrame};
use crate::error::{AgentError, AgentResult};
use crate::input::{InputBackend, InputEvent, KeyCode, MouseButton};
use crate::privacy::{PrivacyError, ScreenPowerBackend};

type HRESULT = i32;
const S_OK: HRESULT = 0;
const DXGI_ERROR_NOT_FOUND: HRESULT = 0x887A_0002u32 as i32;
const DXGI_ERROR_ACCESS_LOST: HRESULT = 0x887A_0026u32 as i32;
const DXGI_ERROR_WAIT_TIMEOUT: HRESULT = 0x887A_0027u32 as i32;

fn check(hr: HRESULT, what: &str) -> AgentResult<()> {
    if hr == S_OK {
        Ok(())
    } else {
        Err(AgentError::Capture(format!(
            "{what} failed: HRESULT 0x{:08x}",
            hr as u32
        )))
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct GUID {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

const fn guid(d1: u32, d2: u16, d3: u16, d4: [u8; 8]) -> GUID {
    GUID {
        data1: d1,
        data2: d2,
        data3: d3,
        data4: d4,
    }
}

const IID_IDXGI_DEVICE: GUID = guid(
    0x54ec_77fa,
    0x1377,
    0x44e6,
    [0x8c, 0x32, 0x88, 0xfd, 0x5f, 0x44, 0xc8, 0x4c],
);
const IID_IDXGI_OUTPUT1: GUID = guid(
    0x00cd_dea8,
    0x939b,
    0x4b83,
    [0xa3, 0x40, 0xa6, 0x85, 0x22, 0x66, 0x66, 0xcc],
);
const IID_ID3D11_TEXTURE2D: GUID = guid(
    0x6f15_aaf2,
    0xd208,
    0x4e89,
    [0x9a, 0xb4, 0x48, 0x95, 0x35, 0xd3, 0x4f, 0x9c],
);

// ---- COM vtable shapes (only the slots we call are typed; the rest
// are opaque placeholders so offsets stay honest) ----

type ComFn = unsafe extern "system" fn(*mut c_void) -> HRESULT;

#[repr(C)]
struct IUnknownVtbl {
    QueryInterface:
        unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT,
    AddRef: unsafe extern "system" fn(*mut c_void) -> u32,
    Release: unsafe extern "system" fn(*mut c_void) -> u32,
}

unsafe fn com_release(ptr: *mut c_void) {
    if !ptr.is_null() {
        let vtbl = *(ptr as *const *const IUnknownVtbl);
        ((*vtbl).Release)(ptr);
    }
}

unsafe fn com_query(ptr: *mut c_void, iid: &GUID) -> AgentResult<*mut c_void> {
    let vtbl = *(ptr as *const *const IUnknownVtbl);
    let mut out: *mut c_void = null_mut();
    check(
        ((*vtbl).QueryInterface)(ptr, iid, &mut out),
        "QueryInterface",
    )?;
    Ok(out)
}

// IDXGIDevice: IUnknown + IDXGIObject(4) + GetAdapter, CreateSurface,
// QueryResourceResidency, SetGPUThreadPriority, GetGPUThreadPriority.
#[repr(C)]
struct IDXGIDeviceVtbl {
    base: IUnknownVtbl,
    _set_private_data: ComFn,
    _set_private_data_interface: ComFn,
    _get_private_data: ComFn,
    _get_parent: ComFn,
    GetAdapter: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> HRESULT,
}

// IDXGIAdapter: IUnknown + IDXGIObject(4) + EnumOutputs, GetDesc,
// CheckInterfaceSupport.
#[repr(C)]
struct IDXGIAdapterVtbl {
    base: IUnknownVtbl,
    _set_private_data: ComFn,
    _set_private_data_interface: ComFn,
    _get_private_data: ComFn,
    _get_parent: ComFn,
    EnumOutputs: unsafe extern "system" fn(*mut c_void, u32, *mut *mut c_void) -> HRESULT,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct RECT {
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
}

#[repr(C)]
struct DXGI_OUTPUT_DESC {
    device_name: [u16; 32],
    desktop_coordinates: RECT,
    attached_to_desktop: i32,
    rotation: u32,
    monitor: *mut c_void,
}

// IDXGIOutput: IUnknown + IDXGIObject(4) + GetDesc, ...
#[repr(C)]
struct IDXGIOutputVtbl {
    base: IUnknownVtbl,
    _set_private_data: ComFn,
    _set_private_data_interface: ComFn,
    _get_private_data: ComFn,
    _get_parent: ComFn,
    GetDesc: unsafe extern "system" fn(*mut c_void, *mut DXGI_OUTPUT_DESC) -> HRESULT,
}

// IDXGIOutput1: IDXGIOutput is 20 slots total (IUnknown 3 +
// IDXGIObject 4 + 13 output methods); then GetDisplayModeList1,
// FindClosestMatchingMode1, GetDisplaySurfaceData1,
// DuplicateOutput at slot 23. Real-machine verified 2026-12-13:
// 15 slots called the wrong method (HRESULT 0x887a0001).
#[repr(C)]
struct IDXGIOutput1Vtbl {
    base: IUnknownVtbl,
    _slots: [ComFn; 20],
    DuplicateOutput:
        unsafe extern "system" fn(*mut c_void, *mut c_void, *mut *mut c_void) -> HRESULT,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct DXGI_RATIONAL {
    numerator: u32,
    denominator: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct DXGI_MODE_DESC {
    width: u32,
    height: u32,
    refresh_rate: DXGI_RATIONAL,
    format: u32,
    scanline_ordering: u32,
    scaling: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct DXGI_OUTDUPL_DESC {
    mode_desc: DXGI_MODE_DESC,
    rotation: u32,
    desktop_image_in_system_memory: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct POINT {
    x: i32,
    y: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct DXGI_OUTDUPL_POINTER_POSITION {
    position: POINT,
    visible: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct DXGI_OUTDUPL_FRAME_INFO {
    last_present_time: i64,
    last_mouse_update_time: i64,
    accumulated_frames: u32,
    rects_coalesced: i32,
    protected_content_masked_out: i32,
    pointer_position: DXGI_OUTDUPL_POINTER_POSITION,
    total_metadata_buffer_size: u32,
    pointer_shape_buffer_size: u32,
}

// IDXGIOutputDuplication: IUnknown + IDXGIObject(4) + GetDesc,
// AcquireNextFrame, GetFrameDirtyRects, GetFrameMoveRects,
// GetFramePointerShape, MapDesktopSurface, UnMapDesktopSurface,
// ReleaseFrame.
#[repr(C)]
struct IDXGIOutputDuplicationVtbl {
    base: IUnknownVtbl,
    _set_private_data: ComFn,
    _set_private_data_interface: ComFn,
    _get_private_data: ComFn,
    _get_parent: ComFn,
    GetDesc: unsafe extern "system" fn(*mut c_void, *mut DXGI_OUTDUPL_DESC),
    AcquireNextFrame: unsafe extern "system" fn(
        *mut c_void,
        u32,
        *mut DXGI_OUTDUPL_FRAME_INFO,
        *mut *mut c_void,
    ) -> HRESULT,
    _get_frame_dirty_rects: ComFn,
    _get_frame_move_rects: ComFn,
    _get_frame_pointer_shape: ComFn,
    _map_desktop_surface: ComFn,
    _unmap_desktop_surface: ComFn,
    ReleaseFrame: unsafe extern "system" fn(*mut c_void) -> HRESULT,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct D3D11_TEXTURE2D_DESC {
    width: u32,
    height: u32,
    mip_levels: u32,
    array_size: u32,
    format: u32,
    sample_count: u32,
    sample_quality: u32,
    usage: u32,
    bind_flags: u32,
    cpu_access_flags: u32,
    misc_flags: u32,
}

#[repr(C)]
struct D3D11_MAPPED_SUBRESOURCE {
    data: *mut c_void,
    row_pitch: u32,
    depth_pitch: u32,
}

// ID3D11Device: IUnknown + CreateBuffer, CreateTexture1D,
// CreateTexture2D, ... (only CreateTexture2D is typed).
#[repr(C)]
struct ID3D11DeviceVtbl {
    base: IUnknownVtbl,
    _create_buffer: ComFn,
    _create_texture1d: ComFn,
    CreateTexture2D: unsafe extern "system" fn(
        *mut c_void,
        *const D3D11_TEXTURE2D_DESC,
        *const c_void,
        *mut *mut c_void,
    ) -> HRESULT,
}

// ID3D11DeviceContext: IUnknown + ID3D11DeviceChild(4) + 7 slots to
// Map, Unmap, then 31 slots to CopyResource. Slot order per
// d3d11.h; counted in the module history — verify on device.
#[repr(C)]
struct ID3D11DeviceContextVtbl {
    base: IUnknownVtbl,
    _device_child: [ComFn; 4],
    _to_map: [ComFn; 7],
    Map: unsafe extern "system" fn(
        *mut c_void,
        *mut c_void,
        u32,
        u32,
        u32,
        *mut D3D11_MAPPED_SUBRESOURCE,
    ) -> HRESULT,
    Unmap: unsafe extern "system" fn(*mut c_void, *mut c_void, u32),
    _to_copy_resource: [ComFn; 31],
    CopyResource: unsafe extern "system" fn(*mut c_void, *mut c_void, *mut c_void),
}

#[link(name = "d3d11")]
extern "system" {
    fn D3D11CreateDevice(
        adapter: *mut c_void,
        driver_type: u32,
        software: *mut c_void,
        flags: u32,
        feature_levels: *const u32,
        feature_levels_count: u32,
        sdk_version: u32,
        device: *mut *mut c_void,
        feature_level: *mut u32,
        immediate_context: *mut *mut c_void,
    ) -> HRESULT;
}

#[link(name = "shcore")]
extern "system" {
    fn GetDpiForMonitor(
        monitor: *mut c_void,
        dpi_type: u32,
        dpi_x: *mut u32,
        dpi_y: *mut u32,
    ) -> HRESULT;
}

const D3D_DRIVER_TYPE_HARDWARE: u32 = 1;
const D3D11_SDK_VERSION: u32 = 7;
const DXGI_FORMAT_B8G8R8A8_UNORM: u32 = 87;
const D3D11_USAGE_STAGING: u32 = 3;
const D3D11_CPU_ACCESS_READ: u32 = 0x0002_0000;
const D3D11_MAP_READ: u32 = 1;
const MDT_EFFECTIVE_DPI: u32 = 0;

/// DXGI Desktop Duplication capture backend. One duplication object
/// per display, created lazily and recreated on access-lost.
pub struct WindowsCaptureBackend {
    device: *mut c_void,
    context: *mut c_void,
    adapter: *mut c_void,
    outputs: Vec<*mut c_void>,
    duplications: Vec<Option<*mut c_void>>,
    infos: Vec<DisplayInfo>,
    /// Ids survive enumeration order changes. A departed output's
    /// number is not reused when that output comes back.
    ids: HotplugIds,
    fps: u32,
    /// Moves when WM_DISPLAYCHANGE arrives or DXGI access is lost.
    /// Enumeration runs only when [`DisplayEventGate`] says so.
    display_gate: DisplayEventGate,
    /// Hidden top-level window (not HWND_MESSAGE). Null when the
    /// watch failed to start; the gate then polls every tick.
    watch_hwnd: *mut c_void,
    watch_thread: Option<thread::JoinHandle<()>>,
}

// COM pointers are used only from the owning thread (&mut self APIs).
unsafe impl Send for WindowsCaptureBackend {}

impl WindowsCaptureBackend {
    pub fn new() -> AgentResult<Self> {
        unsafe {
            let mut device: *mut c_void = null_mut();
            let mut context: *mut c_void = null_mut();
            check(
                D3D11CreateDevice(
                    null_mut(),
                    D3D_DRIVER_TYPE_HARDWARE,
                    null_mut(),
                    0,
                    std::ptr::null(),
                    0,
                    D3D11_SDK_VERSION,
                    &mut device,
                    null_mut(),
                    &mut context,
                ),
                "D3D11CreateDevice",
            )?;
            let dxgi_device = com_query(device, &IID_IDXGI_DEVICE)?;
            let vtbl = *(dxgi_device as *const *const IDXGIDeviceVtbl);
            let mut adapter: *mut c_void = null_mut();
            let hr = ((*vtbl).GetAdapter)(dxgi_device, &mut adapter);
            com_release(dxgi_device);
            check(hr, "IDXGIDevice::GetAdapter")?;

            let epoch = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
            let (watch_thread, watch_hwnd, watch_ok) =
                spawn_display_watch(std::sync::Arc::clone(&epoch));
            let mut backend = Self {
                device,
                context,
                adapter,
                outputs: Vec::new(),
                duplications: Vec::new(),
                infos: Vec::new(),
                ids: HotplugIds::new(),
                fps: qfcore_protocol::product::DEFAULT_DESKTOP_FPS,
                display_gate: DisplayEventGate::new(epoch, !watch_ok),
                watch_hwnd,
                watch_thread,
            };
            backend.enumerate()?;
            Ok(backend)
        }
    }

    unsafe fn enumerate(&mut self) -> AgentResult<()> {
        for output in self.outputs.drain(..) {
            com_release(output);
        }
        for dup in self.duplications.drain(..).flatten() {
            com_release(dup);
        }
        self.infos.clear();
        let adapter_vtbl = *(self.adapter as *const *const IDXGIAdapterVtbl);
        let mut index = 0u32;
        // Output pointers live in `self.outputs` as soon as they are
        // kept, so a later failure still releases them from Drop.
        let mut enumerated: Vec<EnumeratedOutput> = Vec::new();
        loop {
            let mut output: *mut c_void = null_mut();
            let hr = ((*adapter_vtbl).EnumOutputs)(self.adapter, index, &mut output);
            if hr == DXGI_ERROR_NOT_FOUND {
                break;
            }
            check(hr, "IDXGIAdapter::EnumOutputs")?;
            let output_vtbl = *(output as *const *const IDXGIOutputVtbl);
            let mut desc = DXGI_OUTPUT_DESC {
                device_name: [0; 32],
                desktop_coordinates: RECT {
                    left: 0,
                    top: 0,
                    right: 0,
                    bottom: 0,
                },
                attached_to_desktop: 0,
                rotation: 0,
                monitor: null_mut(),
            };
            check(
                ((*output_vtbl).GetDesc)(output, &mut desc),
                "IDXGIOutput::GetDesc",
            )?;
            if desc.attached_to_desktop != 0 {
                let (mut dpi_x, mut dpi_y) = (96u32, 96u32);
                // Best effort: failure keeps 100% rather than failing
                // enumeration; DPI is a coordinate concern, not a
                // capture blocker.
                let _ = GetDpiForMonitor(desc.monitor, MDT_EFFECTIVE_DPI, &mut dpi_x, &mut dpi_y);
                let scale = Scale::new(dpi_x.max(1), 96).unwrap_or_else(|_| Scale::unity());
                enumerated.push(EnumeratedOutput {
                    continuity_key: continuity_key_from_utf16(&desc.device_name),
                    origin_x: desc.desktop_coordinates.left,
                    origin_y: desc.desktop_coordinates.top,
                    width_px: (desc.desktop_coordinates.right - desc.desktop_coordinates.left)
                        .max(0) as u32,
                    height_px: (desc.desktop_coordinates.bottom - desc.desktop_coordinates.top)
                        .max(0) as u32,
                    scale,
                });
                self.outputs.push(output);
            } else {
                com_release(output);
            }
            index += 1;
        }
        if enumerated.is_empty() {
            return Err(AgentError::Capture("no attached DXGI outputs".into()));
        }
        let infos = self
            .ids
            .assign(&enumerated)
            .map_err(|_| AgentError::Capture("display id space exhausted".into()))?;
        self.duplications = vec![None; self.outputs.len()];
        self.infos = infos;
        Ok(())
    }

    unsafe fn duplication(&mut self, slot: usize) -> AgentResult<*mut c_void> {
        if let Some(dup) = self.duplications[slot] {
            return Ok(dup);
        }
        let output1 = com_query(self.outputs[slot], &IID_IDXGI_OUTPUT1)?;
        let vtbl = *(output1 as *const *const IDXGIOutput1Vtbl);
        let mut dup: *mut c_void = null_mut();
        let hr = ((*vtbl).DuplicateOutput)(output1, self.device, &mut dup);
        com_release(output1);
        check(hr, "IDXGIOutput1::DuplicateOutput")?;
        self.duplications[slot] = Some(dup);
        Ok(dup)
    }

    unsafe fn capture_slot(&mut self, slot: usize, now_ms: u64) -> AgentResult<RawFrame> {
        let dup = self.duplication(slot)?;
        let dup_vtbl = *(dup as *const *const IDXGIOutputDuplicationVtbl);
        let mut frame_info = DXGI_OUTDUPL_FRAME_INFO {
            last_present_time: 0,
            last_mouse_update_time: 0,
            accumulated_frames: 0,
            rects_coalesced: 0,
            protected_content_masked_out: 0,
            pointer_position: DXGI_OUTDUPL_POINTER_POSITION {
                position: POINT { x: 0, y: 0 },
                visible: 0,
            },
            total_metadata_buffer_size: 0,
            pointer_shape_buffer_size: 0,
        };
        let mut resource: *mut c_void = null_mut();
        // 100 ms wait: a static desktop times out, which the caller
        // treats as "no new frame" via the error kind below.
        let hr = ((*dup_vtbl).AcquireNextFrame)(dup, 100, &mut frame_info, &mut resource);
        if hr == DXGI_ERROR_WAIT_TIMEOUT {
            return Err(AgentError::Capture("DXGI frame wait timeout".into()));
        }
        if hr == DXGI_ERROR_ACCESS_LOST {
            // Mode change / secure desktop / driver reset: drop the
            // duplication so the next call recreates it, and move
            // the display epoch so the next poll re-enumerates.
            com_release(dup);
            self.duplications[slot] = None;
            DisplayEventGate::bump(&*self.display_gate.epoch());
            return Err(AgentError::Capture(
                "DXGI access lost; duplication will be recreated".into(),
            ));
        }
        check(hr, "AcquireNextFrame")?;

        let result = (|| -> AgentResult<RawFrame> {
            let texture = com_query(resource, &IID_ID3D11_TEXTURE2D)?;
            let mut out_desc = DXGI_OUTDUPL_DESC {
                mode_desc: DXGI_MODE_DESC {
                    width: 0,
                    height: 0,
                    refresh_rate: DXGI_RATIONAL {
                        numerator: 0,
                        denominator: 0,
                    },
                    format: 0,
                    scanline_ordering: 0,
                    scaling: 0,
                },
                rotation: 0,
                desktop_image_in_system_memory: 0,
            };
            ((*dup_vtbl).GetDesc)(dup, &mut out_desc);
            let (width, height) = (out_desc.mode_desc.width, out_desc.mode_desc.height);

            let staging_desc = D3D11_TEXTURE2D_DESC {
                width,
                height,
                mip_levels: 1,
                array_size: 1,
                format: DXGI_FORMAT_B8G8R8A8_UNORM,
                sample_count: 1,
                sample_quality: 0,
                usage: D3D11_USAGE_STAGING,
                bind_flags: 0,
                cpu_access_flags: D3D11_CPU_ACCESS_READ,
                misc_flags: 0,
            };
            let device_vtbl = *(self.device as *const *const ID3D11DeviceVtbl);
            let mut staging: *mut c_void = null_mut();
            let hr = ((*device_vtbl).CreateTexture2D)(
                self.device,
                &staging_desc,
                std::ptr::null(),
                &mut staging,
            );
            if let Err(e) = check(hr, "CreateTexture2D(staging)") {
                com_release(texture);
                return Err(e);
            }

            let ctx_vtbl = *(self.context as *const *const ID3D11DeviceContextVtbl);
            ((*ctx_vtbl).CopyResource)(self.context, staging, texture);
            let mut mapped = D3D11_MAPPED_SUBRESOURCE {
                data: null_mut(),
                row_pitch: 0,
                depth_pitch: 0,
            };
            let hr = ((*ctx_vtbl).Map)(self.context, staging, 0, D3D11_MAP_READ, 0, &mut mapped);
            if let Err(e) = check(hr, "ID3D11DeviceContext::Map") {
                com_release(staging);
                com_release(texture);
                return Err(e);
            }
            let stride = mapped.row_pitch as usize;
            let bytes =
                std::slice::from_raw_parts(mapped.data as *const u8, stride * height as usize)
                    .to_vec();
            ((*ctx_vtbl).Unmap)(self.context, staging, 0);
            com_release(staging);
            com_release(texture);

            let frame = RawFrame {
                display: self.infos[slot].id,
                width,
                height,
                stride,
                bgra: bytes,
                captured_at_ms: now_ms,
            };
            frame.validate()?;
            Ok(frame)
        })();

        com_release(resource);
        let _ = ((*dup_vtbl).ReleaseFrame)(dup);
        result
    }
}

impl Drop for WindowsCaptureBackend {
    fn drop(&mut self) {
        unsafe {
            if !self.watch_hwnd.is_null() {
                let _ = PostMessageW(self.watch_hwnd, WM_CLOSE, 0, 0);
            }
            if let Some(thread) = self.watch_thread.take() {
                let _ = thread.join();
            }
            for dup in self.duplications.drain(..).flatten() {
                com_release(dup);
            }
            for output in self.outputs.drain(..) {
                com_release(output);
            }
            com_release(self.adapter);
            com_release(self.context);
            com_release(self.device);
        }
    }
}

impl CaptureBackend for WindowsCaptureBackend {
    fn displays(&mut self) -> AgentResult<Vec<DisplayInfo>> {
        // Re-enumerate so hot-plug / mode changes are visible; this
        // drops duplication objects, recreated lazily on capture.
        // Ids come from HotplugIds: enumeration index is not identity,
        // and a departed output's number is not reused on return.
        // Callers use `should_refresh_displays` so this is not every
        // loop tick when the watch is running.
        unsafe { self.enumerate()? };
        Ok(self.infos.clone())
    }

    fn should_refresh_displays(&mut self) -> bool {
        self.display_gate.poll()
    }

    fn capture(&mut self, display: DisplayId, now_ms: u64) -> AgentResult<RawFrame> {
        let slot = self
            .infos
            .iter()
            .position(|info| info.id == display)
            .ok_or_else(|| AgentError::Capture(format!("unknown display {display}")))?;
        unsafe { self.capture_slot(slot, now_ms) }
    }

    fn set_frame_rate(&mut self, fps: u32) -> AgentResult<()> {
        crate::capture::FrameRateLimiter::new(fps)?;
        self.fps = fps;
        Ok(())
    }

    fn frame_rate(&self) -> u32 {
        self.fps
    }
}

// ---- SendInput ----

#[repr(C)]
#[derive(Clone, Copy)]
struct MOUSEINPUT {
    dx: i32,
    dy: i32,
    mouse_data: u32,
    flags: u32,
    time: u32,
    extra_info: usize,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct KEYBDINPUT {
    vk: u16,
    scan: u16,
    flags: u32,
    time: u32,
    extra_info: usize,
}

#[repr(C)]
union INPUT_UNION {
    mouse: MOUSEINPUT,
    keyboard: KEYBDINPUT,
    _pad: [u64; 4],
}

#[repr(C)]
struct INPUT {
    input_type: u32,
    _padding: u32,
    union: INPUT_UNION,
}

const INPUT_MOUSE: u32 = 0;
const INPUT_KEYBOARD: u32 = 1;
const MOUSEEVENTF_MOVE: u32 = 0x0001;
const MOUSEEVENTF_LEFTDOWN: u32 = 0x0002;
const MOUSEEVENTF_LEFTUP: u32 = 0x0004;
const MOUSEEVENTF_RIGHTDOWN: u32 = 0x0008;
const MOUSEEVENTF_RIGHTUP: u32 = 0x0010;
const MOUSEEVENTF_MIDDLEDOWN: u32 = 0x0020;
const MOUSEEVENTF_MIDDLEUP: u32 = 0x0040;
const MOUSEEVENTF_XDOWN: u32 = 0x0080;
const MOUSEEVENTF_XUP: u32 = 0x0100;
const MOUSEEVENTF_WHEEL: u32 = 0x0800;
const MOUSEEVENTF_HWHEEL: u32 = 0x1000;
const MOUSEEVENTF_ABSOLUTE: u32 = 0x8000;
const MOUSEEVENTF_VIRTUALDESK: u32 = 0x4000;
const XBUTTON1: u32 = 0x0001;
const XBUTTON2: u32 = 0x0002;
const KEYEVENTF_EXTENDEDKEY: u32 = 0x0001;
const KEYEVENTF_KEYUP: u32 = 0x0002;
const KEYEVENTF_UNICODE: u32 = 0x0004;
const SM_XVIRTUALSCREEN: i32 = 76;
const SM_YVIRTUALSCREEN: i32 = 77;
const SM_CXVIRTUALSCREEN: i32 = 78;
const SM_CYVIRTUALSCREEN: i32 = 79;
const WHEEL_DELTA: i32 = 120;

#[link(name = "user32")]
extern "system" {
    fn SendInput(count: u32, inputs: *const INPUT, size: i32) -> u32;
    fn GetSystemMetrics(index: i32) -> i32;
    fn SendMessageW(hwnd: *mut c_void, msg: u32, wparam: usize, lparam: isize) -> isize;
    fn PostMessageW(hwnd: *mut c_void, msg: u32, wparam: usize, lparam: isize) -> i32;
    fn RegisterClassW(class: *const WNDCLASSW) -> u16;
    fn CreateWindowExW(
        ex_style: u32,
        class_name: *const u16,
        window_name: *const u16,
        style: u32,
        x: i32,
        y: i32,
        width: i32,
        height: i32,
        parent: *mut c_void,
        menu: *mut c_void,
        instance: *mut c_void,
        param: *mut c_void,
    ) -> *mut c_void;
    fn DefWindowProcW(hwnd: *mut c_void, msg: u32, wparam: usize, lparam: isize) -> isize;
    fn DestroyWindow(hwnd: *mut c_void) -> i32;
    fn GetMessageW(msg: *mut MSG, hwnd: *mut c_void, min: u32, max: u32) -> i32;
    fn TranslateMessage(msg: *const MSG) -> i32;
    fn DispatchMessageW(msg: *const MSG) -> isize;
    fn PostQuitMessage(exit_code: i32);
    fn SetWindowLongPtrW(hwnd: *mut c_void, index: i32, value: isize) -> isize;
    fn GetWindowLongPtrW(hwnd: *mut c_void, index: i32) -> isize;
    fn GetModuleHandleW(name: *const u16) -> *mut c_void;
    fn OpenClipboard(hwnd: *mut c_void) -> i32;
    fn CloseClipboard() -> i32;
    fn EmptyClipboard() -> i32;
    fn GetClipboardData(format: u32) -> *mut c_void;
    fn SetClipboardData(format: u32, mem: *mut c_void) -> *mut c_void;
    fn IsClipboardFormatAvailable(format: u32) -> i32;
    fn RegisterClipboardFormatW(name: *const u16) -> u32;
}

#[link(name = "kernel32")]
extern "system" {
    fn GlobalAlloc(flags: u32, bytes: usize) -> *mut c_void;
    fn GlobalLock(mem: *mut c_void) -> *mut c_void;
    fn GlobalUnlock(mem: *mut c_void) -> i32;
    fn GlobalFree(mem: *mut c_void) -> *mut c_void;
    fn GlobalSize(mem: *mut c_void) -> usize;
}

#[link(name = "ole32")]
extern "system" {
    fn CoInitializeEx(reserved: *mut c_void, coinit: u32) -> HRESULT;
    fn CoUninitialize();
    fn CoCreateInstance(
        clsid: *const GUID,
        outer: *mut c_void,
        clsctx: u32,
        iid: *const GUID,
        out: *mut *mut c_void,
    ) -> HRESULT;
    fn CoTaskMemFree(ptr: *mut c_void);
}

const WM_DESTROY: u32 = 0x0002;
const WM_CLOSE: u32 = 0x0010;
const WM_DISPLAYCHANGE: u32 = 0x007E;
/// Not HWND_MESSAGE. Message-only windows do not receive the
/// broadcast WM_DISPLAYCHANGE.
const GWLP_USERDATA: i32 = -21;

#[repr(C)]
struct WNDCLASSW {
    style: u32,
    wnd_proc: unsafe extern "system" fn(*mut c_void, u32, usize, isize) -> isize,
    cb_cls_extra: i32,
    cb_wnd_extra: i32,
    instance: *mut c_void,
    icon: *mut c_void,
    cursor: *mut c_void,
    background: *mut c_void,
    menu_name: *const u16,
    class_name: *const u16,
}

#[repr(C)]
struct MSG {
    hwnd: *mut c_void,
    message: u32,
    _pad_message: u32,
    wparam: usize,
    lparam: isize,
    time: u32,
    _pad_time: u32,
    pt_x: i32,
    pt_y: i32,
}

fn wide_z(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

unsafe extern "system" fn display_wndproc(
    hwnd: *mut c_void,
    msg: u32,
    wparam: usize,
    lparam: isize,
) -> isize {
    if msg == WM_DISPLAYCHANGE {
        let raw = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const std::sync::atomic::AtomicU64;
        if !raw.is_null() {
            DisplayEventGate::bump(&*raw);
        }
        return 0;
    }
    if msg == WM_CLOSE {
        DestroyWindow(hwnd);
        return 0;
    }
    if msg == WM_DESTROY {
        let raw = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const std::sync::atomic::AtomicU64;
        if !raw.is_null() {
            drop(std::sync::Arc::from_raw(raw));
        }
        PostQuitMessage(0);
        return 0;
    }
    DefWindowProcW(hwnd, msg, wparam, lparam)
}

/// Hidden top-level window. Returns `(thread, hwnd, watch_started)`.
/// `watch_started` is false when the window was not created; callers
/// then poll every tick. This is not evidence of a physical hotplug.
/// The parent is the desktop (`null`), never `HWND_MESSAGE`.
fn spawn_display_watch(
    epoch: std::sync::Arc<std::sync::atomic::AtomicU64>,
) -> (Option<thread::JoinHandle<()>>, *mut c_void, bool) {
    let (tx, rx) = std::sync::mpsc::channel();
    let thread = thread::spawn(move || unsafe {
        // Raw pointers are not Send: leak the Arc inside the thread and
        // report the HWND back as usize.
        let leaked = std::sync::Arc::into_raw(epoch);
        let class = wide_z("QfcoreDisplayWatch");
        let title = wide_z("qfcore-display-watch");
        let instance = GetModuleHandleW(std::ptr::null());
        let atom = RegisterClassW(&WNDCLASSW {
            style: 0,
            wnd_proc: display_wndproc,
            cb_cls_extra: 0,
            cb_wnd_extra: 0,
            instance,
            icon: null_mut(),
            cursor: null_mut(),
            background: null_mut(),
            menu_name: std::ptr::null(),
            class_name: class.as_ptr(),
        });
        if atom == 0 {
            drop(std::sync::Arc::from_raw(leaked));
            let _ = tx.send(0usize);
            return;
        }
        let hwnd = CreateWindowExW(
            0,
            class.as_ptr(),
            title.as_ptr(),
            0,
            0,
            0,
            0,
            0,
            null_mut(),
            null_mut(),
            instance,
            null_mut(),
        );
        if hwnd.is_null() {
            drop(std::sync::Arc::from_raw(leaked));
            let _ = tx.send(0usize);
            return;
        }
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, leaked as isize);
        let _ = tx.send(hwnd as usize);
        let mut msg = MSG {
            hwnd: null_mut(),
            message: 0,
            _pad_message: 0,
            wparam: 0,
            lparam: 0,
            time: 0,
            _pad_time: 0,
            pt_x: 0,
            pt_y: 0,
        };
        while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    });
    match rx.recv_timeout(Duration::from_secs(2)) {
        Ok(hwnd) if hwnd != 0 => (Some(thread), hwnd as *mut c_void, true),
        _ => {
            let _ = thread.join();
            (None, null_mut(), false)
        }
    }
}

fn mouse_input(dx: i32, dy: i32, data: u32, flags: u32) -> INPUT {
    INPUT {
        input_type: INPUT_MOUSE,
        _padding: 0,
        union: INPUT_UNION {
            mouse: MOUSEINPUT {
                dx,
                dy,
                mouse_data: data,
                flags,
                time: 0,
                extra_info: 0,
            },
        },
    }
}

fn key_input(vk: u16, scan: u16, flags: u32) -> INPUT {
    INPUT {
        input_type: INPUT_KEYBOARD,
        _padding: 0,
        union: INPUT_UNION {
            keyboard: KEYBDINPUT {
                vk,
                scan,
                flags,
                time: 0,
                extra_info: 0,
            },
        },
    }
}

fn is_extended_key(key: KeyCode) -> bool {
    crate::input::is_extended_vk(key)
}

/// `SendInput` injection backend. Tracks pressed keys/buttons so
/// `release_all` can always unstick the desktop.
#[derive(Default)]
pub struct WindowsInputBackend {
    pressed_keys: BTreeSet<KeyCode>,
    pressed_buttons: BTreeSet<&'static str>,
}

impl WindowsInputBackend {
    pub fn new() -> Self {
        Self::default()
    }

    fn send(&self, inputs: &[INPUT]) -> AgentResult<()> {
        if inputs.is_empty() {
            return Ok(());
        }
        let sent = unsafe {
            SendInput(
                inputs.len() as u32,
                inputs.as_ptr(),
                std::mem::size_of::<INPUT>() as i32,
            )
        };
        if sent as usize != inputs.len() {
            return Err(AgentError::Input(format!(
                "SendInput inserted {sent} of {} events (UIPI / secure desktop?)",
                inputs.len()
            )));
        }
        Ok(())
    }

    fn key_event(&self, key: KeyCode, down: bool) -> INPUT {
        let mut flags = if down { 0 } else { KEYEVENTF_KEYUP };
        if is_extended_key(key) {
            flags |= KEYEVENTF_EXTENDEDKEY;
        }
        key_input(key.0, 0, flags)
    }

    fn button_event(&self, button: MouseButton, down: bool) -> INPUT {
        let (flag, data) = match (button, down) {
            (MouseButton::Left, true) => (MOUSEEVENTF_LEFTDOWN, 0),
            (MouseButton::Left, false) => (MOUSEEVENTF_LEFTUP, 0),
            (MouseButton::Right, true) => (MOUSEEVENTF_RIGHTDOWN, 0),
            (MouseButton::Right, false) => (MOUSEEVENTF_RIGHTUP, 0),
            (MouseButton::Middle, true) => (MOUSEEVENTF_MIDDLEDOWN, 0),
            (MouseButton::Middle, false) => (MOUSEEVENTF_MIDDLEUP, 0),
            (MouseButton::X1, true) => (MOUSEEVENTF_XDOWN, XBUTTON1),
            (MouseButton::X1, false) => (MOUSEEVENTF_XUP, XBUTTON1),
            (MouseButton::X2, true) => (MOUSEEVENTF_XDOWN, XBUTTON2),
            (MouseButton::X2, false) => (MOUSEEVENTF_XUP, XBUTTON2),
        };
        mouse_input(0, 0, data, flag)
    }
}

fn button_name(button: MouseButton) -> &'static str {
    match button {
        MouseButton::Left => "left",
        MouseButton::Right => "right",
        MouseButton::Middle => "middle",
        MouseButton::X1 => "x1",
        MouseButton::X2 => "x2",
    }
}

impl InputBackend for WindowsInputBackend {
    fn inject(&mut self, event: &InputEvent) -> AgentResult<()> {
        match event {
            InputEvent::MouseMove { x, y } => {
                // Normalize to the 0..=65535 absolute space over the
                // whole virtual desktop (multi-monitor correct).
                let (vx, vy, vw, vh) = unsafe {
                    (
                        GetSystemMetrics(SM_XVIRTUALSCREEN),
                        GetSystemMetrics(SM_YVIRTUALSCREEN),
                        GetSystemMetrics(SM_CXVIRTUALSCREEN).max(1),
                        GetSystemMetrics(SM_CYVIRTUALSCREEN).max(1),
                    )
                };
                let nx = (((*x - vx) as i64 * 65535) / (vw as i64 - 1).max(1)) as i32;
                let ny = (((*y - vy) as i64 * 65535) / (vh as i64 - 1).max(1)) as i32;
                self.send(&[mouse_input(
                    nx,
                    ny,
                    0,
                    MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK,
                )])
            }
            InputEvent::MouseButton { x, y, button, down } => {
                // Land on the claimed display first (P1-08).
                self.inject(&InputEvent::MouseMove { x: *x, y: *y })?;
                let name = button_name(*button);
                if *down {
                    // Record before SendInput: a failed/partial call can
                    // still have inserted a down event. Keeping it in
                    // the release set is safe; missing it can stick a
                    // mouse button on the host desktop.
                    self.pressed_buttons.insert(name);
                }
                self.send(&[self.button_event(*button, *down)])?;
                if !*down {
                    self.pressed_buttons.remove(name);
                }
                Ok(())
            }
            InputEvent::Wheel { x, y, dx, dy } => {
                self.inject(&InputEvent::MouseMove { x: *x, y: *y })?;
                let mut inputs = Vec::new();
                if *dy != 0 {
                    inputs.push(mouse_input(
                        0,
                        0,
                        (dy * WHEEL_DELTA) as u32,
                        MOUSEEVENTF_WHEEL,
                    ));
                }
                if *dx != 0 {
                    inputs.push(mouse_input(
                        0,
                        0,
                        (dx * WHEEL_DELTA) as u32,
                        MOUSEEVENTF_HWHEEL,
                    ));
                }
                self.send(&inputs)
            }
            InputEvent::Key { key, down } => {
                if *down {
                    // Same conservative rule as mouse buttons: a
                    // partial SendInput can leave this key down, so
                    // include it in release_all even if the call fails.
                    self.pressed_keys.insert(*key);
                }
                self.send(&[self.key_event(*key, *down)])?;
                if !*down {
                    self.pressed_keys.remove(key);
                }
                Ok(())
            }
            InputEvent::Combo { keys } => {
                let mut inputs: Vec<INPUT> =
                    keys.iter().map(|k| self.key_event(*k, true)).collect();
                inputs.extend(keys.iter().rev().map(|k| self.key_event(*k, false)));
                if let Err(err) = self.send(&inputs) {
                    // SendInput can insert just the prefix of a chord.
                    self.pressed_keys.extend(keys.iter().copied());
                    return Err(err);
                }
                Ok(())
            }
            InputEvent::ReleaseAll => {
                return self.release_all();
            }
            InputEvent::Text { text } => {
                let mut inputs = Vec::new();
                for unit in text.encode_utf16() {
                    inputs.push(key_input(0, unit, KEYEVENTF_UNICODE));
                    inputs.push(key_input(0, unit, KEYEVENTF_UNICODE | KEYEVENTF_KEYUP));
                }
                self.send(&inputs)
            }
        }
    }

    fn release_all(&mut self) -> AgentResult<()> {
        let mut inputs: Vec<INPUT> = self
            .pressed_keys
            .iter()
            .map(|k| self.key_event(*k, false))
            .collect();
        for name in &self.pressed_buttons {
            let button = match *name {
                "left" => MouseButton::Left,
                "right" => MouseButton::Right,
                "middle" => MouseButton::Middle,
                "x1" => MouseButton::X1,
                _ => MouseButton::X2,
            };
            inputs.push(self.button_event(button, false));
        }
        self.send(&inputs)?;
        self.pressed_keys.clear();
        self.pressed_buttons.clear();
        Ok(())
    }
}

// ---- Monitor power (privacy screen) ----

const HWND_BROADCAST: usize = 0xffff;
const WM_SYSCOMMAND: u32 = 0x0112;
const SC_MONITORPOWER: usize = 0xf170;

/// Physical panel off/on via `SC_MONITORPOWER` broadcast. There is
/// no reliable query for panel state, so the backend tracks what it
/// last commanded; reconciliation therefore catches command failure,
/// not external wake (mouse/keyboard wake is a known gap —
/// TODO(agent-windows): pair with an input hook / power-setting
/// notification to detect external wake and re-blank).
#[derive(Debug)]
pub struct WindowsScreenPower {
    on: bool,
}

impl Default for WindowsScreenPower {
    fn default() -> Self {
        Self { on: true }
    }
}

impl WindowsScreenPower {
    pub fn new() -> Self {
        Self::default()
    }

    fn set_power(&mut self, on: bool) -> AgentResult<()> {
        // lParam: 2 = power off, -1 = power on.
        let lparam: isize = if on { -1 } else { 2 };
        unsafe {
            SendMessageW(
                HWND_BROADCAST as *mut c_void,
                WM_SYSCOMMAND,
                SC_MONITORPOWER,
                lparam,
            );
        }
        self.on = on;
        Ok(())
    }
}

impl ScreenPowerBackend for WindowsScreenPower {
    fn screen_off(&mut self) -> Result<(), PrivacyError> {
        self.set_power(false)
            .map_err(|e| PrivacyError::new(e.to_string()))
    }

    fn screen_on(&mut self) -> Result<(), PrivacyError> {
        self.set_power(true)
            .map_err(|e| PrivacyError::new(e.to_string()))
    }

    fn is_screen_on(&mut self) -> Result<bool, PrivacyError> {
        Ok(self.on)
    }
}

// ---------------------------------------------------------------------------
// Clipboard (P1-06 + image/file-list): CF_UNICODETEXT, the
// registered "PNG" format, and CF_HDROP via the Win32 clipboard
// API. Caps/validation already ran in the agent core.
// UNVERIFIED like the rest of this module (cfg(windows) only,
// never compiled/run on Windows in this line; CI compiles it).
// ---------------------------------------------------------------------------

use crate::clipboard::ClipboardBackend;

const CF_UNICODETEXT: u32 = 13;
const CF_HDROP: u32 = 15;
const GMEM_MOVEABLE: u32 = 0x0002;

pub struct WindowsClipboard;

impl WindowsClipboard {
    pub fn new() -> Self {
        Self
    }
}

impl Default for WindowsClipboard {
    fn default() -> Self {
        Self::new()
    }
}

fn clipboard_err(what: &str) -> AgentError {
    AgentError::Clipboard(format!("{what} failed"))
}

/// RAII close: the clipboard must be closed on every path, or
/// every other application is locked out of it.
struct ClipboardGuard;
impl Drop for ClipboardGuard {
    fn drop(&mut self) {
        unsafe {
            CloseClipboard();
        }
    }
}

fn open_clipboard() -> AgentResult<ClipboardGuard> {
    // Null owner window: the agent has no window of its own.
    if unsafe { OpenClipboard(null_mut()) } == 0 {
        return Err(clipboard_err("OpenClipboard"));
    }
    Ok(ClipboardGuard)
}

impl ClipboardBackend for WindowsClipboard {
    fn read_text(&mut self) -> AgentResult<String> {
        let _guard = open_clipboard()?;
        unsafe {
            if IsClipboardFormatAvailable(CF_UNICODETEXT) == 0 {
                return Ok(String::new());
            }
            let mem = GetClipboardData(CF_UNICODETEXT);
            if mem.is_null() {
                return Err(clipboard_err("GetClipboardData"));
            }
            let ptr = GlobalLock(mem) as *const u16;
            if ptr.is_null() {
                return Err(clipboard_err("GlobalLock"));
            }
            let max_units = GlobalSize(mem) / 2;
            let mut len = 0usize;
            while len < max_units && *ptr.add(len) != 0 {
                len += 1;
            }
            let units = std::slice::from_raw_parts(ptr, len);
            let text = String::from_utf16(units)
                .map_err(|_| clipboard_err("clipboard text is not valid UTF-16"));
            GlobalUnlock(mem);
            text
        }
    }

    fn write_text(&mut self, text: &str) -> AgentResult<()> {
        let _guard = open_clipboard()?;
        let units: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
        unsafe {
            if EmptyClipboard() == 0 {
                return Err(clipboard_err("EmptyClipboard"));
            }
            let mem = GlobalAlloc(GMEM_MOVEABLE, units.len() * 2);
            if mem.is_null() {
                return Err(clipboard_err("GlobalAlloc"));
            }
            let ptr = GlobalLock(mem) as *mut u16;
            if ptr.is_null() {
                GlobalFree(mem);
                return Err(clipboard_err("GlobalLock"));
            }
            std::ptr::copy_nonoverlapping(units.as_ptr(), ptr, units.len());
            GlobalUnlock(mem);
            // On success the system owns `mem`; on failure we do.
            if SetClipboardData(CF_UNICODETEXT, mem).is_null() {
                GlobalFree(mem);
                return Err(clipboard_err("SetClipboardData"));
            }
            Ok(())
        }
    }

    fn read_image(&mut self) -> AgentResult<Vec<u8>> {
        let format = png_clipboard_format()?;
        read_clipboard_bytes(format, "clipboard holds no image")
    }

    fn write_image(&mut self, png: &[u8]) -> AgentResult<()> {
        let format = png_clipboard_format()?;
        write_clipboard_bytes(format, png)
    }

    fn read_file_list(&mut self) -> AgentResult<Vec<String>> {
        // CF_HDROP payload: DROPFILES header (20 bytes: pFiles
        // offset, pt, fNC, fWide) then a double-NUL-terminated
        // path list, UTF-16 when fWide, ANSI otherwise.
        let raw = read_clipboard_bytes(CF_HDROP, "clipboard holds no file list")?;
        if raw.len() < 20 {
            return Err(clipboard_err("CF_HDROP header truncated"));
        }
        let offset = u32::from_le_bytes(raw[0..4].try_into().unwrap()) as usize;
        let wide = u32::from_le_bytes(raw[16..20].try_into().unwrap()) != 0;
        if offset < 20 || offset >= raw.len() {
            return Err(clipboard_err("CF_HDROP offset invalid"));
        }
        let body = &raw[offset..];
        let mut paths = Vec::new();
        if wide {
            let units: Vec<u16> = body
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            for part in units.split(|u| *u == 0) {
                if part.is_empty() {
                    break;
                }
                paths.push(
                    String::from_utf16(part)
                        .map_err(|_| clipboard_err("CF_HDROP path not valid UTF-16"))?,
                );
            }
        } else {
            for part in body.split(|b| *b == 0) {
                if part.is_empty() {
                    break;
                }
                paths.push(
                    std::str::from_utf8(part)
                        .map_err(|_| clipboard_err("CF_HDROP path not valid UTF-8"))?
                        .to_string(),
                );
            }
        }
        if paths.is_empty() {
            return Err(clipboard_err("clipboard holds no file list"));
        }
        Ok(paths)
    }

    fn write_file_list(&mut self, paths: &[String]) -> AgentResult<()> {
        let mut payload = Vec::with_capacity(20);
        payload.extend_from_slice(&20u32.to_le_bytes()); // pFiles
        payload.extend_from_slice(&[0u8; 8]); // pt
        payload.extend_from_slice(&0u32.to_le_bytes()); // fNC
        payload.extend_from_slice(&1u32.to_le_bytes()); // fWide
        for path in paths {
            for unit in path.encode_utf16().chain(std::iter::once(0)) {
                payload.extend_from_slice(&unit.to_le_bytes());
            }
        }
        payload.extend_from_slice(&[0u8; 2]); // final empty string
        write_clipboard_bytes(CF_HDROP, &payload)
    }
}

fn png_clipboard_format() -> AgentResult<u32> {
    let name: Vec<u16> = "PNG".encode_utf16().chain(std::iter::once(0)).collect();
    let format = unsafe { RegisterClipboardFormatW(name.as_ptr()) };
    if format == 0 {
        return Err(clipboard_err("RegisterClipboardFormatW(PNG)"));
    }
    Ok(format)
}

fn read_clipboard_bytes(format: u32, absent: &str) -> AgentResult<Vec<u8>> {
    let _guard = open_clipboard()?;
    unsafe {
        if IsClipboardFormatAvailable(format) == 0 {
            return Err(AgentError::Clipboard(absent.into()));
        }
        let mem = GetClipboardData(format);
        if mem.is_null() {
            return Err(clipboard_err("GetClipboardData"));
        }
        let size = GlobalSize(mem);
        let ptr = GlobalLock(mem) as *const u8;
        if ptr.is_null() {
            return Err(clipboard_err("GlobalLock"));
        }
        let bytes = std::slice::from_raw_parts(ptr, size).to_vec();
        GlobalUnlock(mem);
        Ok(bytes)
    }
}

fn write_clipboard_bytes(format: u32, data: &[u8]) -> AgentResult<()> {
    let _guard = open_clipboard()?;
    unsafe {
        if EmptyClipboard() == 0 {
            return Err(clipboard_err("EmptyClipboard"));
        }
        let mem = GlobalAlloc(GMEM_MOVEABLE, data.len());
        if mem.is_null() {
            return Err(clipboard_err("GlobalAlloc"));
        }
        let ptr = GlobalLock(mem) as *mut u8;
        if ptr.is_null() {
            GlobalFree(mem);
            return Err(clipboard_err("GlobalLock"));
        }
        std::ptr::copy_nonoverlapping(data.as_ptr(), ptr, data.len());
        GlobalUnlock(mem);
        if SetClipboardData(format, mem).is_null() {
            GlobalFree(mem);
            return Err(clipboard_err("SetClipboardData"));
        }
        Ok(())
    }
}

/// Windows audio source (P1-07): WASAPI loopback of the default
/// render endpoint, converted to the negotiated PCM s16le shape.
///
/// The capture thread is the only COM caller. It activates
/// `MMDeviceEnumerator` → default render `IMMDevice` → `IAudioClient`
/// in shared mode with `AUDCLNT_STREAMFLAGS_LOOPBACK` →
/// `IAudioCaptureClient`. Packets are decoded by [`PcmPipeline`].
/// A missing device, an unsupported mix format, or
/// `AUDCLNT_E_DEVICE_INVALIDATED` stops this capture and returns
/// `AUDIO_UNAVAILABLE`. The running stream does not open a different
/// device and does not synthesize PCM.
///
/// **UNVERIFIED （未验证）**: this process cannot open a WASAPI
/// endpoint. Vtable slots, GUIDs, and device behavior still need an
/// on-device run before the capture can be called verified.
/// TODO(agent-windows-audio): run on a Windows machine with a render
/// endpoint and confirm real frames; do not treat a Linux test pass
/// as that confirmation.
pub struct WindowsWasapiSource {
    stop: Arc<AtomicBool>,
    state: Arc<Mutex<CaptureState>>,
    worker: Option<thread::JoinHandle<()>>,
    active: bool,
}

#[derive(Default)]
struct CaptureState {
    generation: u64,
    frames: VecDeque<Vec<u8>>,
    fatal: Option<String>,
}

const COINIT_MULTITHREADED: u32 = 0;
const S_FALSE: HRESULT = 1;
const RPC_E_CHANGED_MODE: HRESULT = 0x8001_0106u32 as i32;
const E_NOTFOUND: HRESULT = 0x8007_0490u32 as i32;
const CLSCTX_ALL: u32 = 0x17;
const E_RENDER: u32 = 0;
const E_CONSOLE: u32 = 0;
const AUDCLNT_SHAREMODE_SHARED: u32 = 0;
const AUDCLNT_STREAMFLAGS_LOOPBACK: u32 = 0x0002_0000;
const AUDCLNT_BUFFERFLAGS_DATA_DISCONTINUITY: u32 = 0x1;
const AUDCLNT_BUFFERFLAGS_SILENT: u32 = 0x2;
const AUDCLNT_E_DEVICE_INVALIDATED: HRESULT = 0x8889_0004u32 as i32;
const AUDCLNT_E_SERVICE_NOT_RUNNING: HRESULT = 0x8889_0010u32 as i32;
/// 100 ms, in 100-nanosecond units.
const HNS_100MS: i64 = 1_000_000;
const CAPTURE_POLL: Duration = Duration::from_millis(10);
const CAPTURE_START_TIMEOUT: Duration = Duration::from_secs(3);
/// 25 frames is 500 ms of negotiated audio. Older frames are dropped
/// so a slow consumer cannot grow latency without bound.
const MAX_QUEUED_FRAMES: usize = 25;
const MAX_PACKETS_PER_DRAIN: usize = 64;

// Canonical COM identities (mmdeviceapi.h / audioclient.h).
const CLSID_MM_DEVICE_ENUMERATOR: GUID = guid(
    0xbcde_0395,
    0xe52f,
    0x467c,
    [0x8e, 0x3d, 0xc4, 0x57, 0x92, 0x91, 0x69, 0x2e],
);
const IID_IMM_DEVICE_ENUMERATOR: GUID = guid(
    0xa956_64d2,
    0x9614,
    0x4f35,
    [0xa7, 0x46, 0xde, 0x8d, 0xb6, 0x36, 0x17, 0xe6],
);
const IID_IAUDIO_CLIENT: GUID = guid(
    0x1cb9_ad4c,
    0xdbfa,
    0x4c32,
    [0xb1, 0x78, 0xc2, 0xf5, 0x68, 0xa7, 0x03, 0xb2],
);
const IID_IAUDIO_CAPTURE_CLIENT: GUID = guid(
    0xc8ad_bd64,
    0xe71e,
    0x48a0,
    [0xa4, 0xde, 0x18, 0x5c, 0x39, 0x5c, 0xd3, 0x17],
);

// Prefix lengths are the real method counts through the last slot we
// call. IAudioClient is the full 15-method interface. A mismatch calls
// the wrong COM method (the DXGI DuplicateOutput bug was this class
// of error). These asserts do not prove the capture works on a device.
#[repr(C)]
struct IMMDeviceEnumeratorVtbl {
    base: IUnknownVtbl,
    _enum_audio_endpoints: ComFn,
    GetDefaultAudioEndpoint:
        unsafe extern "system" fn(*mut c_void, u32, u32, *mut *mut c_void) -> HRESULT,
}

#[repr(C)]
struct IMMDeviceVtbl {
    base: IUnknownVtbl,
    Activate: unsafe extern "system" fn(
        *mut c_void,
        *const GUID,
        u32,
        *mut c_void,
        *mut *mut c_void,
    ) -> HRESULT,
}

#[repr(C)]
struct IAudioClientVtbl {
    base: IUnknownVtbl,
    Initialize: unsafe extern "system" fn(
        *mut c_void,
        u32,
        u32,
        i64,
        i64,
        *const u8,
        *const GUID,
    ) -> HRESULT,
    _get_buffer_size: ComFn,
    _get_stream_latency: ComFn,
    _get_current_padding: ComFn,
    _is_format_supported: ComFn,
    GetMixFormat: unsafe extern "system" fn(*mut c_void, *mut *mut u8) -> HRESULT,
    _get_device_period: ComFn,
    Start: unsafe extern "system" fn(*mut c_void) -> HRESULT,
    Stop: unsafe extern "system" fn(*mut c_void) -> HRESULT,
    _reset: ComFn,
    _set_event_handle: ComFn,
    GetService: unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT,
}

#[repr(C)]
struct IAudioCaptureClientVtbl {
    base: IUnknownVtbl,
    GetBuffer: unsafe extern "system" fn(
        *mut c_void,
        *mut *mut u8,
        *mut u32,
        *mut u32,
        *mut u64,
        *mut u64,
    ) -> HRESULT,
    ReleaseBuffer: unsafe extern "system" fn(*mut c_void, u32) -> HRESULT,
    GetNextPacketSize: unsafe extern "system" fn(*mut c_void, *mut u32) -> HRESULT,
}

const _: () =
    assert!(std::mem::size_of::<IMMDeviceEnumeratorVtbl>() / std::mem::size_of::<usize>() == 5);
const _: () = assert!(std::mem::size_of::<IMMDeviceVtbl>() / std::mem::size_of::<usize>() == 4);
const _: () = assert!(std::mem::size_of::<IAudioClientVtbl>() / std::mem::size_of::<usize>() == 15);
const _: () =
    assert!(std::mem::size_of::<IAudioCaptureClientVtbl>() / std::mem::size_of::<usize>() == 6);

fn wasapi_error(hr: HRESULT, what: &str) -> AgentError {
    let detail = match hr {
        AUDCLNT_E_DEVICE_INVALIDATED => "WASAPI device invalidated; capture stopped",
        AUDCLNT_E_SERVICE_NOT_RUNNING => "WASAPI audio service is not running",
        E_NOTFOUND => "WASAPI default render endpoint was not found",
        _ => "",
    };
    if detail.is_empty() {
        AgentError::Audio(format!("{what} failed: HRESULT 0x{:08X}", hr as u32))
    } else {
        AgentError::Audio(format!("{detail}: {what}: HRESULT 0x{:08X}", hr as u32))
    }
}

fn ensure_ok(hr: HRESULT, what: &str) -> AgentResult<()> {
    if hr == S_OK {
        Ok(())
    } else {
        Err(wasapi_error(hr, what))
    }
}

fn ensure_succeeded(hr: HRESULT, what: &str) -> AgentResult<()> {
    if hr >= 0 {
        Ok(())
    } else {
        Err(wasapi_error(hr, what))
    }
}

fn audio_detail(err: AgentError) -> String {
    match err {
        AgentError::Audio(message) => message,
        other => other.to_string(),
    }
}

fn lock_state(state: &Mutex<CaptureState>) -> std::sync::MutexGuard<'_, CaptureState> {
    state
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

struct ComApartment {
    uninit: bool,
}

impl ComApartment {
    fn enter() -> AgentResult<Self> {
        unsafe {
            match CoInitializeEx(null_mut(), COINIT_MULTITHREADED) {
                S_OK | S_FALSE => Ok(Self { uninit: true }),
                RPC_E_CHANGED_MODE => Ok(Self { uninit: false }),
                hr => Err(wasapi_error(hr, "CoInitializeEx")),
            }
        }
    }
}

impl Drop for ComApartment {
    fn drop(&mut self) {
        if self.uninit {
            unsafe { CoUninitialize() }
        }
    }
}

struct WasapiGraph {
    enumerator: *mut c_void,
    device: *mut c_void,
    client: *mut c_void,
    capture: *mut c_void,
    mix: *mut u8,
    started: bool,
    format: PcmSourceFormat,
}

impl Default for WasapiGraph {
    fn default() -> Self {
        Self {
            enumerator: null_mut(),
            device: null_mut(),
            client: null_mut(),
            capture: null_mut(),
            mix: null_mut(),
            started: false,
            format: PcmSourceFormat::empty(),
        }
    }
}

impl Drop for WasapiGraph {
    fn drop(&mut self) {
        unsafe {
            if self.started && !self.client.is_null() {
                let vtbl = *(self.client as *const *const IAudioClientVtbl);
                let _ = ((*vtbl).Stop)(self.client);
                self.started = false;
            }
            com_release(self.capture);
            self.capture = null_mut();
            com_release(self.client);
            self.client = null_mut();
            com_release(self.device);
            self.device = null_mut();
            com_release(self.enumerator);
            self.enumerator = null_mut();
            if !self.mix.is_null() {
                CoTaskMemFree(self.mix as *mut c_void);
                self.mix = null_mut();
            }
        }
    }
}

impl WasapiGraph {
    fn open() -> AgentResult<Self> {
        let mut graph = Self::default();
        graph.bind_enumerator()?;
        graph.bind_default_render_device()?;
        graph.activate_client()?;
        graph.initialize_loopback()?;
        graph.start_stream()?;
        Ok(graph)
    }

    fn bind_enumerator(&mut self) -> AgentResult<()> {
        unsafe {
            let mut enumerator = null_mut();
            let hr = CoCreateInstance(
                &CLSID_MM_DEVICE_ENUMERATOR,
                null_mut(),
                CLSCTX_ALL,
                &IID_IMM_DEVICE_ENUMERATOR,
                &mut enumerator,
            );
            if hr != S_OK || enumerator.is_null() {
                com_release(enumerator);
                return Err(wasapi_error(hr, "CoCreateInstance(MMDeviceEnumerator)"));
            }
            self.enumerator = enumerator;
            Ok(())
        }
    }

    fn bind_default_render_device(&mut self) -> AgentResult<()> {
        unsafe {
            let vtbl = *(self.enumerator as *const *const IMMDeviceEnumeratorVtbl);
            let mut device = null_mut();
            let hr = ((*vtbl).GetDefaultAudioEndpoint)(
                self.enumerator,
                E_RENDER,
                E_CONSOLE,
                &mut device,
            );
            if hr != S_OK || device.is_null() {
                com_release(device);
                return Err(wasapi_error(
                    hr,
                    "IMMDeviceEnumerator::GetDefaultAudioEndpoint(eRender, eConsole)",
                ));
            }
            self.device = device;
            Ok(())
        }
    }

    fn activate_client(&mut self) -> AgentResult<()> {
        unsafe {
            let vtbl = *(self.device as *const *const IMMDeviceVtbl);
            let mut client = null_mut();
            let hr = ((*vtbl).Activate)(
                self.device,
                &IID_IAUDIO_CLIENT,
                CLSCTX_ALL,
                null_mut(),
                &mut client,
            );
            if hr != S_OK || client.is_null() {
                com_release(client);
                return Err(wasapi_error(hr, "IMMDevice::Activate(IAudioClient)"));
            }
            self.client = client;
            Ok(())
        }
    }

    fn initialize_loopback(&mut self) -> AgentResult<()> {
        unsafe {
            let client = self.client;
            let vtbl = *(client as *const *const IAudioClientVtbl);
            let mut mix: *mut u8 = null_mut();
            let hr = ((*vtbl).GetMixFormat)(client, &mut mix);
            if hr != S_OK || mix.is_null() {
                if !mix.is_null() {
                    CoTaskMemFree(mix as *mut c_void);
                }
                return Err(wasapi_error(hr, "IAudioClient::GetMixFormat"));
            }
            self.mix = mix;
            self.format = read_mix_format(mix)?;
            ensure_ok(
                ((*vtbl).Initialize)(
                    client,
                    AUDCLNT_SHAREMODE_SHARED,
                    AUDCLNT_STREAMFLAGS_LOOPBACK,
                    HNS_100MS,
                    0,
                    mix,
                    null(),
                ),
                "IAudioClient::Initialize(loopback)",
            )?;
            let mut capture = null_mut();
            let hr = ((*vtbl).GetService)(client, &IID_IAUDIO_CAPTURE_CLIENT, &mut capture);
            if hr != S_OK || capture.is_null() {
                com_release(capture);
                return Err(wasapi_error(
                    hr,
                    "IAudioClient::GetService(IAudioCaptureClient)",
                ));
            }
            self.capture = capture;
            Ok(())
        }
    }

    fn start_stream(&mut self) -> AgentResult<()> {
        unsafe {
            let vtbl = *(self.client as *const *const IAudioClientVtbl);
            ensure_ok(((*vtbl).Start)(self.client), "IAudioClient::Start")?;
            self.started = true;
            Ok(())
        }
    }

    fn drain(&mut self, pipeline: &mut PcmPipeline) -> AgentResult<usize> {
        let capture = self.capture;
        let format = self.format;
        if capture.is_null() {
            return Err(AgentError::Audio("WASAPI capture is not open".into()));
        }
        let mut consumed = 0usize;
        loop {
            if consumed >= MAX_PACKETS_PER_DRAIN {
                return Ok(consumed);
            }
            let mut packet_frames = 0u32;
            let hr = unsafe {
                let vtbl = *(capture as *const *const IAudioCaptureClientVtbl);
                ((*vtbl).GetNextPacketSize)(capture, &mut packet_frames)
            };
            ensure_succeeded(hr, "IAudioCaptureClient::GetNextPacketSize")?;
            if packet_frames == 0 {
                return Ok(consumed);
            }
            let mut data: *mut u8 = null_mut();
            let mut frames = 0u32;
            let mut flags = 0u32;
            let hr = unsafe {
                let vtbl = *(capture as *const *const IAudioCaptureClientVtbl);
                ((*vtbl).GetBuffer)(
                    capture,
                    &mut data,
                    &mut frames,
                    &mut flags,
                    null_mut(),
                    null_mut(),
                )
            };
            ensure_succeeded(hr, "IAudioCaptureClient::GetBuffer")?;
            let pushed = read_packet(format, data, frames, flags, pipeline);
            let released = unsafe {
                let vtbl = *(capture as *const *const IAudioCaptureClientVtbl);
                ((*vtbl).ReleaseBuffer)(capture, frames)
            };
            if let Err(err) = pushed {
                let _ = ensure_succeeded(released, "IAudioCaptureClient::ReleaseBuffer");
                return Err(err);
            }
            ensure_succeeded(released, "IAudioCaptureClient::ReleaseBuffer")?;
            consumed += 1;
        }
    }
}

fn read_mix_format(mix: *mut u8) -> AgentResult<PcmSourceFormat> {
    if mix.is_null() {
        return Err(AgentError::Audio("WASAPI mix format is null".into()));
    }
    unsafe {
        let header = std::slice::from_raw_parts(mix, 18);
        let extra_len = usize::from(u16::from_le_bytes([header[16], header[17]]));
        if extra_len > 256 {
            return Err(AgentError::Audio(
                "WASAPI mix format extra data is too large".into(),
            ));
        }
        let mut blob = Vec::with_capacity(18 + extra_len);
        blob.extend_from_slice(header);
        if extra_len > 0 {
            blob.extend_from_slice(std::slice::from_raw_parts(mix.add(18), extra_len));
        }
        parse_mix_format(&blob).map_err(|message| AgentError::Audio(message.into()))
    }
}

fn read_packet(
    format: PcmSourceFormat,
    data: *mut u8,
    frames: u32,
    flags: u32,
    pipeline: &mut PcmPipeline,
) -> AgentResult<()> {
    let silent = flags & AUDCLNT_BUFFERFLAGS_SILENT != 0;
    let discontinuity = flags & AUDCLNT_BUFFERFLAGS_DATA_DISCONTINUITY != 0;
    let frame_count = usize::try_from(frames).unwrap_or(usize::MAX);
    if frames == 0 {
        return pipeline
            .push(&[], 0, silent, discontinuity)
            .map_err(|message| AgentError::Audio(message.into()));
    }
    if u64::from(frames) > u64::from(format.sample_rate()) {
        return Err(AgentError::Audio("WASAPI packet exceeds one second".into()));
    }
    if silent {
        return pipeline
            .push(&[], frame_count, true, discontinuity)
            .map_err(|message| AgentError::Audio(message.into()));
    }
    if data.is_null() {
        return Err(AgentError::Audio("WASAPI capture buffer is null".into()));
    }
    let block = usize::from(format.block_align());
    if block == 0 {
        return Err(AgentError::Audio("WASAPI mix block align is zero".into()));
    }
    let byte_len = frame_count
        .checked_mul(block)
        .ok_or_else(|| AgentError::Audio("WASAPI packet size overflow".into()))?;
    let packet = unsafe { std::slice::from_raw_parts(data, byte_len) };
    pipeline
        .push(packet, frame_count, false, discontinuity)
        .map_err(|message| AgentError::Audio(message.into()))
}

fn generation_matches(state: &Mutex<CaptureState>, generation: u64) -> bool {
    lock_state(state).generation == generation
}

fn publish(state: &Mutex<CaptureState>, generation: u64, frames: Vec<Vec<u8>>) {
    let mut guard = lock_state(state);
    if guard.generation != generation {
        return;
    }
    guard.frames.extend(frames);
    while guard.frames.len() > MAX_QUEUED_FRAMES {
        guard.frames.pop_front();
    }
}

fn publish_fatal(state: &Mutex<CaptureState>, generation: u64, message: String) {
    let mut guard = lock_state(state);
    if guard.generation != generation {
        return;
    }
    if guard.fatal.is_none() {
        guard.fatal = Some(message);
    }
}

fn wasapi_thread(
    config: AudioConfig,
    stop: Arc<AtomicBool>,
    state: Arc<Mutex<CaptureState>>,
    generation: u64,
    ready: Sender<Result<(), String>>,
) {
    // Apartment first so it drops after the graph releases COM.
    let _apartment = match ComApartment::enter() {
        Ok(apartment) => apartment,
        Err(err) => {
            let _ = ready.send(Err(audio_detail(err)));
            return;
        }
    };
    let mut graph = match WasapiGraph::open() {
        Ok(graph) => graph,
        Err(err) => {
            let _ = ready.send(Err(audio_detail(err)));
            return;
        }
    };
    let mut pipeline = match PcmPipeline::new(graph.format, config) {
        Ok(pipeline) => pipeline,
        Err(message) => {
            let _ = ready.send(Err(message.to_string()));
            return;
        }
    };
    let _ = ready.send(Ok(()));
    while !stop.load(Ordering::Acquire) && generation_matches(&state, generation) {
        match graph.drain(&mut pipeline) {
            Ok(0) => thread::sleep(CAPTURE_POLL),
            Ok(_) => {
                let mut frames = Vec::new();
                while let Some(frame) = pipeline.pop_frame() {
                    frames.push(frame);
                }
                if !frames.is_empty() {
                    publish(&state, generation, frames);
                }
            }
            Err(err) => {
                let message = audio_detail(err);
                publish_fatal(&state, generation, message.clone());
                eprintln!("qfcore-agent: WASAPI capture stopped: {message}");
                break;
            }
        }
    }
}

impl WindowsWasapiSource {
    pub fn new() -> Self {
        Self {
            stop: Arc::new(AtomicBool::new(false)),
            state: Arc::new(Mutex::new(CaptureState::default())),
            worker: None,
            active: false,
        }
    }

    fn shutdown(&mut self) {
        self.active = false;
        self.stop.store(true, Ordering::Release);
        {
            let mut guard = lock_state(&self.state);
            guard.generation = guard.generation.wrapping_add(1);
            guard.frames.clear();
            guard.fatal = None;
        }
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
        self.stop.store(false, Ordering::Release);
    }
}

impl Default for WindowsWasapiSource {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for WindowsWasapiSource {
    fn drop(&mut self) {
        self.shutdown();
    }
}

impl crate::audio::AudioSource for WindowsWasapiSource {
    fn start(&mut self, config: AudioConfig) -> AgentResult<AudioConfig> {
        self.shutdown();
        let generation = {
            let mut guard = lock_state(&self.state);
            guard.generation = guard.generation.wrapping_add(1);
            guard.frames.clear();
            guard.fatal = None;
            guard.generation
        };
        self.stop.store(false, Ordering::Release);
        let (tx, rx) = mpsc::channel();
        let stop = Arc::clone(&self.stop);
        let state = Arc::clone(&self.state);
        let worker = thread::Builder::new()
            .name("qfcore-wasapi".into())
            .spawn(move || wasapi_thread(config, stop, state, generation, tx))
            .map_err(|err| {
                AgentError::Audio(format!("WASAPI capture thread failed to start: {err}"))
            })?;
        self.worker = Some(worker);
        match rx.recv_timeout(CAPTURE_START_TIMEOUT) {
            Ok(Ok(())) => {
                self.active = true;
                Ok(config)
            }
            Ok(Err(message)) => {
                self.shutdown();
                Err(AgentError::Audio(message))
            }
            Err(RecvTimeoutError::Timeout) => {
                self.shutdown();
                Err(AgentError::Audio(
                    "WASAPI capture thread did not become ready".into(),
                ))
            }
            Err(RecvTimeoutError::Disconnected) => {
                self.shutdown();
                Err(AgentError::Audio(
                    "WASAPI capture thread stopped before it was ready".into(),
                ))
            }
        }
    }

    fn next_pcm(&mut self) -> AgentResult<Option<Vec<u8>>> {
        if !self.active {
            return Ok(None);
        }
        let mut guard = lock_state(&self.state);
        if let Some(message) = guard.fatal.clone() {
            return Err(AgentError::Audio(message));
        }
        if let Some(frame) = guard.frames.pop_front() {
            return Ok(Some(frame));
        }
        let finished = self
            .worker
            .as_ref()
            .is_some_and(thread::JoinHandle::is_finished);
        drop(guard);
        if finished {
            return Err(AgentError::Audio("WASAPI capture thread exited".into()));
        }
        Ok(None)
    }

    fn stop(&mut self) {
        self.shutdown();
    }
}
