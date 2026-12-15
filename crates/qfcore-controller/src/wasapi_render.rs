//! WASAPI shared-mode render sink.
//!
//! **UNVERIFIED on this tree's Linux host.** The vtable below is the
//! real IAudioClient / IAudioRenderClient layout, including
//! `GetCurrentPadding` (slot 6, not the capture client's capture
//! buffer). Nothing here was executed against a speaker. A failure
//! to open the endpoint is returned; silence is not reported as
//! playback.
//! Unsafe rationale: raw WASAPI COM FFI only; pointers are
//! null-checked, the mix-format buffer is copied with its
//! API-reported size, and COM refs are released exactly once.

#![allow(non_snake_case)]

use std::ffi::c_void;
use std::ptr::null_mut;

use qfcore_session::wire::AudioFrame;

use crate::audio::s16le_interleaved_to_f32;

type HRESULT = i32;
const S_OK: HRESULT = 0;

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
/// IAudioRenderClient. Not the capture client.
const IID_IAUDIO_RENDER_CLIENT: GUID = guid(
    0xf294_acfc,
    0x3146,
    0x4483,
    [0xa7, 0xbf, 0xad, 0xdc, 0xa7, 0xc2, 0x60, 0xe2],
);

const COINIT_MULTITHREADED: u32 = 0;
const CLSCTX_ALL: u32 = 0x17;
const E_RENDER: u32 = 0;
const E_CONSOLE: u32 = 0;
const AUDCLNT_SHAREMODE_SHARED: u32 = 0;
const HNS_100MS: i64 = 1_000_000;
const WAVE_FORMAT_PCM: u16 = 1;
const WAVE_FORMAT_IEEE_FLOAT: u16 = 3;

#[repr(C)]
struct IUnknownVtbl {
    QueryInterface:
        unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT,
    AddRef: unsafe extern "system" fn(*mut c_void) -> u32,
    Release: unsafe extern "system" fn(*mut c_void) -> u32,
}

#[repr(C)]
struct IMMDeviceEnumeratorVtbl {
    base: IUnknownVtbl,
    _enum_audio_endpoints: unsafe extern "system" fn(*mut c_void) -> HRESULT,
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

type PadFn = unsafe extern "system" fn(*mut c_void) -> HRESULT;

/// Full IAudioClient. `GetCurrentPadding` takes an out-parameter.
/// A capture-style `fn(*mut c_void) -> HRESULT` would call the wrong
/// slot or the wrong signature.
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
    GetBufferSize: unsafe extern "system" fn(*mut c_void, *mut u32) -> HRESULT,
    _get_stream_latency: PadFn,
    GetCurrentPadding: unsafe extern "system" fn(*mut c_void, *mut u32) -> HRESULT,
    _is_format_supported: PadFn,
    GetMixFormat: unsafe extern "system" fn(*mut c_void, *mut *mut u8) -> HRESULT,
    _get_device_period: PadFn,
    Start: unsafe extern "system" fn(*mut c_void) -> HRESULT,
    Stop: unsafe extern "system" fn(*mut c_void) -> HRESULT,
    _reset: PadFn,
    _set_event_handle: PadFn,
    GetService: unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT,
}

#[repr(C)]
struct IAudioRenderClientVtbl {
    base: IUnknownVtbl,
    GetBuffer: unsafe extern "system" fn(*mut c_void, u32, *mut *mut u8) -> HRESULT,
    ReleaseBuffer: unsafe extern "system" fn(*mut c_void, u32, u32) -> HRESULT,
}

const _: () = assert!(std::mem::size_of::<IAudioClientVtbl>() / std::mem::size_of::<usize>() == 15);
const _: () =
    assert!(std::mem::size_of::<IAudioRenderClientVtbl>() / std::mem::size_of::<usize>() == 5);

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

unsafe fn release(ptr: *mut c_void) {
    if !ptr.is_null() {
        let vtbl = *(ptr as *const *const IUnknownVtbl);
        ((*vtbl).Release)(ptr);
    }
}

fn hr(code: HRESULT, what: &str) -> Result<(), String> {
    if code == S_OK {
        Ok(())
    } else {
        Err(format!("{what} failed: HRESULT 0x{code:08X}"))
    }
}

struct Mix {
    float: bool,
    channels: u16,
    rate: u32,
    block: u16,
}

const WAVE_FORMAT_EXTENSIBLE: u16 = 0xFFFE;

fn parse_mix(fmt: &[u8]) -> Result<Mix, String> {
    if fmt.len() < 18 {
        return Err("WASAPI mix format is shorter than WAVEFORMATEX".into());
    }
    let tag = u16::from_le_bytes([fmt[0], fmt[1]]);
    let channels = u16::from_le_bytes([fmt[2], fmt[3]]);
    let rate = u32::from_le_bytes([fmt[4], fmt[5], fmt[6], fmt[7]]);
    let block = u16::from_le_bytes([fmt[12], fmt[13]]);
    let bits = u16::from_le_bytes([fmt[14], fmt[15]]);
    let (float, bits) = match tag {
        WAVE_FORMAT_PCM => (false, bits),
        WAVE_FORMAT_IEEE_FLOAT => (true, bits),
        WAVE_FORMAT_EXTENSIBLE if fmt.len() >= 40 => {
            let subtype = u16::from_le_bytes([fmt[24], fmt[25]]);
            match subtype {
                1 => (false, bits),
                3 => (true, bits),
                other => {
                    return Err(format!(
                        "WASAPI extensible subtype {other} is not PCM or float; sink did not open"
                    ));
                }
            }
        }
        _ => {
            return Err(format!(
                "WASAPI mix format tag {tag} is not s16le or f32; sink did not open"
            ));
        }
    };
    if (float && bits != 32) || (!float && bits != 16) || channels == 0 || block == 0 {
        return Err(format!(
            "WASAPI mix {bits}-bit x{channels} is not a supported render format"
        ));
    }
    Ok(Mix {
        float,
        channels,
        rate,
        block,
    })
}

fn device_bytes(frame: &AudioFrame, mix: &Mix) -> Result<Vec<u8>, String> {
    if u32::from(frame.config.sample_rate) != mix.rate
        || u16::from(frame.config.channels) != mix.channels
    {
        return Err(format!(
            "frame {}Hz x{} does not match the mix {}Hz x{}",
            frame.config.sample_rate, frame.config.channels, mix.rate, mix.channels
        ));
    }
    if mix.float {
        let samples = s16le_interleaved_to_f32(&frame.pcm)?;
        let mut bytes = Vec::with_capacity(samples.len() * 4);
        for sample in samples {
            bytes.extend_from_slice(&sample.to_le_bytes());
        }
        Ok(bytes)
    } else if frame.pcm.len().is_multiple_of(2) {
        Ok(frame.pcm.clone())
    } else {
        Err("s16le frame length is odd".into())
    }
}

/// Open the default render endpoint and write `frames`.
/// Returns frames actually released to the render client.
/// This has not been executed on a Windows machine in this change.
pub fn play(frames: &[AudioFrame]) -> Result<u64, String> {
    unsafe { play_inner(frames) }
}

unsafe fn play_inner(frames: &[AudioFrame]) -> Result<u64, String> {
    let hr_init = CoInitializeEx(null_mut(), COINIT_MULTITHREADED);
    if hr_init != S_OK && hr_init != 1 && hr_init != 0x8001_0106u32 as i32 {
        return Err(format!(
            "WASAPI render sink did not open: CoInitializeEx 0x{hr_init:08X}"
        ));
    }
    let uninit = hr_init == S_OK || hr_init == 1;
    let result = play_started(frames);
    if uninit {
        CoUninitialize();
    }
    result
}

unsafe fn copy_mix(ptr: *const u8) -> Result<Vec<u8>, String> {
    if ptr.is_null() {
        return Err("WASAPI GetMixFormat returned a null format".into());
    }
    let head = std::slice::from_raw_parts(ptr, 18);
    let extra = u16::from_le_bytes([head[16], head[17]]) as usize;
    if extra > 256 {
        return Err("WASAPI mix format extra bytes are implausible".into());
    }
    Ok(std::slice::from_raw_parts(ptr, 18 + extra).to_vec())
}

unsafe fn play_started(frames: &[AudioFrame]) -> Result<u64, String> {
    let mut enumerator = null_mut();
    hr(
        CoCreateInstance(
            &CLSID_MM_DEVICE_ENUMERATOR,
            null_mut(),
            CLSCTX_ALL,
            &IID_IMM_DEVICE_ENUMERATOR,
            &mut enumerator,
        ),
        "CoCreateInstance(MMDeviceEnumerator)",
    )?;
    let enum_vt = *(enumerator as *const *const IMMDeviceEnumeratorVtbl);
    let mut device = null_mut();
    let status = ((*enum_vt).GetDefaultAudioEndpoint)(enumerator, E_RENDER, E_CONSOLE, &mut device);
    release(enumerator);
    hr(status, "GetDefaultAudioEndpoint(eRender)")?;
    let dev_vt = *(device as *const *const IMMDeviceVtbl);
    let mut client = null_mut();
    let status = ((*dev_vt).Activate)(
        device,
        &IID_IAUDIO_CLIENT,
        CLSCTX_ALL,
        null_mut(),
        &mut client,
    );
    release(device);
    hr(status, "IMMDevice::Activate(IAudioClient)")?;
    let client_vt = *(client as *const *const IAudioClientVtbl);
    let mut mix_ptr: *mut u8 = null_mut();
    if let Err(error) = hr(
        ((*client_vt).GetMixFormat)(client, &mut mix_ptr),
        "GetMixFormat",
    ) {
        release(client);
        return Err(error);
    }
    let format = match copy_mix(mix_ptr) {
        Ok(bytes) => {
            CoTaskMemFree(mix_ptr as *mut c_void);
            bytes
        }
        Err(error) => {
            CoTaskMemFree(mix_ptr as *mut c_void);
            release(client);
            return Err(error);
        }
    };
    let mix = match parse_mix(&format) {
        Ok(mix) => mix,
        Err(error) => {
            release(client);
            return Err(error);
        }
    };
    if let Err(error) = hr(
        ((*client_vt).Initialize)(
            client,
            AUDCLNT_SHAREMODE_SHARED,
            0,
            HNS_100MS,
            0,
            format.as_ptr(),
            std::ptr::null(),
        ),
        "IAudioClient::Initialize(shared render)",
    ) {
        release(client);
        return Err(error);
    }
    let mut buffer_frames = 0u32;
    if let Err(error) = hr(
        ((*client_vt).GetBufferSize)(client, &mut buffer_frames),
        "GetBufferSize",
    ) {
        release(client);
        return Err(error);
    }
    let mut render = null_mut();
    if let Err(error) = hr(
        ((*client_vt).GetService)(client, &IID_IAUDIO_RENDER_CLIENT, &mut render),
        "GetService(IAudioRenderClient)",
    ) {
        release(client);
        return Err(error);
    }
    if let Err(error) = hr(((*client_vt).Start)(client), "IAudioClient::Start") {
        release(render);
        release(client);
        return Err(error);
    }
    let render_vt = *(render as *const *const IAudioRenderClientVtbl);
    let mut written = 0u64;
    let mut failed: Option<String> = None;
    for frame in frames {
        let bytes = match device_bytes(frame, &mix) {
            Ok(bytes) => bytes,
            Err(error) => {
                failed = Some(error);
                break;
            }
        };
        let frame_samples = (bytes.len() / usize::from(mix.block)) as u32;
        let mut padding = 0u32;
        if let Err(error) = hr(
            ((*client_vt).GetCurrentPadding)(client, &mut padding),
            "IAudioClient::GetCurrentPadding",
        ) {
            failed = Some(error);
            break;
        }
        let available = buffer_frames.saturating_sub(padding);
        if available < frame_samples || frame_samples == 0 {
            failed = Some(format!(
                "render buffer has {available} frames free, need {frame_samples}; not written"
            ));
            break;
        }
        let mut dest: *mut u8 = null_mut();
        if let Err(error) = hr(
            ((*render_vt).GetBuffer)(render, frame_samples, &mut dest),
            "IAudioRenderClient::GetBuffer",
        ) {
            failed = Some(error);
            break;
        }
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), dest, bytes.len());
        if let Err(error) = hr(
            ((*render_vt).ReleaseBuffer)(render, frame_samples, 0),
            "IAudioRenderClient::ReleaseBuffer",
        ) {
            failed = Some(error);
            break;
        }
        written += 1;
    }
    let _ = ((*client_vt).Stop)(client);
    release(render);
    release(client);
    match failed {
        Some(error) if written == 0 => Err(error),
        Some(error) => Err(format!("{written} frames released, then {error}")),
        None => Ok(written),
    }
}
