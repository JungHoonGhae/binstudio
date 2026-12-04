//! Real `wgpu 30.0.2` adapter verification and offscreen `egui_wgpu::Renderer` pass.

use std::fmt;
use std::time::{Duration, Instant};

use egui_wgpu::ScreenDescriptor;
use wgpu::{
    BufferDescriptor, BufferUsages, CommandEncoderDescriptor, DeviceDescriptor, Extent3d, Instance,
    InstanceDescriptor, LoadOp, MapMode, Operations, PollType, RenderPassColorAttachment,
    RenderPassDescriptor, RequestAdapterOptions, StoreOp, TexelCopyBufferInfo,
    TexelCopyBufferLayout, TextureDescriptor, TextureDimension, TextureFormat, TextureUsages,
    TextureViewDescriptor,
};

/// Errors produced when requesting or driving an offscreen `wgpu` adapter/device.
#[derive(Clone, Debug)]
pub enum GpuProbeError {
    NoAdapter(String),
    Device(String),
    Poll(String),
}

impl fmt::Display for GpuProbeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoAdapter(msg) => write!(f, "no wgpu adapter available: {msg}"),
            Self::Device(msg) => write!(f, "wgpu device creation failed: {msg}"),
            Self::Poll(msg) => write!(f, "wgpu device.poll failed: {msg}"),
        }
    }
}

impl std::error::Error for GpuProbeError {}

/// Offscreen GPU render pass telemetry across `frame_count` frames.
#[derive(Clone, Debug)]
pub struct OffscreenGpuReport {
    pub adapter_name: String,
    pub backend: String,
    pub device_type: String,
    pub frame_times_ms: Vec<f64>,
}

impl OffscreenGpuReport {
    /// Returns the percentile frame time (`pct` in `0.0..=1.0`) skipping `warmup` initial frames.
    pub fn percentile_after_warmup_ms(&self, warmup: usize, pct: f64) -> f64 {
        let slice = if warmup < self.frame_times_ms.len() {
            &self.frame_times_ms[warmup..]
        } else {
            &self.frame_times_ms[..]
        };
        if slice.is_empty() {
            return 0.0;
        }
        let mut sorted = slice.to_vec();
        sorted.sort_by(f64::total_cmp);
        let idx = (((sorted.len() - 1) as f64) * pct.clamp(0.0, 1.0)).round() as usize;
        sorted[idx.min(sorted.len() - 1)]
    }

    pub fn p50_ms(&self, warmup: usize) -> f64 {
        self.percentile_after_warmup_ms(warmup, 0.50)
    }

    pub fn p95_ms(&self, warmup: usize) -> f64 {
        self.percentile_after_warmup_ms(warmup, 0.95)
    }

    pub fn p99_ms(&self, warmup: usize) -> f64 {
        self.percentile_after_warmup_ms(warmup, 0.99)
    }

    pub fn max_ms(&self, warmup: usize) -> f64 {
        self.percentile_after_warmup_ms(warmup, 1.0)
    }
}

/// Initializes a real `wgpu 30.0.2` adapter/device (headless offscreen render target)
/// and executes `build_frame(frame_idx)` -> `egui_wgpu::Renderer` -> `queue.submit` -> `device.poll`.
pub fn run_offscreen_frames<F>(
    ctx: &egui::Context,
    width: u32,
    height: u32,
    pixels_per_point: f32,
    frame_count: usize,
    build_frame: F,
) -> Result<OffscreenGpuReport, GpuProbeError>
where
    F: FnMut(usize) -> egui::FullOutput,
{
    render_offscreen_frames_inner(
        ctx,
        width,
        height,
        pixels_per_point,
        frame_count,
        build_frame,
        None::<&mut fn(usize, &[u8])>,
    )
}

/// Renders `frame_count` frames offscreen with `wgpu` and passes each unpadded RGBA8
/// framebuffer (`width * height * 4` bytes) to `on_frame_rgba`.
pub fn capture_offscreen_frames<F, S>(
    ctx: &egui::Context,
    width: u32,
    height: u32,
    pixels_per_point: f32,
    frame_count: usize,
    build_frame: F,
    mut on_frame_rgba: S,
) -> Result<OffscreenGpuReport, GpuProbeError>
where
    F: FnMut(usize) -> egui::FullOutput,
    S: FnMut(usize, &[u8]),
{
    render_offscreen_frames_inner(
        ctx,
        width,
        height,
        pixels_per_point,
        frame_count,
        build_frame,
        Some(&mut on_frame_rgba),
    )
}

fn render_offscreen_frames_inner<F, S>(
    ctx: &egui::Context,
    width: u32,
    height: u32,
    pixels_per_point: f32,
    frame_count: usize,
    mut build_frame: F,
    mut on_frame_rgba: Option<&mut S>,
) -> Result<OffscreenGpuReport, GpuProbeError>
where
    F: FnMut(usize) -> egui::FullOutput,
    S: FnMut(usize, &[u8]),
{
    let instance = Instance::new(InstanceDescriptor::new_without_display_handle());
    let adapter = pollster::block_on(instance.request_adapter(&RequestAdapterOptions {
        power_preference: wgpu::PowerPreference::HighPerformance,
        ..Default::default()
    }))
    .map_err(|e| GpuProbeError::NoAdapter(e.to_string()))?;

    let info = adapter.get_info();
    let (device, queue) = pollster::block_on(adapter.request_device(&DeviceDescriptor::default()))
        .map_err(|e| GpuProbeError::Device(e.to_string()))?;

    let color_format = TextureFormat::Rgba8UnormSrgb;
    let target_texture = device.create_texture(&TextureDescriptor {
        label: Some("binstudio_offscreen_target"),
        size: Extent3d {
            width,
            height,
            depth_or_array_layers: 1,
        },
        mip_level_count: 1,
        sample_count: 1,
        dimension: TextureDimension::D2,
        format: color_format,
        usage: TextureUsages::RENDER_ATTACHMENT | TextureUsages::COPY_SRC,
        view_formats: &[],
    });
    let target_view = target_texture.create_view(&TextureViewDescriptor::default());

    let mut renderer =
        egui_wgpu::Renderer::new(&device, color_format, egui_wgpu::RendererOptions::default());

    let screen_descriptor = ScreenDescriptor {
        size_in_pixels: [width, height],
        pixels_per_point,
    };

    let unpadded_bytes_per_row = width.saturating_mul(4);
    let align = wgpu::COPY_BYTES_PER_ROW_ALIGNMENT;
    let padded_bytes_per_row = unpadded_bytes_per_row.div_ceil(align).saturating_mul(align);
    let readback_buf = on_frame_rgba.as_ref().map(|_| {
        device.create_buffer(&BufferDescriptor {
            label: Some("binstudio_offscreen_readback"),
            size: (padded_bytes_per_row as u64) * (height as u64),
            usage: BufferUsages::COPY_DST | BufferUsages::MAP_READ,
            mapped_at_creation: false,
        })
    });
    let mut unpadded_rgba = if on_frame_rgba.is_some() {
        vec![0u8; (unpadded_bytes_per_row as usize) * (height as usize)]
    } else {
        Vec::new()
    };

    let mut frame_times_ms = Vec::with_capacity(frame_count);

    for idx in 0..frame_count {
        let t0 = Instant::now();
        let mut output = build_frame(idx);

        for (id, deltas) in &output.textures_delta.set {
            for delta in deltas {
                renderer.update_texture(&device, &queue, *id, delta);
            }
        }

        let clipped_primitives = ctx.tessellate(output.shapes, output.pixels_per_point);
        let mut encoder = device.create_command_encoder(&CommandEncoderDescriptor {
            label: Some("binstudio_offscreen_encoder"),
        });

        let extra_cmds = renderer.update_buffers(
            &device,
            &queue,
            &mut encoder,
            &clipped_primitives,
            &screen_descriptor,
        );

        {
            let pass = encoder.begin_render_pass(&RenderPassDescriptor {
                label: Some("binstudio_offscreen_pass"),
                color_attachments: &[Some(RenderPassColorAttachment {
                    view: &target_view,
                    depth_slice: None,
                    resolve_target: None,
                    ops: Operations {
                        load: LoadOp::Clear(wgpu::Color {
                            r: 0.0027,
                            g: 0.0027,
                            b: 0.0033,
                            a: 1.0,
                        }),
                        store: StoreOp::Store,
                    },
                })],
                depth_stencil_attachment: None,
                timestamp_writes: None,
                occlusion_query_set: None,
                multiview_mask: None,
            });
            let mut pass = pass.forget_lifetime();
            renderer.render(&mut pass, &clipped_primitives, &screen_descriptor);
        }

        if let Some(ref staging) = readback_buf {
            encoder.copy_texture_to_buffer(
                target_texture.as_image_copy(),
                TexelCopyBufferInfo {
                    buffer: staging,
                    layout: TexelCopyBufferLayout {
                        offset: 0,
                        bytes_per_row: Some(padded_bytes_per_row),
                        rows_per_image: Some(height),
                    },
                },
                Extent3d {
                    width,
                    height,
                    depth_or_array_layers: 1,
                },
            );
        }

        let mut cmd_bufs = extra_cmds;
        cmd_bufs.push(encoder.finish());
        let sub_idx = queue.submit(cmd_bufs);
        device
            .poll(PollType::Wait {
                submission_index: Some(sub_idx),
                timeout: Some(Duration::from_secs(5)),
            })
            .map_err(|e| GpuProbeError::Poll(e.to_string()))?;

        if let (Some(staging), Some(cb)) = (readback_buf.as_ref(), on_frame_rgba.as_deref_mut()) {
            let slice = staging.slice(..);
            let (tx, rx) = std::sync::mpsc::channel();
            slice.map_async(MapMode::Read, move |res| {
                let _ = tx.send(res);
            });
            device
                .poll(PollType::Wait {
                    submission_index: None,
                    timeout: Some(Duration::from_secs(5)),
                })
                .map_err(|e| GpuProbeError::Poll(e.to_string()))?;
            rx.recv()
                .map_err(|e| GpuProbeError::Poll(e.to_string()))?
                .map_err(|e| GpuProbeError::Poll(e.to_string()))?;
            {
                let mapped = slice
                    .get_mapped_range()
                    .map_err(|e| GpuProbeError::Poll(e.to_string()))?;
                let row_bytes = unpadded_bytes_per_row as usize;
                let stride = padded_bytes_per_row as usize;
                for y in 0..(height as usize) {
                    let src_start = y * stride;
                    let dst_start = y * row_bytes;
                    unpadded_rgba[dst_start..dst_start + row_bytes]
                        .copy_from_slice(&mapped[src_start..src_start + row_bytes]);
                }
            }
            staging.unmap();
            cb(idx, &unpadded_rgba);
        }

        for id in &output.textures_delta.free {
            renderer.free_texture(id);
        }
        output.textures_delta.clear();

        frame_times_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
    }

    Ok(OffscreenGpuReport {
        adapter_name: info.name,
        backend: format!("{:?}", info.backend),
        device_type: format!("{:?}", info.device_type),
        frame_times_ms,
    })
}
