//! Real `wgpu 30.0.2` Metal adapter verification and offscreen `egui_wgpu::Renderer` pass.

use std::time::{Duration, Instant};

use egui_wgpu::ScreenDescriptor;
use wgpu::{
    CommandEncoderDescriptor, DeviceDescriptor, Extent3d, Instance, InstanceDescriptor, LoadOp,
    Operations, PollType, RenderPassColorAttachment, RenderPassDescriptor, RequestAdapterOptions,
    StoreOp, TextureDescriptor, TextureDimension, TextureFormat, TextureUsages,
    TextureViewDescriptor,
};

/// Metal adapter & offscreen frame benchmark summary.
#[derive(Clone, Debug)]
pub struct MetalOffscreenReport {
    pub adapter_name: String,
    pub backend: String,
    pub device_type: String,
    pub frame_times_ms: Vec<f64>,
}

/// Initializes a real `wgpu 30.0.2` Metal adapter/device (headless offscreen render target)
/// and executes `render_frame(frame_idx)` -> `egui_wgpu::Renderer` -> `queue.submit` -> `device.poll`.
pub fn run_metal_offscreen_frames<F>(
    ctx: &egui::Context,
    width: u32,
    height: u32,
    pixels_per_point: f32,
    frame_count: usize,
    mut build_frame: F,
) -> Result<MetalOffscreenReport, String>
where
    F: FnMut(usize) -> egui::FullOutput,
{
    let instance = Instance::new(InstanceDescriptor::new_without_display_handle());
    let adapter = pollster::block_on(instance.request_adapter(&RequestAdapterOptions {
        power_preference: wgpu::PowerPreference::HighPerformance,
        ..Default::default()
    }))
    .map_err(|e| format!("wgpu request_adapter failed: {e}"))?;

    let info = adapter.get_info();
    let (device, queue) = pollster::block_on(adapter.request_device(&DeviceDescriptor::default()))
        .map_err(|e| format!("wgpu request_device failed: {e}"))?;

    let color_format = TextureFormat::Rgba8UnormSrgb;
    let target_texture = device.create_texture(&TextureDescriptor {
        label: Some("hexveil_offscreen_target"),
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

    let mut renderer = egui_wgpu::Renderer::new(
        &device,
        color_format,
        egui_wgpu::RendererOptions::default(),
    );

    let screen_descriptor = ScreenDescriptor {
        size_in_pixels: [width, height],
        pixels_per_point,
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
            label: Some("hexveil_offscreen_encoder"),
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
                label: Some("hexveil_offscreen_pass"),
                color_attachments: &[Some(RenderPassColorAttachment {
                    view: &target_view,
                    depth_slice: None,
                    resolve_target: None,
                    ops: Operations {
                        load: LoadOp::Clear(wgpu::Color {
                            r: 0.06,
                            g: 0.07,
                            b: 0.09,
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

        let mut cmd_bufs = extra_cmds;
        cmd_bufs.push(encoder.finish());
        let sub_idx = queue.submit(cmd_bufs);
        device
            .poll(PollType::Wait {
                submission_index: Some(sub_idx),
                timeout: Some(Duration::from_secs(5)),
            })
            .map_err(|e| format!("wgpu device.poll failed: {e}"))?;

        for id in &output.textures_delta.free {
            renderer.free_texture(id);
        }
        output.textures_delta.clear();

        frame_times_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
    }

    Ok(MetalOffscreenReport {
        adapter_name: info.name,
        backend: format!("{:?}", info.backend),
        device_type: format!("{:?}", info.device_type),
        frame_times_ms,
    })
}
