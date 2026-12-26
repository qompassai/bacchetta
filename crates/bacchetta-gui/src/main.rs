//! bacchetta-gui — graphical front end for the bacchetta provisioning
//! server. The same surfaces as bacchetta-tui (inventory, read-only
//! diagnostics, pending approvals) plus settings, where the font
//! switcher lives: the GUI owns its renderer, so the switch is
//! real, applied live, and persisted to `ui-settings.json` in the
//! bacchetta home. Like the TUI, this app composes and judges
//! mutations through the server's gate but never executes them.
//!
//! Usage:
//! - `bacchetta-gui` — the window.
//! - `bacchetta-gui --font <family>` — persist a font choice, then run.
//! - `bacchetta-gui --screenshot <path.ppm> [--view <0-4>] [--font <family>]`
//!   — headless software-renderer capture (build gates), then exit.
//!
//! (No forbid(unsafe_code): see the library root for why Slint
//! codegen precludes it in this crate.)

use std::cell::RefCell;
use std::error::Error;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use bacchetta::capability::DeviceRecord;
use bacchetta::gate::{Action, Approval};
use bacchetta_gui::{AppWindow, DeviceItem, IntuneDeviceItem, IntunePaletteItem, PendingItem};
use bacchetta_ui_core::intune::{self, IntuneDeviceRow};
use bacchetta_ui_core::model::{self, PendingAction};
use bacchetta_ui_core::settings::{self, UiSettings};
use slint::{ComponentHandle, ModelRc, VecModel};

/// What `build` hands back: the wired window plus its state.
type BuiltUi = (AppWindow, Rc<RefCell<Shared>>);

struct Shared {
    home: PathBuf,
    devices: Vec<DeviceRecord>,
    /// The Intune page's rows and what serves them, loaded
    /// through ui-core's loader (the server's own config
    /// resolution; mock transport unless a live slot is
    /// configured). Presentation only, like every surface here.
    intune_rows: Vec<IntuneDeviceRow>,
    intune_status: String,
    pending: Vec<PendingAction>,
    next_seq: u64,
    approver: String,
    package: String,
    settings: UiSettings,
}

impl Shared {
    fn presented_approval(&self) -> Option<Approval> {
        let by = self.approver.trim();
        if by.is_empty() {
            None
        } else {
            Some(Approval {
                approved_by: by.to_string(),
                note: None,
                proof: None,
                verified: false,
            })
        }
    }
}

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut font_override: Option<String> = None;
    let mut screenshot_path: Option<String> = None;
    let mut view: i32 = 0;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--font" => font_override = it.next().cloned(),
            "--screenshot" => screenshot_path = it.next().cloned(),
            "--view" => view = it.next().and_then(|v| v.parse().ok()).unwrap_or(0),
            other => eprintln!("bacchetta-gui: ignoring unknown arg {other}"),
        }
    }
    if let Some(path) = screenshot_path {
        return screenshot(&path, view, font_override.as_deref());
    }
    let (ui, _shared) = build(font_override.as_deref())?;
    ui.run()?;
    Ok(())
}

/// Load state, create the window, wire every callback. Shared by
/// the interactive run and the headless screenshot so both render
/// exactly the same surface.
fn build(font_override: Option<&str>) -> Result<BuiltUi, Box<dyn Error>> {
    let home = model::home_dir().map_err(std::io::Error::other)?;
    let mut ui_settings = settings::load(&home);
    if let Some(family) = font_override {
        ui_settings.font_family = family.to_string();
        settings::save(&home, &ui_settings)?;
    }
    let devices = model::load_devices(&home).unwrap_or_default();
    let (intune_rows, intune_status) = match intune::load_rows() {
        Ok((rows, kind)) => {
            let status = format!("{kind} transport · {} device(s)", rows.len());
            (rows, status)
        }
        Err(e) => (Vec::new(), format!("intune unavailable: {e}")),
    };
    let shared = Rc::new(RefCell::new(Shared {
        home,
        devices,
        intune_rows,
        intune_status,
        pending: Vec::new(),
        next_seq: 1,
        approver: String::new(),
        package: String::new(),
        settings: ui_settings.clone(),
    }));
    let ui = bacchetta_gui::make_window(&ui_settings);
    ui.set_font_candidates(ModelRc::new(VecModel::from(
        settings::FONT_CANDIDATES
            .iter()
            .map(|f| slint::SharedString::from(*f))
            .collect::<Vec<_>>(),
    )));
    wire(&ui, Rc::clone(&shared));
    refresh_devices(&ui, &shared.borrow());
    refresh_pending(&ui, &shared.borrow());
    refresh_intune(&ui, &shared.borrow());
    {
        let s = shared.borrow();
        ui.set_status(format!("{} device(s) in inventory", s.devices.len()).into());
    }
    Ok((ui, shared))
}

fn refresh_devices(ui: &AppWindow, shared: &Shared) {
    let items: Vec<DeviceItem> = shared
        .devices
        .iter()
        .map(|d| {
            let caps: Vec<&str> = d.capabilities().iter().map(|c| c.as_str()).collect();
            DeviceItem {
                id: d.id.clone().into(),
                label: d.label.clone().into(),
                platform: d.platform.as_str().into(),
                enrollment: d.enrollment.as_str().into(),
                transport: d.transport.clone().into(),
                capabilities: if caps.is_empty() {
                    "(none — inventory presence only)".into()
                } else {
                    caps.join(", ").into()
                },
            }
        })
        .collect();
    ui.set_devices(ModelRc::new(VecModel::from(items)));
}

fn refresh_pending(ui: &AppWindow, shared: &Shared) {
    let approval = shared.presented_approval();
    let items: Vec<PendingItem> = shared
        .pending
        .iter()
        .map(|p| PendingItem {
            seq: p.seq as i32,
            summary: format!(
                "{} → {} [{}]",
                p.action.as_str(),
                p.device_id,
                p.package.as_deref().unwrap_or("—")
            )
            .into(),
            verdict: p.verdict_line(&shared.devices, approval.as_ref()).into(),
        })
        .collect();
    ui.set_pending(ModelRc::new(VecModel::from(items)));
}

fn refresh_intune(ui: &AppWindow, shared: &Shared) {
    let items: Vec<IntuneDeviceItem> = shared
        .intune_rows
        .iter()
        .map(|r| IntuneDeviceItem {
            text: r.table_line().into(),
        })
        .collect();
    ui.set_intune_devices(ModelRc::new(VecModel::from(items)));
    ui.set_intune_status(shared.intune_status.clone().into());
    refresh_intune_palette(ui, shared);
}

fn refresh_intune_palette(ui: &AppWindow, shared: &Shared) {
    let idx = ui.get_selected_intune_device().max(0) as usize;
    let items: Vec<IntunePaletteItem> = match shared.intune_rows.get(idx) {
        Some(row) => intune::action_palette()
            .iter()
            .map(|entry| IntunePaletteItem {
                text: intune::palette_line(entry, row).into(),
            })
            .collect(),
        None => Vec::new(),
    };
    ui.set_intune_palette(ModelRc::new(VecModel::from(items)));
}

fn wire(ui: &AppWindow, shared: Rc<RefCell<Shared>>) {
    let weak = ui.as_weak();
    let s = Rc::clone(&shared);
    ui.on_run_diagnostics(move || {
        run_query(&weak, &s, "diagnostics");
    });
    let weak = ui.as_weak();
    let s = Rc::clone(&shared);
    ui.on_run_package_list(move || {
        run_query(&weak, &s, "packages");
    });
    let weak = ui.as_weak();
    let s = Rc::clone(&shared);
    ui.on_add_pending(move |action_name| {
        let Some(action) = Action::parse(action_name.as_str()) else {
            return;
        };
        let mut shared = s.borrow_mut();
        let Some(ui) = weak.upgrade() else { return };
        let idx = ui.get_selected_device().max(0) as usize;
        let Some(device) = shared.devices.get(idx) else {
            ui.set_status("no device selected".into());
            return;
        };
        let package = match action {
            Action::PackageInstall | Action::PackageUpdate => {
                let text = shared.package.trim();
                if text.is_empty() {
                    None
                } else {
                    Some(text.to_string())
                }
            }
            _ => None,
        };
        let pending = PendingAction {
            seq: shared.next_seq,
            action,
            device_id: device.id.clone(),
            package,
        };
        shared.next_seq += 1;
        ui.set_status(
            format!(
                "queued #{} {} for {}",
                pending.seq,
                pending.action.as_str(),
                pending.device_id
            )
            .into(),
        );
        shared.pending.push(pending);
        refresh_pending(&ui, &shared);
    });
    let weak = ui.as_weak();
    let s = Rc::clone(&shared);
    ui.on_remove_pending(move |index| {
        let mut shared = s.borrow_mut();
        if index >= 0 && (index as usize) < shared.pending.len() {
            shared.pending.remove(index as usize);
        }
        if let Some(ui) = weak.upgrade() {
            refresh_pending(&ui, &shared);
        }
    });
    let weak = ui.as_weak();
    let s = Rc::clone(&shared);
    ui.on_approver_changed(move |text| {
        let mut shared = s.borrow_mut();
        shared.approver = text.to_string();
        if let Some(ui) = weak.upgrade() {
            refresh_pending(&ui, &shared);
        }
    });
    let s = Rc::clone(&shared);
    ui.on_package_changed(move |text| {
        s.borrow_mut().package = text.to_string();
    });
    let weak = ui.as_weak();
    let s = Rc::clone(&shared);
    ui.on_intune_device_selected(move |_index| {
        let shared = s.borrow();
        if let Some(ui) = weak.upgrade() {
            refresh_intune_palette(&ui, &shared);
        }
    });
    let weak = ui.as_weak();
    let s = Rc::clone(&shared);
    ui.on_choose_font(move |family| {
        let mut shared = s.borrow_mut();
        shared.settings.font_family = family.to_string();
        let home = shared.home.clone();
        let settings_now = shared.settings.clone();
        drop(shared);
        if let Err(e) = settings::save(&home, &settings_now) {
            eprintln!("bacchetta-gui: cannot save settings: {e}");
        }
        if let Some(ui) = weak.upgrade() {
            bacchetta_gui::apply_font(&ui, &family);
            ui.set_status(format!("font: {family} (saved)").into());
        }
    });
}

/// Run one read-only query for the selected device on a worker
/// thread and post the result back to the event loop.
fn run_query(weak: &slint::Weak<AppWindow>, shared: &Rc<RefCell<Shared>>, kind: &'static str) {
    let (home, device) = {
        let shared = shared.borrow();
        let Some(ui) = weak.upgrade() else { return };
        let idx = ui.get_selected_device().max(0) as usize;
        let Some(device) = shared.devices.get(idx).cloned() else {
            ui.set_diag_output("no device selected".into());
            return;
        };
        ui.set_diag_output(format!("{kind} for {}: running…", device.id).into());
        (shared.home.clone(), device)
    };
    let weak = weak.clone();
    std::thread::spawn(move || {
        let text = run_query_text(&home, &device, kind);
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(ui) = weak.upgrade() {
                ui.set_diag_output(text.into());
            }
        });
    });
}

fn run_query_text(home: &Path, device: &DeviceRecord, kind: &str) -> String {
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => return format!("runtime: {e}"),
    };
    let result = runtime.block_on(async {
        match kind {
            "packages" => model::package_list(home, device).await,
            _ => model::diagnostics(home, device).await,
        }
    });
    match result {
        Ok(value) => serde_json::to_string_pretty(&value).unwrap_or_else(|_| value.to_string()),
        Err(e) => format!("error: {}: {}", e.code, e.message),
    }
}

/// Headless capture: software renderer into a pixel buffer, out
/// as a binary PPM (P6). The build gates convert it to PNG.
fn screenshot(path: &str, view: i32, font_override: Option<&str>) -> Result<(), Box<dyn Error>> {
    use slint::platform::WindowAdapter;
    use slint::platform::software_renderer::{
        MinimalSoftwareWindow, PremultipliedRgbaColor, RepaintBufferType,
    };

    struct SwPlatform {
        window: Rc<MinimalSoftwareWindow>,
    }
    impl slint::platform::Platform for SwPlatform {
        fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, slint::PlatformError> {
            Ok(self.window.clone())
        }
    }

    const WIDTH: usize = 1080;
    const HEIGHT: usize = 700;
    let window = MinimalSoftwareWindow::new(RepaintBufferType::ReusedBuffer);
    window.set_size(slint::PhysicalSize::new(WIDTH as u32, HEIGHT as u32));
    slint::platform::set_platform(Box::new(SwPlatform {
        window: Rc::clone(&window),
    }))?;
    let (ui, _shared) = build(font_override)?;
    ui.set_view(view);
    ui.show()?;
    ui.window().request_redraw();
    // Premultiplied RGBA; the window is fully opaque (its
    // background covers every pixel), so premultiplication is the
    // identity here and the channels read as straight RGB.
    let blank = PremultipliedRgbaColor {
        red: 0,
        green: 0,
        blue: 0,
        alpha: 0,
    };
    let mut buffer = vec![blank; WIDTH * HEIGHT];
    let drawn = window.draw_if_needed(|renderer| {
        renderer.render(&mut buffer, WIDTH);
    });
    if !drawn {
        return Err("software window did not draw".into());
    }
    let mut bytes = format!("P6\n{WIDTH} {HEIGHT}\n255\n").into_bytes();
    for pixel in &buffer {
        bytes.extend_from_slice(&[pixel.red, pixel.green, pixel.blue]);
    }
    std::fs::write(path, bytes)?;
    println!("bacchetta-gui: screenshot written to {path}");
    Ok(())
}
