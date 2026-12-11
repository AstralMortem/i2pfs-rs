//! egui view: renders UI state and turns clicks into controller [`Command`]s.

use std::path::PathBuf;
use std::time::Duration;

use eframe::egui;
use zeroize::Zeroizing;

use super::controller::{Command, Event, LibraryItem, Options, UiHandle, spawn};
use crate::app;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Status,
    Publish,
    Download,
    Library,
    Recipients,
    Channels,
}

#[derive(PartialEq, Eq)]
enum Phase {
    Locked,
    Starting,
    Running,
}

/// The desktop app. Owns the tokio runtime the node runs on.
pub struct App {
    rt: tokio::runtime::Runtime,
    ctl: UiHandle,
    phase: Phase,
    tab: Tab,
    data_dir: String,
    sam: String,
    pass: Zeroizing<String>,
    confirm: Zeroizing<String>,
    dht_destination: String,
    peers: usize,
    publish_file: Option<PathBuf>,
    publish_recipients: String,
    publishing: bool,
    link: Option<Zeroizing<String>>,
    show_link: bool,
    seeding: Option<String>,
    download_link: Zeroizing<String>,
    downloading: bool,
    library: Vec<LibraryItem>,
    recipients: Vec<String>,
    channels: Vec<String>,
    point_channel: String,
    point_aci: String,
    resolve_input: String,
    resolved: Option<String>,
    peer_input: String,
    messages: Vec<String>,
}

impl App {
    /// Builds the app and starts its controller on `rt`.
    #[must_use]
    pub fn new(cc: &eframe::CreationContext<'_>, rt: tokio::runtime::Runtime) -> Self {
        let ctx = cc.egui_ctx.clone();
        let ctl = spawn(rt.handle(), Options::default(), move || {
            ctx.request_repaint()
        });
        Self {
            rt,
            ctl,
            phase: Phase::Locked,
            tab: Tab::Status,
            data_dir: app::default_data_dir().display().to_string(),
            sam: "127.0.0.1:7656".into(),
            pass: Zeroizing::default(),
            confirm: Zeroizing::default(),
            dht_destination: String::new(),
            peers: 0,
            publish_file: None,
            publish_recipients: String::new(),
            publishing: false,
            link: None,
            show_link: false,
            seeding: None,
            download_link: Zeroizing::default(),
            downloading: false,
            library: Vec::new(),
            recipients: Vec::new(),
            channels: Vec::new(),
            point_channel: String::new(),
            point_aci: String::new(),
            resolve_input: String::new(),
            resolved: None,
            peer_input: String::new(),
            messages: Vec::new(),
        }
    }

    fn send(&self, cmd: Command) {
        let _ = self.ctl.commands.send(cmd);
    }

    fn note(&mut self, m: String) {
        self.messages.push(m);
        let extra = self.messages.len().saturating_sub(6);
        self.messages.drain(..extra);
    }

    fn apply(&mut self, e: Event) {
        match e {
            Event::Started { dht_destination } => {
                self.phase = Phase::Running;
                self.dht_destination = dht_destination;
            }
            Event::Status { peers } => self.peers = peers,
            Event::PeersAdded { admitted, peers } => {
                self.peers = peers;
                self.note(format!(
                    "joined through {admitted} peer(s); {peers} peer(s) known"
                ));
            }
            Event::Published { link } => {
                self.publishing = false;
                self.link = Some(link);
                self.show_link = false;
                self.seeding = Some("seeding to first replicas…".into());
            }
            Event::Seeded { replicas } => {
                self.seeding = Some(format!("seed closed: {replicas} complete replica(s)"))
            }
            Event::Downloaded { path, bytes } => {
                self.downloading = false;
                self.note(format!("saved {bytes} bytes to {}", path.display()));
            }
            Event::Library(items) => self.library = items,
            Event::Recipients(k) => self.recipients = k,
            Event::Channels(c) => self.channels = c,
            Event::Pointed { seq, stored } => self.note(format!(
                "pointer updated (seq {seq}, stored on {stored} routers)"
            )),
            Event::Resolved { target, .. } => {
                self.resolved = Some(target.map_or_else(
                    || "not found".into(),
                    |(seq, t)| format!("{t}  (seq {seq})"),
                ));
            }
            Event::Error { context, message } => {
                if matches!(context, "create" | "unlock") {
                    self.phase = Phase::Locked;
                }
                match context {
                    "publish" => self.publishing = false,
                    "download" => self.downloading = false,
                    _ => {}
                }
                self.note(format!("{context}: {message}"));
            }
            Event::Stopped => self.phase = Phase::Locked,
        }
    }

    fn unlock_screen(&mut self, ui: &mut egui::Ui) {
        ui.heading("i2pfs");
        egui::Grid::new("unlock").num_columns(2).show(ui, |ui| {
            ui.label("Data directory");
            ui.text_edit_singleline(&mut self.data_dir);
            ui.end_row();
            ui.label("SAM bridge");
            ui.text_edit_singleline(&mut self.sam);
            ui.end_row();
            ui.label("Passphrase");
            ui.add(egui::TextEdit::singleline(&mut *self.pass).password(true));
            ui.end_row();
        });
        let data_dir = PathBuf::from(self.data_dir.trim());
        let creating = !app::has_key(&data_dir);
        if creating {
            ui.horizontal(|ui| {
                ui.label("Repeat passphrase");
                ui.add(egui::TextEdit::singleline(&mut *self.confirm).password(true));
            });
        }
        let starting = self.phase == Phase::Starting;
        let label = if creating { "Create node" } else { "Unlock" };
        ui.horizontal(|ui| {
            if ui
                .add_enabled(!starting && !self.pass.is_empty(), egui::Button::new(label))
                .clicked()
            {
                match self.sam.trim().parse() {
                    Err(_) => self.note("SAM bridge must look like 127.0.0.1:7656".into()),
                    Ok(sam) => {
                        // Moving the strings out leaves empty fields; the moved buffers are wiped on drop.
                        let passphrase = Zeroizing::new(std::mem::take(&mut *self.pass));
                        let confirm = Zeroizing::new(std::mem::take(&mut *self.confirm));
                        self.phase = Phase::Starting;
                        self.send(if creating {
                            Command::Create {
                                data_dir: data_dir.clone(),
                                sam,
                                passphrase,
                                confirm,
                            }
                        } else {
                            Command::Unlock {
                                data_dir: data_dir.clone(),
                                sam,
                                passphrase,
                            }
                        });
                    }
                }
            }
            if starting {
                ui.spinner();
                ui.label("starting node (tunnels can take a few minutes)…");
            }
        });
    }

    fn status_tab(&mut self, ui: &mut egui::Ui) {
        ui.label(format!("Node running · {} DHT peer(s)", self.peers));
        ui.label("This node's DHT Destination (share it so others can bootstrap from you):");
        ui.horizontal(|ui| {
            if ui.button("Copy DHT Destination").clicked() {
                ui.ctx().copy_text(self.dht_destination.clone());
            }
        });
        ui.separator();
        ui.label("Join through other nodes: paste their DHT Destinations, one per line (saved to bootstrap.txt):");
        ui.add(
            egui::TextEdit::multiline(&mut self.peer_input)
                .desired_rows(3)
                .desired_width(f32::INFINITY),
        );
        if ui
            .add_enabled(
                !self.peer_input.trim().is_empty(),
                egui::Button::new("Join"),
            )
            .clicked()
        {
            let text = std::mem::take(&mut self.peer_input);
            self.send(Command::AddPeers(text));
        }
    }

    fn publish_tab(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            if ui.button("Choose file…").clicked()
                && let Some(f) = rfd::FileDialog::new().pick_file()
            {
                self.publish_file = Some(f);
            }
            ui.label(
                self.publish_file
                    .as_ref()
                    .map_or_else(|| "no file chosen".into(), |f| f.display().to_string()),
            );
        });
        ui.label("Recipient keys (optional, one i2pfsrk: per line):");
        ui.text_edit_multiline(&mut self.publish_recipients);
        ui.horizontal(|ui| {
            let ready = self.publish_file.is_some() && !self.publishing;
            if ui
                .add_enabled(ready, egui::Button::new("Publish"))
                .clicked()
                && let Some(file) = self.publish_file.clone()
            {
                self.publishing = true;
                let recipients = self.publish_recipients.lines().map(str::to_owned).collect();
                self.send(Command::Publish { file, recipients });
            }
            if self.publishing {
                ui.spinner();
            }
        });
        if let Some(link) = &self.link {
            ui.separator();
            ui.label("Access link (contains the key — share it only with intended readers):");
            ui.horizontal(|ui| {
                let shown = if self.show_link {
                    link.as_str().to_owned()
                } else {
                    "•".repeat(24)
                };
                ui.monospace(shown);
                if ui
                    .button(if self.show_link { "Hide" } else { "Show" })
                    .clicked()
                {
                    self.show_link = !self.show_link;
                }
                if ui.button("Copy").clicked() {
                    ui.ctx().copy_text(link.as_str().to_owned());
                }
            });
        }
        if let Some(s) = &self.seeding {
            ui.label(s);
        }
    }

    fn download_tab(&mut self, ui: &mut egui::Ui) {
        ui.label("Link (i2pfs:… with #i2pfsrc:…, or ACI only if you are a recipient):");
        ui.add(
            egui::TextEdit::singleline(&mut *self.download_link)
                .password(true)
                .desired_width(f32::INFINITY),
        );
        ui.horizontal(|ui| {
            let ready = !self.download_link.trim().is_empty() && !self.downloading;
            if ui
                .add_enabled(ready, egui::Button::new("Download…"))
                .clicked()
                && let Some(dest) = rfd::FileDialog::new().save_file()
            {
                self.downloading = true;
                let link = Zeroizing::new(std::mem::take(&mut *self.download_link));
                self.send(Command::Download { link, dest });
            }
            if self.downloading {
                ui.spinner();
                ui.label("looking up providers and fetching…");
            }
        });
    }

    fn library_tab(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            if ui.button("Refresh").clicked() {
                self.send(Command::RefreshLibrary);
            }
            if ui.button("Collect garbage").clicked() {
                self.send(Command::Gc);
            }
        });
        let mut cmds = Vec::new();
        egui::ScrollArea::vertical().show(ui, |ui| {
            egui::Grid::new("library")
                .striped(true)
                .num_columns(4)
                .show(ui, |ui| {
                    for item in &self.library {
                        ui.monospace(abbreviate(&item.link));
                        ui.label(item.class);
                        ui.label(human_bytes(item.bytes));
                        ui.horizontal(|ui| {
                            if ui.small_button("Copy ACI").clicked() {
                                ui.ctx().copy_text(item.link.clone());
                            }
                            let pinned = item.class == "pinned";
                            if ui
                                .small_button(if pinned { "Unpin" } else { "Pin" })
                                .clicked()
                            {
                                cmds.push(Command::SetPinned {
                                    aci: item.link.clone(),
                                    pinned: !pinned,
                                });
                            }
                        });
                        ui.end_row();
                    }
                });
        });
        cmds.into_iter().for_each(|c| self.send(c));
    }

    fn recipients_tab(&mut self, ui: &mut egui::Ui) {
        if ui.button("New recipient key").clicked() {
            self.send(Command::NewRecipient);
        }
        ui.label("Give one of these to publishers so they can encrypt content to you:");
        for k in &self.recipients {
            ui.horizontal(|ui| {
                ui.monospace(abbreviate(k));
                if ui.small_button("Copy").clicked() {
                    ui.ctx().copy_text(k.clone());
                }
            });
        }
    }

    fn channels_tab(&mut self, ui: &mut egui::Ui) {
        if ui.button("New channel").clicked() {
            self.send(Command::NewChannel);
        }
        for c in &self.channels {
            ui.horizontal(|ui| {
                ui.monospace(abbreviate(c));
                if ui.small_button("Copy").clicked() {
                    ui.ctx().copy_text(c.clone());
                }
                if ui.small_button("Use").clicked() {
                    self.point_channel = c.clone();
                }
            });
        }
        ui.separator();
        ui.label("Point a channel you own at content:");
        egui::Grid::new("point").num_columns(2).show(ui, |ui| {
            ui.label("Channel");
            ui.text_edit_singleline(&mut self.point_channel);
            ui.end_row();
            ui.label("Target ACI");
            ui.text_edit_singleline(&mut self.point_aci);
            ui.end_row();
        });
        if ui.button("Update pointer").clicked() {
            self.send(Command::PointChannel {
                channel: self.point_channel.clone(),
                aci: self.point_aci.clone(),
            });
        }
        ui.separator();
        ui.label("Resolve any channel:");
        ui.horizontal(|ui| {
            ui.text_edit_singleline(&mut self.resolve_input);
            if ui.button("Resolve").clicked() {
                self.resolved = Some("resolving…".into());
                self.send(Command::Resolve(self.resolve_input.clone()));
            }
        });
        if let Some(r) = &self.resolved {
            ui.horizontal(|ui| {
                ui.monospace(r);
                if r.starts_with("i2pfs:")
                    && let Some(aci) = r.split_whitespace().next()
                    && ui.small_button("Download").clicked()
                {
                    *self.download_link = aci.to_owned();
                    self.tab = Tab::Download;
                }
            });
        }
    }
}

fn abbreviate(s: &str) -> String {
    if s.len() <= 32 {
        s.to_owned()
    } else {
        format!("{}…{}", &s[..20], &s[s.len() - 8..])
    }
}

fn human_bytes(n: u64) -> String {
    const UNITS: [&str; 4] = ["B", "KiB", "MiB", "GiB"];
    let mut v = n as f64;
    let mut u = 0;
    while v >= 1024.0 && u < UNITS.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 {
        format!("{n} B")
    } else {
        format!("{v:.1} {}", UNITS[u])
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        while let Ok(e) = self.ctl.events.try_recv() {
            self.apply(e);
        }
        if self.phase == Phase::Running {
            egui::Panel::top("tabs").show(ui, |ui| {
                ui.horizontal(|ui| {
                    for (tab, name) in [
                        (Tab::Status, "Status"),
                        (Tab::Publish, "Publish"),
                        (Tab::Download, "Download"),
                        (Tab::Library, "Library"),
                        (Tab::Recipients, "Recipients"),
                        (Tab::Channels, "Channels"),
                    ] {
                        ui.selectable_value(&mut self.tab, tab, name);
                    }
                });
            });
        }
        egui::Panel::bottom("messages").show(ui, |ui| {
            for m in &self.messages {
                ui.label(m);
            }
        });
        egui::CentralPanel::default().show(ui, |ui| match (&self.phase, self.tab) {
            (Phase::Locked | Phase::Starting, _) => self.unlock_screen(ui),
            (Phase::Running, Tab::Status) => self.status_tab(ui),
            (Phase::Running, Tab::Publish) => self.publish_tab(ui),
            (Phase::Running, Tab::Download) => self.download_tab(ui),
            (Phase::Running, Tab::Library) => self.library_tab(ui),
            (Phase::Running, Tab::Recipients) => self.recipients_tab(ui),
            (Phase::Running, Tab::Channels) => self.channels_tab(ui),
        });
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        // Stop services and persist the routing table before the runtime goes away.
        self.send(Command::Shutdown);
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while std::time::Instant::now() < deadline {
            match self.ctl.events.recv_timeout(Duration::from_millis(100)) {
                Ok(Event::Stopped) | Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                _ => {}
            }
        }
        let _ = &self.rt;
    }
}
