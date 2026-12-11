//! egui view: renders UI state and turns clicks into controller [`Command`]s.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use eframe::egui::{self, Color32, RichText};
use zeroize::Zeroizing;

use super::controller::{Command, Event, LibraryItem, Options, UiHandle, spawn};
use crate::aci::decode_link;
use crate::app;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Page {
    Publish,
    Download,
    Library,
    Recipients,
    Channels,
    Network,
}

const PAGES: [(Page, &str); 6] = [
    (Page::Publish, "⬆  Publish"),
    (Page::Download, "⬇  Download"),
    (Page::Library, "☰  Library"),
    (Page::Recipients, "🔑  Recipients"),
    (Page::Channels, "📡  Channels"),
    (Page::Network, "🌐  Network"),
];

#[derive(PartialEq, Eq)]
enum Phase {
    Locked,
    Starting(Instant),
    Running,
}

/// What a pasted link allows, shown while typing.
#[derive(Debug, PartialEq, Eq)]
enum LinkKind {
    Empty,
    Full,
    AciOnly,
    Invalid,
}

fn link_kind(s: &str) -> LinkKind {
    let s = s.trim();
    if s.is_empty() {
        return LinkKind::Empty;
    }
    match decode_link(s) {
        Ok((_, Some(_))) => LinkKind::Full,
        Ok((_, None)) => LinkKind::AciOnly,
        Err(_) => LinkKind::Invalid,
    }
}

struct Toast {
    text: String,
    error: bool,
    until: Instant,
}

/// The desktop app. Owns the tokio runtime the node runs on.
pub struct App {
    rt: tokio::runtime::Runtime,
    ctl: UiHandle,
    phase: Phase,
    page: Page,
    // Unlock
    data_dir: String,
    sam: String,
    pass: Zeroizing<String>,
    confirm: Zeroizing<String>,
    show_pass: bool,
    unlock_error: Option<String>,
    // Network
    dht_destination: String,
    peers: usize,
    peer_input: String,
    // Publish
    publish_file: Option<(PathBuf, u64)>,
    publish_recipients: String,
    publishing: Option<Instant>,
    link: Option<Zeroizing<String>>,
    show_link: bool,
    seeding: Option<Result<usize, ()>>,
    // Download
    download_link: Zeroizing<String>,
    downloading: Option<Instant>,
    last_download: Option<(PathBuf, u64)>,
    // Lists
    library: Vec<LibraryItem>,
    library_filter: String,
    recipients: Vec<String>,
    channels: Vec<String>,
    // Channels
    point_channel: String,
    point_aci: String,
    resolve_input: String,
    resolving: bool,
    resolved: Option<Option<(u64, String)>>,
    toasts: Vec<Toast>,
}

impl App {
    /// Builds the app and starts its controller on `rt`.
    #[must_use]
    pub fn new(cc: &eframe::CreationContext<'_>, rt: tokio::runtime::Runtime) -> Self {
        cc.egui_ctx.all_styles_mut(|s| {
            s.spacing.item_spacing = egui::vec2(8.0, 8.0);
            s.spacing.button_padding = egui::vec2(10.0, 5.0);
        });
        let ctx = cc.egui_ctx.clone();
        let ctl = spawn(rt.handle(), Options::default(), move || {
            ctx.request_repaint()
        });
        Self {
            rt,
            ctl,
            phase: Phase::Locked,
            page: Page::Publish,
            data_dir: app::default_data_dir().display().to_string(),
            sam: "127.0.0.1:7656".into(),
            pass: Zeroizing::default(),
            confirm: Zeroizing::default(),
            show_pass: false,
            unlock_error: None,
            dht_destination: String::new(),
            peers: 0,
            peer_input: String::new(),
            publish_file: None,
            publish_recipients: String::new(),
            publishing: None,
            link: None,
            show_link: false,
            seeding: None,
            download_link: Zeroizing::default(),
            downloading: None,
            last_download: None,
            library: Vec::new(),
            library_filter: String::new(),
            recipients: Vec::new(),
            channels: Vec::new(),
            point_channel: String::new(),
            point_aci: String::new(),
            resolve_input: String::new(),
            resolving: false,
            resolved: None,
            toasts: Vec::new(),
        }
    }

    fn send(&self, cmd: Command) {
        let _ = self.ctl.commands.send(cmd);
    }

    fn toast(&mut self, text: impl Into<String>, error: bool) {
        let secs = if error { 12 } else { 5 };
        self.toasts.push(Toast {
            text: text.into(),
            error,
            until: Instant::now() + Duration::from_secs(secs),
        });
        let extra = self.toasts.len().saturating_sub(4);
        self.toasts.drain(..extra);
    }

    fn copy(&mut self, ctx: &egui::Context, text: String, what: &str) {
        ctx.copy_text(text);
        self.toast(format!("{what} copied to clipboard"), false);
    }

    fn apply(&mut self, e: Event) {
        match e {
            Event::Started { dht_destination } => {
                self.phase = Phase::Running;
                self.unlock_error = None;
                self.dht_destination = dht_destination;
                self.toast("Node started", false);
            }
            Event::Status { peers } => self.peers = peers,
            Event::PeersAdded { admitted, peers } => {
                self.peers = peers;
                self.toast(
                    format!("Joined through {admitted} peer(s) · {peers} known"),
                    admitted == 0,
                );
            }
            Event::Published { link } => {
                self.publishing = None;
                self.link = Some(link);
                self.show_link = false;
                self.seeding = None;
                self.publish_file = None;
                self.toast("Published — share the link with your readers", false);
            }
            Event::Seeded { replicas } => self.seeding = Some(Ok(replicas)),
            Event::Downloaded { path, bytes } => {
                self.downloading = None;
                self.toast(format!("Saved {}", human_bytes(bytes)), false);
                self.last_download = Some((path, bytes));
            }
            Event::Library(items) => self.library = items,
            Event::Recipients(k) => self.recipients = k,
            Event::Channels(c) => {
                if self.point_channel.is_empty()
                    && let Some(first) = c.first()
                {
                    self.point_channel.clone_from(first);
                }
                self.channels = c;
            }
            Event::Pointed { seq, stored } => {
                self.toast(
                    format!("Channel updated (version {seq}, stored on {stored} routers)"),
                    stored == 0,
                );
            }
            Event::Resolved { target, .. } => {
                self.resolving = false;
                self.resolved = Some(target);
            }
            Event::Error { context, message } => {
                match context {
                    "create" | "unlock" => {
                        self.phase = Phase::Locked;
                        self.unlock_error = Some(message.clone());
                    }
                    "publish" => self.publishing = None,
                    "seeding" => self.seeding = Some(Err(())),
                    "download" => self.downloading = None,
                    "resolve" => self.resolving = false,
                    _ => {}
                }
                self.toast(format!("{}: {message}", title_case(context)), true);
            }
            Event::Stopped => self.phase = Phase::Locked,
        }
    }

    // ----- Unlock -----------------------------------------------------------------------

    fn unlock_screen(&mut self, ui: &mut egui::Ui) {
        let starting = matches!(self.phase, Phase::Starting(_));
        let data_dir = PathBuf::from(self.data_dir.trim());
        let creating = !app::has_key(&data_dir);
        ui.vertical_centered(|ui| {
            ui.add_space((ui.available_height() * 0.12).max(16.0));
            ui.heading(RichText::new("i2pfs").size(30.0).strong());
            ui.label(RichText::new("Anonymous file sharing over I2P").weak());
            ui.add_space(12.0);
            card(ui, |ui| {
                ui.set_max_width(440.0);
                ui.label(RichText::new(if creating { "Create your node" } else { "Unlock your node" }).strong().size(17.0));
                if creating {
                    ui.label(RichText::new("No node key found in this folder. Choose a passphrase to protect it.").weak());
                }
                ui.add_space(4.0);
                egui::Grid::new("unlock").num_columns(2).spacing([10.0, 8.0]).show(ui, |ui| {
                    ui.label("Data folder");
                    ui.horizontal(|ui| {
                        ui.add(egui::TextEdit::singleline(&mut self.data_dir).desired_width(230.0));
                        if ui.button("Browse…").clicked()
                            && let Some(dir) = rfd::FileDialog::new().set_directory(&data_dir).pick_folder()
                        {
                            self.data_dir = dir.display().to_string();
                        }
                    });
                    ui.end_row();
                    ui.label("I2P router (SAM)");
                    ui.add(egui::TextEdit::singleline(&mut self.sam).desired_width(230.0).hint_text("127.0.0.1:7656"));
                    ui.end_row();
                    ui.label("Passphrase");
                    ui.horizontal(|ui| {
                        let r = ui.add(egui::TextEdit::singleline(&mut *self.pass).password(!self.show_pass).desired_width(230.0));
                        if !starting && self.pass.is_empty() && !ui.memory(|m| m.has_focus(r.id)) && ui.memory(|m| m.focused().is_none()) {
                            r.request_focus();
                        }
                        ui.toggle_value(&mut self.show_pass, "👁").on_hover_text("Show passphrase");
                    });
                    ui.end_row();
                    if creating {
                        ui.label("Repeat");
                        ui.add(egui::TextEdit::singleline(&mut *self.confirm).password(!self.show_pass).desired_width(230.0));
                        ui.end_row();
                    }
                });
                if creating && !self.confirm.is_empty() && *self.confirm != *self.pass {
                    ui.colored_label(ui.visuals().warn_fg_color, "Passphrases do not match yet");
                }
                if let Some(err) = &self.unlock_error {
                    ui.colored_label(ui.visuals().error_fg_color, err);
                }
                ui.add_space(4.0);
                let ready = !starting && !self.pass.is_empty() && (!creating || *self.confirm == *self.pass);
                let label = if creating { "Create node" } else { "Unlock" };
                let enter = ui.input(|i| i.key_pressed(egui::Key::Enter));
                ui.horizontal(|ui| {
                    let clicked = ui.add_enabled(ready, egui::Button::new(RichText::new(label).strong())).clicked();
                    if ready && (clicked || enter) {
                        self.submit_unlock(data_dir.clone(), creating);
                    }
                    if let Phase::Starting(since) = self.phase {
                        ui.spinner();
                        ui.label(format!("Starting… {}s", since.elapsed().as_secs()));
                    }
                });
                if starting {
                    ui.label(
                        RichText::new("Connecting to I2P and building tunnels. The first start can take a few minutes.")
                            .weak()
                            .small(),
                    );
                }
            });
        });
    }

    fn submit_unlock(&mut self, data_dir: PathBuf, creating: bool) {
        let Ok(sam) = self.sam.trim().parse() else {
            self.unlock_error = Some("The router address must look like 127.0.0.1:7656".into());
            return;
        };
        self.unlock_error = None;
        // Moving the strings out leaves empty fields; the moved buffers are wiped on drop.
        let passphrase = Zeroizing::new(std::mem::take(&mut *self.pass));
        let confirm = Zeroizing::new(std::mem::take(&mut *self.confirm));
        self.phase = Phase::Starting(Instant::now());
        self.send(if creating {
            Command::Create {
                data_dir,
                sam,
                passphrase,
                confirm,
            }
        } else {
            Command::Unlock {
                data_dir,
                sam,
                passphrase,
            }
        });
    }

    // ----- Pages ------------------------------------------------------------------------

    fn publish_page(&mut self, ui: &mut egui::Ui) {
        page_header(
            ui,
            "Publish a file",
            "Encrypts the file, stores it on this node and hands it to a few other nodes.",
        );
        let dropped = ui.input(|i| i.raw.dropped_files.first().map(|f| f.path().to_path_buf()));
        if let Some(path) = dropped {
            self.pick_publish_file(path);
        }
        let hovering = ui.input(|i| !i.raw.hovered_files.is_empty());
        let stroke = if hovering {
            ui.visuals().selection.stroke
        } else {
            ui.visuals().widgets.noninteractive.bg_stroke
        };
        egui::Frame::new()
            .stroke(stroke)
            .corner_radius(8.0)
            .inner_margin(18.0)
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.vertical_centered(|ui| match &self.publish_file {
                    Some((path, size)) => {
                        let name = path.file_name().map_or_else(
                            || path.display().to_string(),
                            |n| n.to_string_lossy().into_owned(),
                        );
                        ui.label(RichText::new(format!("📄 {name}")).strong());
                        ui.label(RichText::new(human_bytes(*size)).weak());
                        if ui.small_button("Choose another…").clicked() {
                            self.choose_publish_file();
                        }
                    }
                    None => {
                        ui.label(
                            RichText::new(if hovering {
                                "Release to select the file"
                            } else {
                                "Drop a file here"
                            })
                            .size(16.0),
                        );
                        if ui.button("Choose file…").clicked() {
                            self.choose_publish_file();
                        }
                    }
                });
            });
        ui.add_space(4.0);
        ui.collapsing("Only for specific people (optional)", |ui| {
            ui.label(
                RichText::new("Paste their recipient keys (i2pfsrk:…), one per line. They can then open the file with the short link.")
                    .weak(),
            );
            ui.add(
                egui::TextEdit::multiline(&mut self.publish_recipients)
                    .desired_rows(2)
                    .desired_width(f32::INFINITY)
                    .hint_text("i2pfsrk:…"),
            );
        });
        ui.horizontal(|ui| {
            let ready = self.publish_file.is_some() && self.publishing.is_none();
            if ui
                .add_enabled(ready, egui::Button::new(RichText::new("Publish").strong()))
                .clicked()
                && let Some((file, _)) = self.publish_file.clone()
            {
                self.publishing = Some(Instant::now());
                let recipients = self.publish_recipients.lines().map(str::to_owned).collect();
                self.send(Command::Publish { file, recipients });
            }
            if let Some(since) = self.publishing {
                ui.spinner();
                ui.label(format!("Encrypting… {}s", since.elapsed().as_secs()));
            }
        });
        let link = self
            .link
            .as_ref()
            .map(|l| Zeroizing::new(l.as_str().to_owned()));
        if let Some(link) = link {
            ui.add_space(8.0);
            card(ui, |ui| {
                ui.label(RichText::new("Your link").strong());
                ui.label(
                    RichText::new(
                        "Anyone with this full link can read the file. Share it privately.",
                    )
                    .weak()
                    .small(),
                );
                ui.horizontal(|ui| {
                    let shown = if self.show_link {
                        abbreviate(&link)
                    } else {
                        "i2pfs:••••••••••••••••".into()
                    };
                    ui.monospace(shown);
                    ui.toggle_value(&mut self.show_link, "👁")
                        .on_hover_text("Show link");
                });
                ui.horizontal(|ui| {
                    if ui.button("Copy link").clicked() {
                        self.copy(ui.ctx(), link.to_string(), "Link");
                    }
                    if ui
                        .button("Copy ACI only")
                        .on_hover_text(
                            "Without the key: people can fetch it, only recipients can read it",
                        )
                        .clicked()
                    {
                        let aci = link.split('#').next().unwrap_or_default().to_owned();
                        self.copy(ui.ctx(), aci, "ACI");
                    }
                });
                match self.seeding {
                    None => {
                        ui.horizontal(|ui| {
                            ui.spinner();
                            ui.label(
                                RichText::new("Handing the file to other nodes… keep the app open")
                                    .weak(),
                            );
                        });
                    }
                    Some(Ok(n)) => {
                        ui.label(
                            RichText::new(format!("✔ Copied to {n} other node(s)"))
                                .color(ok_color(ui)),
                        );
                    }
                    Some(Err(())) => {
                        ui.colored_label(
                            ui.visuals().warn_fg_color,
                            "Could not reach other nodes yet; it will retry on next start",
                        );
                    }
                }
            });
        }
    }

    fn choose_publish_file(&mut self) {
        if let Some(path) = rfd::FileDialog::new().pick_file() {
            self.pick_publish_file(path);
        }
    }

    fn pick_publish_file(&mut self, path: PathBuf) {
        match std::fs::metadata(&path) {
            Ok(m) if m.is_file() => self.publish_file = Some((path, m.len())),
            Ok(_) => self.toast("Only single files can be published", true),
            Err(e) => self.toast(format!("Cannot read file: {e}"), true),
        }
    }

    fn download_page(&mut self, ui: &mut egui::Ui) {
        page_header(
            ui,
            "Download",
            "Paste a link you received. The file is fetched anonymously and decrypted on this computer.",
        );
        let r = ui.add(
            egui::TextEdit::singleline(&mut *self.download_link)
                .password(true)
                .desired_width(f32::INFINITY)
                .hint_text("i2pfs:…#i2pfsrc:…"),
        );
        let kind = link_kind(&self.download_link);
        match kind {
            LinkKind::Empty => {}
            LinkKind::Full => {
                ui.label(RichText::new("✔ Full link").color(ok_color(ui)));
            }
            LinkKind::AciOnly => {
                ui.colored_label(
                    ui.visuals().warn_fg_color,
                    "Short link (no key): works only if the file was shared with one of your recipient keys",
                );
            }
            LinkKind::Invalid => {
                ui.colored_label(ui.visuals().error_fg_color, "This is not an i2pfs link");
            }
        }
        ui.label(
            RichText::new(
                "Tip: save without an extension (e.g. “movie”) and the right one (.mp4, .pdf, …) is added automatically.",
            )
            .weak()
            .small(),
        );
        let ready =
            matches!(kind, LinkKind::Full | LinkKind::AciOnly) && self.downloading.is_none();
        let enter = r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
        ui.horizontal(|ui| {
            let clicked = ui
                .add_enabled(
                    ready,
                    egui::Button::new(RichText::new("Download…").strong()),
                )
                .clicked();
            if ready
                && (clicked || enter)
                && let Some(dest) = rfd::FileDialog::new().set_file_name("download").save_file()
            {
                self.downloading = Some(Instant::now());
                let link = Zeroizing::new(std::mem::take(&mut *self.download_link));
                self.send(Command::Download { link, dest });
            }
            if let Some(since) = self.downloading {
                ui.spinner();
                ui.label(format!(
                    "Finding providers and fetching… {}s",
                    since.elapsed().as_secs()
                ));
            }
        });
        if let Some((path, bytes)) = self.last_download.clone() {
            ui.add_space(8.0);
            card(ui, |ui| {
                ui.label(
                    RichText::new(format!("✔ Saved {}", human_bytes(bytes))).color(ok_color(ui)),
                );
                ui.horizontal(|ui| {
                    ui.monospace(path.display().to_string());
                    if ui.small_button("Copy path").clicked() {
                        self.copy(ui.ctx(), path.display().to_string(), "Path");
                    }
                });
            });
        }
    }

    fn library_page(&mut self, ui: &mut egui::Ui) {
        page_header(
            ui,
            "Library",
            "Content stored on this node. Pinned and replica content is shared with others.",
        );
        let total: u64 = self.library.iter().map(|i| i.bytes).sum();
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut self.library_filter)
                    .hint_text("🔍 Filter")
                    .desired_width(220.0),
            );
            if ui.button("⟳ Refresh").clicked() {
                self.send(Command::RefreshLibrary);
            }
            if ui
                .button("Clean up")
                .on_hover_text("Remove expired cached content")
                .clicked()
            {
                self.send(Command::Gc);
            }
            ui.label(
                RichText::new(format!(
                    "{} item(s) · {}",
                    self.library.len(),
                    human_bytes(total)
                ))
                .weak(),
            );
        });
        if self.library.is_empty() {
            empty_state(
                ui,
                "Nothing stored yet. Published and downloaded files appear here.",
            );
            return;
        }
        let filter = self.library_filter.trim().to_lowercase();
        let mut cmds = Vec::new();
        let mut copy = None;
        egui::Grid::new("library")
            .striped(true)
            .num_columns(4)
            .spacing([16.0, 6.0])
            .show(ui, |ui| {
                for h in ["Content", "Kind", "Size", ""] {
                    ui.label(RichText::new(h).strong());
                }
                ui.end_row();
                for item in self.library.iter().filter(|i| {
                    filter.is_empty() || i.link.contains(&filter) || i.class.contains(&filter)
                }) {
                    ui.monospace(abbreviate(&item.link))
                        .on_hover_text(&item.link);
                    badge(ui, item.class);
                    ui.label(human_bytes(item.bytes));
                    ui.horizontal(|ui| {
                        if ui.small_button("Copy ACI").clicked() {
                            copy = Some(item.link.clone());
                        }
                        let pinned = item.class == "pinned";
                        let (text, hint) = if pinned {
                            ("Unpin", "Stop keeping it; removed after 7 days")
                        } else {
                            ("Pin", "Keep it and share it with others")
                        };
                        if ui.small_button(text).on_hover_text(hint).clicked() {
                            cmds.push(Command::SetPinned {
                                aci: item.link.clone(),
                                pinned: !pinned,
                            });
                        }
                    });
                    ui.end_row();
                }
            });
        if let Some(link) = copy {
            self.copy(ui.ctx(), link, "ACI");
        }
        cmds.into_iter().for_each(|c| self.send(c));
    }

    fn recipients_page(&mut self, ui: &mut egui::Ui) {
        page_header(
            ui,
            "Recipient keys",
            "Give a key to people who publish for you: they encrypt to it, and you can open their files with the short link.",
        );
        if ui.button("＋ New recipient key").clicked() {
            self.send(Command::NewRecipient);
        }
        if self.recipients.is_empty() {
            empty_state(ui, "No recipient keys yet.");
        }
        let mut copy = None;
        for k in &self.recipients {
            card(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.monospace(abbreviate(k)).on_hover_text(k);
                    if ui.button("Copy").clicked() {
                        copy = Some(k.clone());
                    }
                });
            });
        }
        if let Some(k) = copy {
            self.copy(ui.ctx(), k, "Recipient key");
        }
    }

    fn channels_page(&mut self, ui: &mut egui::Ui) {
        page_header(
            ui,
            "Channels",
            "A channel is a fixed address that always points to the latest version of something you publish.",
        );
        let mut copy = None;
        card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("Your channels").strong());
                if ui.small_button("＋ New channel").clicked() {
                    self.send(Command::NewChannel);
                }
            });
            if self.channels.is_empty() {
                ui.label(RichText::new("None yet.").weak());
            }
            for c in &self.channels {
                ui.horizontal(|ui| {
                    ui.monospace(abbreviate(c)).on_hover_text(c);
                    if ui.small_button("Copy").clicked() {
                        copy = Some(c.clone());
                    }
                });
            }
        });
        if let Some(c) = copy {
            self.copy(ui.ctx(), c, "Channel address");
        }
        if !self.channels.is_empty() {
            card(ui, |ui| {
                ui.label(RichText::new("Point a channel at new content").strong());
                egui::Grid::new("point").num_columns(2).show(ui, |ui| {
                    ui.label("Channel");
                    egui::ComboBox::from_id_salt("channel")
                        .selected_text(abbreviate(&self.point_channel))
                        .width(300.0)
                        .show_ui(ui, |ui| {
                            for c in &self.channels {
                                ui.selectable_value(
                                    &mut self.point_channel,
                                    c.clone(),
                                    abbreviate(c),
                                );
                            }
                        });
                    ui.end_row();
                    ui.label("Content ACI");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.point_aci)
                            .desired_width(300.0)
                            .hint_text("i2pfs:…"),
                    );
                    ui.end_row();
                });
                let valid = matches!(
                    link_kind(&self.point_aci),
                    LinkKind::Full | LinkKind::AciOnly
                );
                if !self.point_aci.trim().is_empty() && !valid {
                    ui.colored_label(ui.visuals().error_fg_color, "Not a valid i2pfs link");
                }
                if ui
                    .add_enabled(valid, egui::Button::new("Update channel"))
                    .clicked()
                {
                    // Only the ACI goes into the pointer, never the key.
                    let aci = self
                        .point_aci
                        .split('#')
                        .next()
                        .unwrap_or_default()
                        .to_owned();
                    self.send(Command::PointChannel {
                        channel: self.point_channel.clone(),
                        aci,
                    });
                }
            });
        }
        card(ui, |ui| {
            ui.label(RichText::new("Look up a channel").strong());
            ui.horizontal(|ui| {
                let r = ui.add(
                    egui::TextEdit::singleline(&mut self.resolve_input)
                        .desired_width(320.0)
                        .hint_text("i2pfsmp:…"),
                );
                let enter = r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                let ready = !self.resolve_input.trim().is_empty() && !self.resolving;
                let clicked = ui
                    .add_enabled(ready, egui::Button::new("Look up"))
                    .clicked();
                if ready && (clicked || enter) {
                    self.resolving = true;
                    self.resolved = None;
                    self.send(Command::Resolve(self.resolve_input.clone()));
                }
                if self.resolving {
                    ui.spinner();
                }
            });
            match self.resolved.clone() {
                Some(Some((seq, target))) => {
                    ui.horizontal(|ui| {
                        ui.monospace(abbreviate(&target)).on_hover_text(&target);
                        ui.label(RichText::new(format!("version {seq}")).weak());
                        if ui.button("Download…").clicked() {
                            *self.download_link = target.clone();
                            self.page = Page::Download;
                        }
                    });
                }
                Some(None) => {
                    ui.colored_label(
                        ui.visuals().warn_fg_color,
                        "Channel not found (its owner may be offline)",
                    );
                }
                None => {}
            }
        });
    }

    fn network_page(&mut self, ui: &mut egui::Ui) {
        page_header(
            ui,
            "Network",
            "Your node is part of the I2PFS network. More peers make lookups faster and content more available.",
        );
        card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new(self.peers.to_string()).size(28.0).strong());
                ui.label("DHT peers known");
            });
            if self.peers == 0 {
                ui.colored_label(
                    ui.visuals().warn_fg_color,
                    "Not connected to anyone yet — add a peer below.",
                );
            }
        });
        card(ui, |ui| {
            ui.label(RichText::new("Invite others").strong());
            ui.label(
                RichText::new("Send this address to friends; they paste it under “Join through peers”. It stays the same for up to 48 hours.")
                    .weak(),
            );
            if ui.button("Copy my node address").clicked() {
                self.copy(ui.ctx(), self.dht_destination.clone(), "Node address");
            }
        });
        card(ui, |ui| {
            ui.label(RichText::new("Join through peers").strong());
            ui.label(RichText::new("Paste node addresses you received, one per line. They are remembered for next time.").weak());
            ui.add(
                egui::TextEdit::multiline(&mut self.peer_input)
                    .desired_rows(3)
                    .desired_width(f32::INFINITY)
                    .hint_text("node address (Base64)"),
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
        });
    }

    // ----- Chrome -----------------------------------------------------------------------

    fn sidebar(&mut self, ui: &mut egui::Ui) {
        ui.add_space(10.0);
        ui.label(RichText::new("i2pfs").size(22.0).strong());
        let (color, text) = if self.peers > 0 {
            (ok_color(ui), format!("● Online · {} peers", self.peers))
        } else {
            (ui.visuals().warn_fg_color, "● Waiting for peers".into())
        };
        ui.label(RichText::new(text).color(color).small());
        ui.add_space(10.0);
        for (page, name) in PAGES {
            let selected = self.page == page;
            let label = RichText::new(name).size(15.0);
            if ui
                .add_sized(
                    [ui.available_width(), 30.0],
                    egui::Button::selectable(selected, label),
                )
                .clicked()
            {
                self.page = page;
                if page == Page::Library {
                    self.send(Command::RefreshLibrary);
                }
            }
        }
        ui.with_layout(egui::Layout::bottom_up(egui::Align::LEFT), |ui| {
            ui.add_space(8.0);
            egui::widgets::global_theme_preference_buttons(ui);
        });
    }

    fn toasts(&mut self, ctx: &egui::Context) {
        let now = Instant::now();
        self.toasts.retain(|t| t.until > now);
        if self.toasts.is_empty() {
            return;
        }
        let mut dismiss = None;
        egui::Area::new(egui::Id::unique("toasts"))
            .anchor(egui::Align2::RIGHT_BOTTOM, [-14.0, -14.0])
            .order(egui::Order::Foreground)
            .show(ctx, |ui| {
                for (i, t) in self.toasts.iter().enumerate() {
                    let fill = if t.error {
                        ui.visuals().error_fg_color
                    } else {
                        ui.visuals().selection.bg_fill
                    };
                    egui::Frame::new()
                        .fill(fill)
                        .corner_radius(6.0)
                        .inner_margin(10.0)
                        .show(ui, |ui| {
                            ui.set_max_width(380.0);
                            ui.horizontal(|ui| {
                                ui.label(RichText::new(&t.text).color(Color32::WHITE));
                                if ui.small_button("✖").clicked() {
                                    dismiss = Some(i);
                                }
                            });
                        });
                }
            });
        if let Some(i) = dismiss {
            self.toasts.remove(i);
        }
        ctx.request_repaint_after(Duration::from_millis(500));
    }
}

fn card<R>(ui: &mut egui::Ui, add: impl FnOnce(&mut egui::Ui) -> R) -> R {
    egui::Frame::group(ui.style())
        .corner_radius(8.0)
        .inner_margin(12.0)
        .show(ui, add)
        .inner
}

fn page_header(ui: &mut egui::Ui, title: &str, subtitle: &str) {
    ui.add_space(6.0);
    ui.heading(RichText::new(title).strong());
    ui.label(RichText::new(subtitle).weak());
    ui.add_space(6.0);
}

fn empty_state(ui: &mut egui::Ui, text: &str) {
    ui.add_space(24.0);
    ui.vertical_centered(|ui| ui.label(RichText::new(text).weak()));
}

fn badge(ui: &mut egui::Ui, class: &str) {
    let color = match class {
        "pinned" => ok_color(ui),
        "replica" => ui.visuals().hyperlink_color,
        _ => ui.visuals().weak_text_color(),
    };
    ui.label(RichText::new(class).color(color).small());
}

fn ok_color(ui: &egui::Ui) -> Color32 {
    if ui.visuals().dark_mode {
        Color32::from_rgb(110, 200, 120)
    } else {
        Color32::from_rgb(30, 130, 50)
    }
}

fn title_case(s: &str) -> String {
    let mut c = s.chars();
    c.next()
        .map_or_else(String::new, |f| f.to_uppercase().chain(c).collect())
}

fn abbreviate(s: &str) -> String {
    let n = s.chars().count();
    if n <= 36 {
        return s.to_owned();
    }
    let head: String = s.chars().take(22).collect();
    let tail: String = s.chars().skip(n - 8).collect();
    format!("{head}…{tail}")
}

#[expect(clippy::cast_precision_loss, reason = "display rounding only")]
fn human_bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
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
        let busy = matches!(self.phase, Phase::Starting(_))
            || self.publishing.is_some()
            || self.downloading.is_some()
            || (self.link.is_some() && self.seeding.is_none());
        if busy {
            // Keep elapsed-time counters ticking.
            ui.ctx().request_repaint_after(Duration::from_secs(1));
        }
        if self.phase == Phase::Running {
            egui::Panel::left("nav")
                .resizable(false)
                .exact_size(190.0)
                .show(ui, |ui| self.sidebar(ui));
        }
        egui::CentralPanel::default().show(ui, |ui| {
            if self.phase == Phase::Running {
                egui::ScrollArea::vertical().show(ui, |ui| match self.page {
                    Page::Publish => self.publish_page(ui),
                    Page::Download => self.download_page(ui),
                    Page::Library => self.library_page(ui),
                    Page::Recipients => self.recipients_page(ui),
                    Page::Channels => self.channels_page(ui),
                    Page::Network => self.network_page(ui),
                });
            } else {
                self.unlock_screen(ui);
            }
        });
        let ctx = ui.ctx().clone();
        self.toasts(&ctx);
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        // Stop services and persist the routing table before the runtime goes away.
        self.send(Command::Shutdown);
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            match self.ctl.events.recv_timeout(Duration::from_millis(100)) {
                Ok(Event::Stopped) | Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                _ => {}
            }
        }
        let _ = &self.rt;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aci::{Aci, Codec, ReadCap, encode_link};

    #[test]
    fn link_kinds() {
        let aci = Aci::for_block(Codec::Root, b"x");
        assert_eq!(link_kind("  "), LinkKind::Empty);
        assert_eq!(
            link_kind(&encode_link(&aci, Some(&ReadCap::generate()))),
            LinkKind::Full
        );
        assert_eq!(link_kind(&encode_link(&aci, None)), LinkKind::AciOnly);
        assert_eq!(link_kind("https://example.com"), LinkKind::Invalid);
    }

    #[test]
    fn formatting_helpers() {
        assert_eq!(human_bytes(512), "512 B");
        assert_eq!(human_bytes(1536), "1.5 KiB");
        assert_eq!(human_bytes(5 << 30), "5.0 GiB");
        assert_eq!(abbreviate("short"), "short");
        let long = "i2pfs:".to_owned() + &"a".repeat(58);
        let a = abbreviate(&long);
        assert!(a.starts_with("i2pfs:") && a.contains('…') && a.chars().count() == 31);
        assert_eq!(title_case("download"), "Download");
    }
}
