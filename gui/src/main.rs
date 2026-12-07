
//! osbx-gui: a desktop window for managing osbx (or Docker sbx) sandboxes.
//!
//! The UI never touches sandbox state itself: every action runs the sandbox
//! CLI (`osbx`, see `cli::Cli::detect`) on the background executor and reads
//! its `--json` output.

mod cli;
mod files;
mod input;
mod network;
mod project;
mod secrets;
mod theme;

use cli::{Cli, CreateRequest, Details, Sandbox};
use files::{Kind as EntryKind, Listing};
use gpui::{
    App, Application, Bounds, ClickEvent, ClipboardItem, Context, Div, ElementId, Entity, FocusHandle, Focusable,
    KeyBinding, SharedString, Stateful, Task, TitlebarOptions, Window, WindowBounds, WindowOptions, actions, div,
    prelude::*, px, rgb, size,
};
use input::{Submit, TextInput};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::time::Duration;

actions!(osbx_gui, [Refresh, NewSandbox, Quit]);

const POLL: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, PartialEq)]
enum Pane {
    Overview,
    Files,
    Logs,
}

#[derive(Clone, Copy, PartialEq)]
enum View {
    Sandboxes,
    Network,
}

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Browse,
    Create,
}

struct Notice {
    text: String,
    error: bool,
}

/// Most entries a directory shows; the rest are summed up in one row.
const MAX_ENTRIES: usize = 300;

#[derive(Default)]
struct DirState {
    listing: Option<Listing>,
    /// The scan in flight; only its result is applied.
    loading: Option<u64>,
    error: Option<String>,
}

#[derive(Clone, Copy, PartialEq)]
enum FileOp {
    Delete,
    Empty,
}

/// The Files pane: a lazily loaded disk usage tree of one sandbox.
struct FilesTree {
    root: String,
    dirs: HashMap<String, DirState>,
    expanded: HashSet<String>,
    confirm: Option<(String, FileOp)>,
    next_scan: u64,
}

impl FilesTree {
    fn new() -> Self {
        FilesTree { root: "/".into(), dirs: HashMap::new(), expanded: HashSet::new(), confirm: None, next_scan: 0 }
    }

    fn reset(&mut self, root: String) {
        self.root = root;
        self.dirs.clear();
        self.expanded.clear();
        self.confirm = None;
    }

    /// Forget `path` and everything below it.
    fn forget(&mut self, path: &str) {
        self.dirs.retain(|p, _| !files::is_within(p, path));
        self.expanded.retain(|p| !files::is_within(p, path));
    }
}

struct CreateForm {
    agent: usize,
    workspace: Entity<TextInput>,
    name: Entity<TextInput>,
    gpus: Entity<TextInput>,
    memory: Entity<TextInput>,
    publish: Entity<TextInput>,
}

struct SandboxManager {
    cli: Cli,
    terminal: Option<PathBuf>,
    focus: FocusHandle,

    sandboxes: Vec<Sandbox>,
    list_error: Option<String>,
    loaded: bool,
    refreshing: bool,

    selected: Option<String>,
    details: Option<Details>,
    details_error: Option<String>,
    pane: Pane,
    logs: Option<Result<String, String>>,

    mode: Mode,
    /// Label of the CLI action in flight; other actions wait for it.
    busy: Option<String>,
    confirm_remove: Option<String>,
    notice: Option<Notice>,

    create: CreateForm,
    port_input: Entity<TextInput>,
    rule_input: Entity<TextInput>,

    files: FilesTree,
    files_root: Entity<TextInput>,

    view: View,
    net: network::NetState,
    secret: secrets::SecretForm,

    _poll: Task<()>,
}

impl SandboxManager {
    fn new(cli: Cli, cx: &mut Context<Self>) -> Self {
        let cwd = std::env::current_dir().map(|p| p.display().to_string()).unwrap_or_default();
        let workspace = cx.new(|cx| TextInput::new("/path/to/project (empty: no workspace)", cx));
        if !cwd.is_empty() && cwd != "/" {
            workspace.update(cx, |i, cx| i.set_text(cwd, cx));
        }
        let create = CreateForm {
            agent: 0,
            workspace,
            name: cx.new(|cx| TextInput::new("default: <agent>-<folder>", cx)),
            gpus: cx.new(|cx| TextInput::new("all, none, 2, device=0,1 (default: all)", cx)),
            memory: cx.new(|cx| TextInput::new("e.g. 8g (default: no limit)", cx)),
            publish: cx.new(|cx| TextInput::new("e.g. 3000:8080, 5173", cx)),
        };
        let poll = cx.spawn(async move |this, cx| {
            loop {
                cx.background_executor().timer(POLL).await;
                if this.update(cx, |this, cx| this.refresh(cx)).is_err() {
                    break;
                }
            }
        });
        let mut this = SandboxManager {
            terminal: cli::terminal(),
            cli,
            focus: cx.focus_handle(),
            sandboxes: vec![],
            list_error: None,
            loaded: false,
            refreshing: false,
            selected: None,
            details: None,
            details_error: None,
            pane: Pane::Overview,
            logs: None,
            mode: Mode::Browse,
            busy: None,
            confirm_remove: None,
            notice: None,
            create,
            port_input: cx.new(|cx| TextInput::new("[HOST_IP:][HOST_PORT:]SANDBOX_PORT[/PROTO]", cx)),
            rule_input: cx.new(|cx| TextInput::new("api.example.com, 10.0.0.0/8", cx)),
            files: FilesTree::new(),
            view: View::Sandboxes,
            net: network::NetState::new(cx),
            secret: secrets::SecretForm::new(cx),
            files_root: cx.new(|cx| {
                let mut i = TextInput::new("/path/in/sandbox", cx);
                i.set_text("/", cx);
                i
            }),
            _poll: poll,
        };
        // The rule list filters as you type.
        cx.observe(&this.net.filter(), |_, _, cx| cx.notify()).detach();
        this.refresh(cx);
        this
    }

    // ------------------------------------------------------------- loading

    /// Reload the list and the selected sandbox's details (and logs, if shown).
    fn refresh(&mut self, cx: &mut Context<Self>) {
        if self.view == View::Network {
            self.refresh_network(cx);
        }
        if self.refreshing {
            return;
        }
        self.refreshing = true;
        let cli = self.cli.clone();
        let selected = self.selected.clone();
        let wanted = selected.clone();
        let want_logs = self.pane == Pane::Logs;
        cx.spawn(async move |this, cx| {
            let (list, details, logs) = cx
                .background_executor()
                .spawn(async move {
                    let list = cli.list();
                    let details = selected.as_deref().map(|n| cli.inspect(n));
                    let logs = selected.as_deref().filter(|_| want_logs).map(|n| cli.logs(n));
                    (list, details, logs)
                })
                .await;
            this.update(cx, |this, cx| {
                this.refreshing = false;
                this.loaded = true;
                match list {
                    Ok(l) => {
                        this.sandboxes = l;
                        this.list_error = None;
                    }
                    Err(e) => this.list_error = Some(e),
                }
                // Drop results for a sandbox that is no longer selected.
                if this.selected.is_some() && this.selected == wanted {
                    match details {
                        Some(Ok(d)) => {
                            this.details = Some(d);
                            this.details_error = None;
                        }
                        Some(Err(e)) => this.details_error = Some(e),
                        None => {}
                    }
                    if logs.is_some() {
                        this.logs = logs;
                    }
                }
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    fn select(&mut self, name: String, cx: &mut Context<Self>) {
        if self.selected.as_ref() != Some(&name) {
            self.details = None;
            self.details_error = None;
            self.logs = None;
            self.confirm_remove = None;
            self.secret.close(cx);
            self.files.reset("/".into());
            self.files_root.update(cx, |i, cx| i.set_text("/", cx));
        }
        self.selected = Some(name);
        self.mode = Mode::Browse;
        self.refreshing = false;
        self.refresh(cx);
        cx.notify();
    }

    fn set_pane(&mut self, pane: Pane, cx: &mut Context<Self>) {
        self.pane = pane;
        if pane == Pane::Logs {
            self.logs = None;
            self.refresh(cx);
        }
        if pane == Pane::Files && !self.files.dirs.contains_key(&self.files.root) {
            self.load_dir(self.files.root.clone(), cx);
        }
        cx.notify();
    }

    // ------------------------------------------------------------- actions

    /// Run a state-changing CLI command, then refresh. `done` sees its stdout.
    fn run(
        &mut self,
        label: impl Into<String>,
        args: Vec<String>,
        cx: &mut Context<Self>,
        done: impl FnOnce(&mut Self, String, &mut Context<Self>) + 'static,
    ) {
        self.run_with(label, args, cx, |this, res, cx| {
            if let Ok(out) = res {
                done(this, out, cx)
            }
        });
    }

    /// Like `run`, but `done` also runs when the command fails.
    fn run_with(
        &mut self,
        label: impl Into<String>,
        args: Vec<String>,
        cx: &mut Context<Self>,
        done: impl FnOnce(&mut Self, Result<String, String>, &mut Context<Self>) + 'static,
    ) {
        self.run_input(label, args, None, cx, done)
    }

    /// Like `run_with`, with `input` on the command's stdin.
    fn run_input(
        &mut self,
        label: impl Into<String>,
        args: Vec<String>,
        input: Option<String>,
        cx: &mut Context<Self>,
        done: impl FnOnce(&mut Self, Result<String, String>, &mut Context<Self>) + 'static,
    ) {
        if self.busy.is_some() {
            return;
        }
        let label = label.into();
        self.busy = Some(label.clone());
        self.notice = None;
        cx.notify();
        let cli = self.cli.clone();
        cx.spawn(async move |this, cx| {
            let res = cx.background_executor().spawn(async move { cli.run_input(&args, input.as_deref()) }).await;
            this.update(cx, |this, cx| {
                this.busy = None;
                this.notice = Some(match &res {
                    Ok(_) => Notice { text: format!("{label}: done"), error: false },
                    Err(e) => Notice { text: format!("{label}: {e}"), error: true },
                });
                done(this, res, cx);
                this.refreshing = false;
                this.refresh(cx);
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    // ------------------------------------------------------------- files

    /// Scan `path`, replacing any scan of it in flight.
    fn load_dir(&mut self, path: String, cx: &mut Context<Self>) {
        let Some(name) = self.selected.clone() else { return };
        let scan = self.files.next_scan;
        self.files.next_scan += 1;
        let st = self.files.dirs.entry(path.clone()).or_default();
        st.loading = Some(scan);
        st.error = None;
        cx.notify();
        let cli = self.cli.clone();
        cx.spawn(async move |this, cx| {
            let dir = path.clone();
            let res = cx.background_executor().spawn(async move { cli.list_dir(&name, &dir) }).await;
            this.update(cx, |this, cx| {
                let Some(st) = this.files.dirs.get_mut(&path).filter(|st| st.loading == Some(scan)) else { return };
                st.loading = None;
                match res {
                    Ok(l) => st.listing = Some(l),
                    Err(e) => st.error = Some(e),
                }
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    fn toggle_dir(&mut self, path: String, cx: &mut Context<Self>) {
        if !self.files.expanded.remove(&path) {
            self.files.expanded.insert(path.clone());
            if !self.files.dirs.contains_key(&path) {
                self.load_dir(path, cx);
            }
        }
        cx.notify();
    }

    fn set_files_root(&mut self, path: &str, cx: &mut Context<Self>) {
        match files::normalize(path) {
            Ok(p) => {
                self.files_root.update(cx, |i, cx| i.set_text(p.clone(), cx));
                self.files.reset(p.clone());
                self.load_dir(p, cx);
            }
            Err(e) => self.notice = Some(Notice { text: e, error: true }),
        }
        cx.notify();
    }

    /// Scan the root and every open directory again.
    fn rescan_files(&mut self, cx: &mut Context<Self>) {
        self.files.confirm = None;
        let root = self.files.root.clone();
        let open: Vec<String> = self.files.expanded.iter().filter(|p| files::is_within(p, &root)).cloned().collect();
        self.files.dirs.retain(|p, _| *p == root || open.contains(p));
        self.load_dir(root, cx);
        for p in open {
            self.load_dir(p, cx);
        }
    }

    fn file_op(&mut self, path: String, op: FileOp, cx: &mut Context<Self>) {
        self.files.confirm = None;
        let Some(name) = self.selected.clone() else { return };
        if let Err(e) = files::check_deletable(&path) {
            self.notice = Some(Notice { text: e, error: true });
            cx.notify();
            return;
        }
        let (label, script) = match op {
            FileOp::Delete => (format!("Delete {path}"), files::DELETE_SCRIPT),
            FileOp::Empty => (format!("Empty {path}"), files::EMPTY_SCRIPT),
        };
        let args = cli::exec_script(&name, script, &path);
        self.run_with(label, args, cx, move |this, _, cx| {
            // Even a failed rm may have deleted some files: rescan what it touched.
            this.files.forget(&path);
            let root = this.files.root.clone();
            let mut dirs = vec![];
            if op == FileOp::Empty {
                this.files.expanded.insert(path.clone());
                dirs.push(path.clone());
            }
            let mut p = files::parent(&path);
            while let Some(d) = p {
                if !files::is_within(&d, &root) {
                    break;
                }
                p = files::parent(&d);
                dirs.push(d);
            }
            for d in dirs {
                this.load_dir(d, cx);
            }
        });
    }

    /// Paths inside the sandbox that are host directories (bind-mounted workspaces).
    fn host_paths(&self) -> Vec<String> {
        let Some(d) = &self.details else { return vec![] };
        if matches!(d.workspace_mode().as_str(), "copy" | "none") {
            return vec![];
        }
        d.workspaces
            .iter()
            .map(|w| w.target.clone().filter(|t| !t.is_empty()).unwrap_or_else(|| w.path.clone()))
            .collect()
    }

    fn start(&mut self, name: String, cx: &mut Context<Self>) {
        self.run(format!("Start {name}"), vec!["start".into(), name], cx, |_, _, _| {});
    }

    fn stop(&mut self, name: String, cx: &mut Context<Self>) {
        self.run(format!("Stop {name}"), vec!["stop".into(), name], cx, |_, _, _| {});
    }

    fn remove(&mut self, name: String, cx: &mut Context<Self>) {
        self.confirm_remove = None;
        let n = name.clone();
        self.run(format!("Remove {name}"), vec!["rm".into(), "--force".into(), name], cx, move |this, _, _| {
            if this.selected.as_ref() == Some(&n) {
                this.selected = None;
                this.details = None;
            }
        });
    }

    fn publish_port(&mut self, cx: &mut Context<Self>) {
        let Some(name) = self.selected.clone() else { return };
        let specs: Vec<String> =
            self.port_input.read(cx).text().split([',', ' ']).filter(|s| !s.is_empty()).map(String::from).collect();
        if specs.is_empty() {
            return;
        }
        let args = [vec!["port".into(), "publish".into(), name.clone()], specs].concat();
        self.run(format!("Publish port on {name}"), args, cx, |this, _, cx| {
            this.port_input.update(cx, |i, cx| i.set_text("", cx));
        });
    }

    fn unpublish_port(&mut self, spec: String, cx: &mut Context<Self>) {
        let Some(name) = self.selected.clone() else { return };
        self.run(format!("Unpublish {spec}"), vec!["port".into(), "unpublish".into(), name, spec], cx, |_, _, _| {});
    }

    fn add_rule(&mut self, decision: &'static str, cx: &mut Context<Self>) {
        let Some(name) = self.selected.clone() else { return };
        let resources = self.rule_input.read(cx).text().split([',', ' ']).filter(|s| !s.is_empty()).collect::<Vec<_>>().join(",");
        if resources.is_empty() {
            return;
        }
        let args = vec!["policy".into(), decision.into(), "network".into(), resources.clone(), "--sandbox".into(), name];
        self.run(format!("{} {resources}", if decision == "allow" { "Allow" } else { "Deny" }), args, cx, |this, _, cx| {
            this.rule_input.update(cx, |i, cx| i.set_text("", cx));
        });
    }

    /// `scope` is the rule's: a sandbox name, or "all sandboxes" for a global rule.
    fn remove_rule(&mut self, id: String, scope: String, cx: &mut Context<Self>) {
        let sandbox = (scope != "all sandboxes" && !scope.is_empty()).then_some(scope.as_str());
        let args = cli::rule_rm_args(&id, sandbox);
        self.run(format!("Remove rule {id}"), args, cx, |_, _, _| {});
    }

    fn create(&mut self, cx: &mut Context<Self>) {
        let f = &self.create;
        let req = CreateRequest {
            agent: cli::AGENTS[f.agent].into(),
            workspace: f.workspace.read(cx).text(),
            name: f.name.read(cx).text(),
            gpus: f.gpus.read(cx).text(),
            memory: f.memory.read(cx).text(),
            publish: f.publish.read(cx).text(),
        };
        let args = match req.args() {
            Ok(a) => a,
            Err(e) => {
                self.notice = Some(Notice { text: e, error: true });
                cx.notify();
                return;
            }
        };
        self.run("Create sandbox", args, cx, |this, out, cx| {
            this.create.name.update(cx, |i, cx| i.set_text("", cx));
            if let Some(name) = out.lines().rev().map(str::trim).find(|l| !l.is_empty()) {
                this.notice = Some(Notice { text: format!("Created {name}"), error: false });
                this.select(name.to_string(), cx);
            }
            this.mode = Mode::Browse;
        });
    }

    /// Open `args` (e.g. `shell NAME`) in a terminal, or copy the command line.
    fn in_terminal(&mut self, args: &[&str], cx: &mut Context<Self>) {
        let line = self.cli.command_line(args);
        let res = match &self.terminal {
            Some(t) => {
                let argv: Vec<String> =
                    std::iter::once(self.cli.program.display().to_string()).chain(args.iter().map(|a| a.to_string())).collect();
                cli::open_in_terminal(t, &argv).map(|_| format!("Opened `{line}` in {}", t.display()))
            }
            None => Err(String::new()),
        };
        self.notice = Some(match res {
            Ok(text) => Notice { text, error: false },
            Err(e) => {
                cx.write_to_clipboard(ClipboardItem::new_string(line.clone()));
                let why = if e.is_empty() { "no terminal found (set $TERMINAL)".to_string() } else { e };
                Notice { text: format!("{why}; copied `{line}` to the clipboard"), error: false }
            }
        });
        cx.notify();
    }

    fn new_sandbox(&mut self, _: &NewSandbox, window: &mut Window, cx: &mut Context<Self>) {
        self.view = View::Sandboxes;
        self.mode = Mode::Create;
        self.create.workspace.read(cx).focus_handle(cx).focus(window);
        cx.notify();
    }

    fn on_refresh(&mut self, _: &Refresh, _: &mut Window, cx: &mut Context<Self>) {
        self.refreshing = false;
        self.refresh(cx);
    }

    // ------------------------------------------------------------- rendering

    fn render_header(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let status = if let Some(b) = &self.busy {
            format!("{b}…")
        } else if self.refreshing {
            "Refreshing…".into()
        } else {
            format!("{} sandbox{}", self.sandboxes.len(), if self.sandboxes.len() == 1 { "" } else { "es" })
        };
        div()
            .flex()
            .items_center()
            .gap_3()
            .px_4()
            .h(px(52.))
            .border_b_1()
            .border_color(theme::border())
            .bg(rgb(theme::PANEL))
            .child(view_tab("view-sandboxes", "Sandboxes", self.view == View::Sandboxes).on_click(cx.listener(
                |this, _: &ClickEvent, _, cx| {
                    this.view = View::Sandboxes;
                    cx.notify();
                },
            )))
            .child(view_tab("view-network", "Network", self.view == View::Network).on_click(cx.listener(
                |this, _: &ClickEvent, _, cx| {
                    let scope = this.net.scope.clone();
                    this.show_network(scope, cx);
                },
            )))
            .when(!self.net.approvals_empty(), |d| {
                d.child(
                    div()
                        .px_2()
                        .rounded_full()
                        .bg(theme::warning())
                        .text_xs()
                        .text_color(rgb(theme::BG))
                        .child(format!("{} waiting", self.net.approvals_len())),
                )
            })
            .child(div().text_sm().text_color(theme::muted()).child(format!("via {}", self.cli.display_name())))
            .child(div().flex_1())
            .child(div().text_sm().text_color(theme::muted()).child(status))
            .child(button("refresh", "Refresh", Kind::Normal).on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                this.refreshing = false;
                this.refresh(cx);
            })))
            .child(button("new", "New sandbox", Kind::Primary).on_click(cx.listener(|this, _: &ClickEvent, window, cx| {
                this.new_sandbox(&NewSandbox, window, cx)
            })))
    }

    fn render_list(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let mut list = div().id("sandbox-list").flex().flex_col().flex_1().overflow_y_scroll().p_2().gap_1();
        if let Some(e) = &self.list_error {
            list = list.child(div().p_2().text_sm().text_color(theme::danger()).child(e.clone()));
        }
        if self.loaded && self.sandboxes.is_empty() && self.list_error.is_none() {
            list = list.child(
                div().p_3().text_sm().text_color(theme::muted()).child("No sandboxes yet. Create one with \"New sandbox\"."),
            );
        }
        for (ix, s) in self.sandboxes.iter().enumerate() {
            let selected = self.mode == Mode::Browse && self.selected.as_ref() == Some(&s.name);
            let name = s.name.clone();
            let folder = std::path::Path::new(&s.workspace).file_name().map(|f| f.to_string_lossy().into_owned()).unwrap_or_default();
            let sub = [s.agent.as_str(), s.status.as_str(), folder.as_str()]
                .into_iter()
                .filter(|x| !x.is_empty())
                .collect::<Vec<_>>()
                .join(" · ");
            list = list.child(
                div()
                    .id(("sandbox", ix))
                    .flex()
                    .items_center()
                    .gap_2()
                    .px_2()
                    .py_1p5()
                    .rounded_md()
                    .cursor_pointer()
                    .when(selected, |d| d.bg(rgb(theme::SELECTED)))
                    .when(!selected, |d| d.hover(|d| d.bg(rgb(theme::HOVER))))
                    .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| this.select(name.clone(), cx)))
                    .child(dot(&s.status))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .min_w_0()
                            .flex_1()
                            .child(div().text_sm().truncate().child(s.name.clone()))
                            .child(div().text_xs().text_color(theme::muted()).truncate().child(sub)),
                    ),
            );
        }
        div()
            .flex()
            .flex_col()
            .w(px(300.))
            .h_full()
            .border_r_1()
            .border_color(theme::border())
            .bg(rgb(theme::PANEL))
            .child(list)
    }

    fn render_details(&self, cx: &mut Context<Self>) -> Div {
        let Some(name) = self.selected.clone() else {
            return div()
                .flex()
                .flex_1()
                .items_center()
                .justify_center()
                .text_color(theme::muted())
                .child("Select a sandbox, or create a new one.");
        };
        let row = self.sandboxes.iter().find(|s| s.name == name);
        let status = self.details.as_ref().map(|d| d.status.clone()).or_else(|| row.map(|r| r.status.clone())).unwrap_or_default();
        let running = status == "running";
        let idle = self.busy.is_none();

        let mut actions = div().flex().gap_2();
        if running {
            let n = name.clone();
            actions = actions.child(
                button("stop", "Stop", Kind::Normal)
                    .when(idle, |b| b.on_click(cx.listener(move |this, _: &ClickEvent, _, cx| this.stop(n.clone(), cx)))),
            );
        } else {
            let n = name.clone();
            actions = actions.child(
                button("start", "Start", Kind::Normal)
                    .when(idle, |b| b.on_click(cx.listener(move |this, _: &ClickEvent, _, cx| this.start(n.clone(), cx)))),
            );
        }
        let n = name.clone();
        actions = actions.child(
            button("agent", "Open agent", Kind::Normal)
                .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| this.in_terminal(&["run", &n], cx))),
        );
        let n = name.clone();
        actions = actions.child(
            button("shell", "Shell", Kind::Normal)
                .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| this.in_terminal(&["shell", &n], cx))),
        );
        if self.confirm_remove.as_ref() == Some(&name) {
            let n = name.clone();
            actions = actions
                .child(
                    button("confirm-rm", "Really remove", Kind::Danger)
                        .when(idle, |b| b.on_click(cx.listener(move |this, _: &ClickEvent, _, cx| this.remove(n.clone(), cx)))),
                )
                .child(button("cancel-rm", "Cancel", Kind::Normal).on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                    this.confirm_remove = None;
                    cx.notify();
                })));
        } else {
            let n = name.clone();
            actions = actions.child(button("rm", "Remove", Kind::Danger).on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                this.confirm_remove = Some(n.clone());
                cx.notify();
            })));
        }

        let header = div()
            .flex()
            .items_center()
            .gap_3()
            .child(dot(&status))
            .child(div().text_xl().font_weight(gpui::FontWeight::SEMIBOLD).child(name.clone()))
            .child(div().text_sm().text_color(theme::status(&status)).child(status.clone()))
            .child(div().flex_1())
            .child(actions);

        let tabs = div()
            .flex()
            .gap_1()
            .border_b_1()
            .border_color(theme::border())
            .child(tab("tab-overview", "Overview", self.pane == Pane::Overview).on_click(
                cx.listener(|this, _: &ClickEvent, _, cx| this.set_pane(Pane::Overview, cx)),
            ))
            .child(tab("tab-files", "Files", self.pane == Pane::Files).on_click(
                cx.listener(|this, _: &ClickEvent, _, cx| this.set_pane(Pane::Files, cx)),
            ))
            .child(tab("tab-logs", "Logs", self.pane == Pane::Logs).on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.set_pane(Pane::Logs, cx))));

        let body: gpui::AnyElement = match self.pane {
            Pane::Overview => self.render_overview(cx).into_any_element(),
            Pane::Files if !running => div()
                .p_3()
                .text_sm()
                .text_color(theme::muted())
                .child("Start the sandbox to browse its files.")
                .into_any_element(),
            Pane::Files => self.render_files(cx).into_any_element(),
            Pane::Logs => {
                let text = match &self.logs {
                    None => "Loading…".to_string(),
                    Some(Ok(l)) if l.trim().is_empty() => "No logs.".to_string(),
                    Some(Ok(l)) => l.clone(),
                    Some(Err(e)) => e.clone(),
                };
                div()
                    .id("logs")
                    .flex_1()
                    .overflow_y_scroll()
                    .p_3()
                    .rounded_md()
                    .bg(rgb(theme::INPUT_BG))
                    .font_family("monospace")
                    .text_xs()
                    .child(text)
                    .into_any_element()
            }
        };

        div()
            .flex()
            .flex_col()
            .flex_1()
            .min_w_0()
            .p_4()
            .gap_3()
            .child(header)
            .when_some(self.details_error.clone(), |d, e| d.child(div().text_sm().text_color(theme::danger()).child(e)))
            .child(tabs)
            .child(body)
    }

    fn render_overview(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let mut col = div().id("overview").flex().flex_col().flex_1().gap_4().overflow_y_scroll();
        let Some(d) = &self.details else {
            return col.child(div().text_sm().text_color(theme::muted()).child("Loading…"));
        };
        let idle = self.busy.is_none();

        let opt = |v: &Option<String>, dflt: &str| v.clone().filter(|s| !s.is_empty()).unwrap_or_else(|| dflt.into());
        let mut general = vec![
            ("Agent", d.agent.clone()),
            ("Image", d.image.clone()),
            ("GPUs", d.gpus.clone()),
            ("CPUs", opt(&d.cpus, "auto")),
            ("Memory", opt(&d.memory, "default")),
            ("Workspace mode", d.workspace_mode()),
        ];
        if let Some(c) = &d.created_at {
            general.push(("Created", c.clone()));
        }
        if let Some(p) = &d.network_policy.preset {
            general.push(("Network preset", p.clone()));
        }
        col = col.child(section(
            "General",
            div().flex().flex_col().gap_1().children(general.into_iter().filter(|(_, v)| !v.is_empty()).map(|(k, v)| kv(k, v))),
        ));

        // What the kits still need, near the top.
        if let Some(requests) = self.render_secret_requests(d, cx) {
            col = col.child(requests);
        }

        if !d.workspaces.is_empty() {
            col = col.child(section(
                "Workspaces",
                div().flex().flex_col().gap_1().children(d.workspaces.iter().map(|w| {
                    let mut s = w.path.clone();
                    if let Some(t) = w.target.as_ref().filter(|t| **t != w.path) {
                        s = format!("{s} → {t}");
                    }
                    if w.read_only {
                        s.push_str("  (read-only)");
                    }
                    div().text_sm().font_family("monospace").child(s)
                })),
            ));
        }

        // Ports
        let mut ports = div().flex().flex_col().gap_1();
        if d.ports.is_empty() {
            ports = ports.child(div().text_sm().text_color(theme::muted()).child("No published ports."));
        }
        for (ix, p) in d.ports.iter().enumerate() {
            let spec = p.spec();
            let ip = if p.host_ip.is_empty() { "*".into() } else { p.host_ip.clone() };
            let label = format!("{ip}:{} → {}/{}", p.host_port, p.sandbox_port, p.protocol);
            ports = ports.child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(div().text_sm().font_family("monospace").child(label))
                    .when(!p.active, |d| d.child(div().text_xs().text_color(theme::warning()).child("inactive")))
                    .child(div().flex_1())
                    .child(button(("unpublish", ix), "Unpublish", Kind::Small).when(idle, |b| {
                        b.on_click(cx.listener(move |this, _: &ClickEvent, _, cx| this.unpublish_port(spec.clone(), cx)))
                    })),
            );
        }
        ports = ports.child(
            div()
                .flex()
                .gap_2()
                .mt_1()
                .on_action(cx.listener(|this, _: &Submit, _, cx| this.publish_port(cx)))
                .child(div().flex_1().child(self.port_input.clone()))
                .child(button("publish", "Publish", Kind::Normal).when(idle, |b| {
                    b.on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.publish_port(cx)))
                })),
        );
        col = col.child(section("Ports", ports));

        // Network rules for this sandbox
        let mut rules = div().flex().flex_col().gap_1();
        if d.network_policy.rules.is_empty() {
            rules = rules.child(div().text_sm().text_color(theme::muted()).child("Only the default policy applies."));
        }
        for (ix, r) in d.network_policy.rules.iter().enumerate() {
            let id = r.id.clone();
            let scope = r.scope.clone();
            let color = if r.decision == "allow" { theme::success() } else { theme::danger() };
            rules = rules.child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(div().w(px(48.)).text_xs().text_color(color).child(r.decision.clone()))
                    .child(div().text_sm().font_family("monospace").child(r.resource.clone()))
                    .child(div().text_xs().text_color(theme::muted()).child(r.scope.clone()))
                    .child(div().flex_1())
                    .when(!id.is_empty(), |d| {
                        d.child(button(("rule-rm", ix), "Remove", Kind::Small).when(idle, |b| {
                            b.on_click(cx.listener(move |this, _: &ClickEvent, _, cx| this.remove_rule(id.clone(), scope.clone(), cx)))
                        }))
                    }),
            );
        }
        rules = rules.child(
            div()
                .flex()
                .gap_2()
                .mt_1()
                .on_action(cx.listener(|this, _: &Submit, _, cx| this.add_rule("allow", cx)))
                .child(div().flex_1().child(self.rule_input.clone()))
                .child(button("allow", "Allow", Kind::Normal).when(idle, |b| {
                    b.on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.add_rule("allow", cx)))
                }))
                .child(button("deny", "Deny", Kind::Normal).when(idle, |b| {
                    b.on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.add_rule("deny", cx)))
                })),
        );
        let name = d.name.clone();
        rules = rules.child(
            div().flex().justify_end().child(button("net-manage", "Manage in Network view", Kind::Small).on_click(cx.listener(
                move |this, _: &ClickEvent, _, cx| this.show_network(Some(name.clone()), cx),
            ))),
        );
        col = col.child(section("Network rules", rules));

        if !d.secrets.is_empty() {
            col = col.child(section(
                "Secrets",
                div().flex().flex_wrap().gap_2().children(d.secrets.iter().map(|s| {
                    div()
                        .px_2()
                        .py_0p5()
                        .rounded_md()
                        .bg(rgb(theme::RAISED))
                        .text_xs()
                        .child(format!("{} ({})", s.service, s.scope))
                })),
            ));
        }
        col
    }

    fn render_files(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let idle = self.busy.is_none();
        let root = self.files.root.clone();
        let root_state = self.files.dirs.get(&root);
        let scanning = self.files.dirs.values().any(|d| d.loading.is_some());

        let up = files::parent(&root);
        let toolbar = div()
            .flex()
            .gap_2()
            .on_action(cx.listener(|this, _: &Submit, _, cx| {
                let p = this.files_root.read(cx).text();
                this.set_files_root(&p, cx);
            }))
            .child(div().flex_1().child(self.files_root.clone()))
            .child(button("files-go", "Go", Kind::Normal).on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                let p = this.files_root.read(cx).text();
                this.set_files_root(&p, cx);
            })))
            .child(button("files-up", "Up", Kind::Normal).when_some(up, |b, up| {
                b.on_click(cx.listener(move |this, _: &ClickEvent, _, cx| this.set_files_root(&up, cx)))
            }))
            .child(button("files-rescan", if scanning { "Scanning…" } else { "Rescan" }, Kind::Normal)
                .on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.rescan_files(cx))));

        let usage = root_state.and_then(|s| s.listing.as_ref()).and_then(|l| l.fs).map(|fs| {
            let frac = if fs.size_kb == 0 { 0.0 } else { fs.used_kb as f32 / fs.size_kb as f32 };
            let color = if frac > 0.9 { theme::danger() } else if frac > 0.75 { theme::warning() } else { theme::success() };
            div()
                .flex()
                .items_center()
                .gap_3()
                .text_sm()
                .child(div().text_color(theme::muted()).child("Filesystem"))
                .child(bar(frac, color, 220.))
                .child(format!(
                    "{} of {} used ({:.0}%), {} free",
                    files::human(fs.used_kb),
                    files::human(fs.size_kb),
                    frac * 100.0,
                    files::human(fs.avail_kb)
                ))
        });

        let mut rows = vec![];
        let host = self.host_paths();
        self.file_rows(&root, 0, &host, idle, &mut rows, cx);

        div()
            .flex()
            .flex_col()
            .flex_1()
            .min_h_0()
            .gap_3()
            .child(toolbar)
            .children(usage)
            .child(
                div()
                    .id("files-tree")
                    .flex()
                    .flex_col()
                    .flex_1()
                    .overflow_y_scroll()
                    .rounded_md()
                    .border_1()
                    .border_color(theme::border())
                    .bg(rgb(theme::PANEL))
                    .py_1()
                    .children(rows),
            )
            .child(div().text_xs().text_color(theme::muted()).child(
                "Sizes are disk usage on the entry's own filesystem (du -x). Deleting inside a workspace marked \"host\" deletes the files on the host too.",
            ))
    }

    /// Rows for the entries of `dir`, and recursively of its open subdirectories.
    fn file_rows(
        &self,
        dir: &str,
        depth: usize,
        host: &[String],
        idle: bool,
        rows: &mut Vec<gpui::AnyElement>,
        cx: &mut Context<Self>,
    ) {
        let indent = px(12. + depth as f32 * 18.);
        let note = |text: String, color| div().pl(indent + px(18.)).py_1().text_xs().text_color(color).child(text).into_any_element();
        let Some(st) = self.files.dirs.get(dir) else { return };
        if let Some(e) = &st.error {
            rows.push(note(e.clone(), theme::danger()));
        }
        let Some(listing) = &st.listing else {
            if st.loading.is_some() {
                rows.push(note("Scanning…".into(), theme::muted()));
            }
            return;
        };
        if listing.entries.is_empty() {
            rows.push(note("Empty".into(), theme::muted()));
        }
        let total = listing.total_kb().max(1);
        for e in listing.entries.iter().take(MAX_ENTRIES) {
            let is_dir = e.kind == EntryKind::Dir;
            let open = is_dir && self.files.expanded.contains(&e.path);
            let on_host = host.iter().any(|h| files::is_within(&e.path, h));
            let frac = e.size_kb.unwrap_or(0) as f32 / total as f32;
            let path = e.path.clone();
            let group: SharedString = format!("row:{}", e.path).into();

            let mut actions = div().flex().gap_1().flex_none().w(px(170.)).justify_end();
            match &self.files.confirm {
                Some((p, op)) if *p == e.path => {
                    let op = *op;
                    let q = match (op, on_host) {
                        (FileOp::Delete, true) => "Delete on host?",
                        (FileOp::Delete, false) => "Delete?",
                        (FileOp::Empty, true) => "Empty on host?",
                        (FileOp::Empty, false) => "Empty?",
                    };
                    let p = path.clone();
                    actions = actions
                        .child(div().text_xs().text_color(theme::danger()).child(q))
                        .child(button(SharedString::from(format!("yes:{path}")), "Yes", Kind::SmallDanger).when(idle, |b| {
                            b.on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                                cx.stop_propagation();
                                this.file_op(p.clone(), op, cx)
                            }))
                        }))
                        .child(button(SharedString::from(format!("no:{path}")), "No", Kind::Small).on_click(cx.listener(
                            |this, _: &ClickEvent, _, cx| {
                                cx.stop_propagation();
                                this.files.confirm = None;
                                cx.notify();
                            },
                        )));
                }
                _ => {
                    let mut a = div().flex().gap_1().opacity(0.35).group_hover(group.clone(), |s| s.opacity(1.));
                    if is_dir {
                        let p = path.clone();
                        a = a.child(button(SharedString::from(format!("open:{path}")), "Open", Kind::Small).on_click(
                            cx.listener(move |this, _: &ClickEvent, _, cx| {
                                cx.stop_propagation();
                                this.set_files_root(&p, cx)
                            }),
                        ));
                        let p = path.clone();
                        a = a.child(button(SharedString::from(format!("empty:{path}")), "Empty", Kind::Small).on_click(
                            cx.listener(move |this, _: &ClickEvent, _, cx| {
                                cx.stop_propagation();
                                this.files.confirm = Some((p.clone(), FileOp::Empty));
                                cx.notify();
                            }),
                        ));
                    }
                    let p = path.clone();
                    a = a.child(button(SharedString::from(format!("del:{path}")), "Delete", Kind::SmallDanger).on_click(
                        cx.listener(move |this, _: &ClickEvent, _, cx| {
                            cx.stop_propagation();
                            this.files.confirm = Some((p.clone(), FileOp::Delete));
                            cx.notify();
                        }),
                    ));
                    actions = actions.child(a);
                }
            }

            let name = match e.kind {
                EntryKind::Dir => format!("{}/", e.name),
                EntryKind::Link => format!("{} →", e.name),
                _ => e.name.clone(),
            };
            let p = path.clone();
            rows.push(
                div()
                    .id(SharedString::from(format!("row:{path}")))
                    .group(group)
                    .flex()
                    .items_center()
                    .gap_2()
                    .pr_2()
                    .pl(indent)
                    .h(px(28.))
                    .text_sm()
                    .hover(|s| s.bg(rgb(theme::HOVER)))
                    .when(is_dir, |d| {
                        d.cursor_pointer().on_click(cx.listener(move |this, _: &ClickEvent, _, cx| this.toggle_dir(p.clone(), cx)))
                    })
                    .child(div().w(px(12.)).flex_none().text_color(theme::muted()).child(if !is_dir {
                        ""
                    } else if open {
                        "▾"
                    } else {
                        "▸"
                    }))
                    .child(div().flex_1().min_w_0().truncate().when(!is_dir, |d| d.text_color(theme::muted())).child(name))
                    .when(on_host, |d| {
                        d.child(div().px_1().rounded_sm().bg(rgb(theme::RAISED)).text_xs().text_color(theme::warning()).child("host"))
                    })
                    .child(
                        div()
                            .w(px(80.))
                            .flex_none()
                            .flex()
                            .justify_end()
                            .child(e.size_kb.map(files::human).unwrap_or_else(|| "—".into())),
                    )
                    .child(bar(frac, theme::accent(), 100.))
                    .child(
                        div()
                            .w(px(40.))
                            .flex_none()
                            .flex()
                            .justify_end()
                            .text_xs()
                            .text_color(theme::muted())
                            .child(format!("{:.0}%", frac * 100.0)),
                    )
                    .child(actions)
                    .into_any_element(),
            );
            if open {
                self.file_rows(&e.path, depth + 1, host, idle, rows, cx);
            }
        }
        if listing.entries.len() > MAX_ENTRIES {
            let rest = &listing.entries[MAX_ENTRIES..];
            let kb: u64 = rest.iter().filter_map(|e| e.size_kb).sum();
            rows.push(note(format!("… {} smaller entries, {} in total", rest.len(), files::human(kb)), theme::muted()));
        }
    }

    fn render_create(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let idle = self.busy.is_none();
        let f = &self.create;
        let agents = div().flex().flex_wrap().gap_2().children(cli::AGENTS.iter().enumerate().map(|(ix, a)| {
            let on = f.agent == ix;
            div()
                .id(("agent", ix))
                .px_3()
                .py_1()
                .rounded_md()
                .border_1()
                .text_sm()
                .cursor_pointer()
                .border_color(if on { theme::accent() } else { theme::border().into() })
                .when(on, |d| d.bg(rgb(theme::SELECTED)))
                .when(!on, |d| d.hover(|d| d.bg(rgb(theme::HOVER))))
                .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                    this.create.agent = ix;
                    cx.notify();
                }))
                .child(*a)
        }));
        let field = |label: &str, hint: &str, input: &Entity<TextInput>| {
            div()
                .flex()
                .flex_col()
                .gap_1()
                .child(div().text_sm().child(label.to_string()))
                .child(input.clone())
                .when(!hint.is_empty(), |d| d.child(div().text_xs().text_color(theme::muted()).child(hint.to_string())))
        };
        div()
            .id("create")
            .flex()
            .flex_col()
            .flex_1()
            .overflow_y_scroll()
            .p_4()
            .gap_4()
            .max_w(px(720.))
            .on_action(cx.listener(|this, _: &Submit, _, cx| this.create(cx)))
            .child(div().text_xl().font_weight(gpui::FontWeight::SEMIBOLD).child("New sandbox"))
            .child(div().flex().flex_col().gap_1().child(div().text_sm().child("Agent")).child(agents))
            .child(field("Workspace", "Bind-mounted at its host path. ~ is expanded.", &f.workspace))
            .child(field("Name", "", &f.name))
            .child(field("GPUs", "osbx only (Docker --gpus syntax).", &f.gpus))
            .child(field("Memory", "", &f.memory))
            .child(field("Published ports", "Comma-separated [[HOST_IP:]HOST_PORT:]SANDBOX_PORT[/PROTO].", &f.publish))
            .child(
                div()
                    .flex()
                    .gap_2()
                    .child(button("create-go", "Create", Kind::Primary).when(idle, |b| {
                        b.on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.create(cx)))
                    }))
                    .child(button("create-cancel", "Cancel", Kind::Normal).on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                        this.mode = Mode::Browse;
                        cx.notify();
                    }))),
            )
            .child(
                div()
                    .text_xs()
                    .text_color(theme::muted())
                    .child("Creates the sandbox detached. Use \"Open agent\" to start the agent in a terminal."),
            )
    }

    fn render_footer(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let (text, color) = match &self.notice {
            Some(n) => (n.text.clone(), if n.error { theme::danger() } else { theme::muted() }),
            None => (String::new(), theme::muted()),
        };
        div()
            .flex()
            .items_center()
            .gap_2()
            .px_4()
            .min_h(px(30.))
            .border_t_1()
            .border_color(theme::border())
            .bg(rgb(theme::PANEL))
            .text_xs()
            .child(div().flex_1().text_color(color).child(text))
            .when(self.notice.is_some(), |d| {
                d.child(button("dismiss", "Dismiss", Kind::Small).on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                    this.notice = None;
                    cx.notify();
                })))
            })
    }
}

impl Focusable for SandboxManager {
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.focus.clone()
    }
}

impl Render for SandboxManager {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let main: gpui::AnyElement = match self.mode {
            Mode::Create => self.render_create(cx).into_any_element(),
            Mode::Browse => self.render_details(cx).into_any_element(),
        };
        div()
            .key_context("SandboxManager")
            .track_focus(&self.focus)
            .on_action(cx.listener(Self::on_refresh))
            .on_action(cx.listener(Self::new_sandbox))
            .flex()
            .flex_col()
            .size_full()
            .bg(rgb(theme::BG))
            .text_color(theme::text())
            .child(self.render_header(cx))
            .child(match self.view {
                View::Sandboxes => div().flex().flex_1().min_h_0().child(self.render_list(cx)).child(main),
                View::Network => div().flex().flex_1().min_h_0().child(self.render_network(cx)),
            })
            .child(self.render_footer(cx))
    }
}

// ------------------------------------------------------------------ widgets

#[derive(Clone, Copy)]
enum Kind {
    Normal,
    Primary,
    Danger,
    Small,
    SmallDanger,
}

fn button(id: impl Into<ElementId>, label: impl Into<SharedString>, kind: Kind) -> Stateful<Div> {
    let (bg, fg, hover) = match kind {
        Kind::Primary => (rgb(0x3a6fd8), rgb(0xffffff), rgb(0x4f8cff)),
        Kind::Danger | Kind::SmallDanger => (rgb(theme::RAISED), theme::danger(), rgb(0x3b2426)),
        Kind::Normal | Kind::Small => (rgb(theme::RAISED), theme::text(), rgb(theme::HOVER)),
    };
    let b = div()
        .id(id)
        .flex()
        .items_center()
        .justify_center()
        .rounded_md()
        .border_1()
        .border_color(theme::border())
        .bg(bg)
        .text_color(fg)
        .cursor_pointer()
        .hover(move |s| s.bg(hover))
        .child(label.into());
    match kind {
        Kind::Small | Kind::SmallDanger => b.px_2().h(px(22.)).text_xs(),
        _ => b.px_3().h(px(30.)).text_sm(),
    }
}

fn view_tab(id: &'static str, label: &'static str, active: bool) -> Stateful<Div> {
    div()
        .id(id)
        .px_3()
        .py_1()
        .rounded_md()
        .text_base()
        .font_weight(gpui::FontWeight::SEMIBOLD)
        .cursor_pointer()
        .text_color(if active { theme::text() } else { theme::muted() })
        .when(active, |d| d.bg(rgb(theme::RAISED)))
        .hover(|s| s.text_color(theme::text()))
        .child(label)
}

fn tab(id: &'static str, label: &'static str, active: bool) -> Stateful<Div> {
    div()
        .id(id)
        .px_3()
        .py_1p5()
        .text_sm()
        .cursor_pointer()
        .border_b_2()
        .border_color(if active { theme::accent() } else { gpui::transparent_black() })
        .text_color(if active { theme::text() } else { theme::muted() })
        .hover(|s| s.text_color(theme::text()))
        .child(label)
}

/// A horizontal bar `width` wide, filled to `frac` (0..=1).
fn bar(frac: f32, color: impl Into<gpui::Hsla>, width: f32) -> Div {
    let frac = if frac.is_finite() { frac.clamp(0., 1.) } else { 0. };
    div()
        .w(px(width))
        .h(px(6.))
        .flex_none()
        .rounded_full()
        .bg(rgb(theme::RAISED))
        .child(div().h_full().rounded_full().w(px(width * frac)).bg(color.into()))
}

fn dot(status: &str) -> Div {
    div().size(px(9.)).flex_none().rounded_full().bg(theme::status(status))
}

fn section(title: &'static str, body: impl IntoElement) -> Div {
    div()
        .flex()
        .flex_col()
        .gap_2()
        .p_3()
        .rounded_lg()
        .border_1()
        .border_color(theme::border())
        .bg(rgb(theme::PANEL))
        .child(div().text_xs().font_weight(gpui::FontWeight::SEMIBOLD).text_color(theme::muted()).child(title.to_uppercase()))
        .child(body)
}

fn kv(k: &'static str, v: String) -> Div {
    div()
        .flex()
        .gap_3()
        .text_sm()
        .child(div().w(px(130.)).flex_none().text_color(theme::muted()).child(k))
        .child(div().min_w_0().child(v))
}

fn main() {
    let cli = Cli::detect();
    if std::env::args().any(|a| a == "--version" || a == "-V") {
        println!("osbx-gui {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    Application::new().run(move |cx: &mut App| {
        input::bind_keys(cx);
        cx.bind_keys([
            KeyBinding::new("secondary-r", Refresh, None),
            KeyBinding::new("f5", Refresh, None),
            KeyBinding::new("secondary-n", NewSandbox, None),
            KeyBinding::new("secondary-q", Quit, None),
        ]);
        cx.on_action(|_: &Quit, cx| cx.quit());
        cx.on_window_closed(|cx| {
            if cx.windows().is_empty() {
                cx.quit();
            }
        })
        .detach();

        let bounds = Bounds::centered(None, size(px(1180.), px(760.)), cx);
        let window = cx
            .open_window(
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(bounds)),
                    titlebar: Some(TitlebarOptions { title: Some("osbx sandboxes".into()), ..Default::default() }),
                    app_id: Some("osbx-gui".into()),
                    window_min_size: Some(size(px(760.), px(480.))),
                    ..Default::default()
                },
                |_, cx| cx.new(|cx| SandboxManager::new(cli, cx)),
            )
            .expect("cannot open a window (is a Wayland or X11 display available?)");
        window
            .update(cx, |view, window, cx| {
                window.focus(&view.focus_handle(cx));
                cx.activate(true);
            })
            .ok();
    });
}
