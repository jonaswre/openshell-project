//! The Network view: the egress policy every sandbox runs under.
//!
//! Rules come from `policy ls --json` (all scopes at once) and are filtered
//! here by the scope selector: "All sandboxes", or one sandbox, which shows
//! the default, global and that sandbox's own rules.

use super::*;
use cli::{Activity, Approval, PolicyList, RuleRequest, Verdict};
use project::{Entry, EnvState, ProjectPolicy};
use std::path::Path;

/// Most rules listed at once; the filter narrows the rest down.
const MAX_RULES: usize = 400;

pub struct NetState {
    /// `None`: all sandboxes.
    pub scope: Option<String>,
    policy: Option<PolicyList>,
    error: Option<String>,
    loading: bool,
    approvals: Vec<Approval>,
    show_defaults: bool,
    confirm_rule: Option<String>,
    confirm_preset: Option<&'static str>,
    check: Option<Result<Verdict, String>>,
    activity: Option<Result<Activity, String>>,
    activity_loading: bool,
    allow: bool,
    tcp: bool,
    udp: bool,
    resources: Entity<TextInput>,
    methods: Entity<TextInput>,
    path: Entity<TextInput>,
    target: Entity<TextInput>,
    filter: Entity<TextInput>,
    project_dir: Entity<TextInput>,
    project: Option<Result<ProjectPolicy, String>>,
}

impl NetState {
    pub fn filter(&self) -> Entity<TextInput> {
        self.filter.clone()
    }

    pub fn approvals_empty(&self) -> bool {
        self.approvals.is_empty()
    }

    pub fn approvals_len(&self) -> usize {
        self.approvals.len()
    }

    pub fn new(cx: &mut Context<SandboxManager>) -> Self {
        NetState {
            scope: None,
            policy: None,
            error: None,
            loading: false,
            approvals: vec![],
            show_defaults: false,
            confirm_rule: None,
            confirm_preset: None,
            check: None,
            activity: None,
            activity_loading: false,
            allow: true,
            tcp: true,
            udp: false,
            resources: cx.new(|cx| TextInput::new("api.example.com, *.example.org, 10.0.0.0/8", cx)),
            methods: cx.new(|cx| TextInput::new("GET,POST (empty: any traffic)", cx)),
            path: cx.new(|cx| TextInput::new("/api/** (empty with methods: /**)", cx)),
            target: cx.new(|cx| TextInput::new("host[:port] or https://host/path", cx)),
            filter: cx.new(|cx| TextInput::new("Filter rules", cx)),
            project_dir: cx.new(|cx| {
                let mut i = TextInput::new("/path/to/project", cx);
                if let Ok(d) = std::env::current_dir() {
                    i.set_text(d.display().to_string(), cx);
                }
                i
            }),
            project: None,
        }
    }
}

impl SandboxManager {
    pub fn show_network(&mut self, scope: Option<String>, cx: &mut Context<Self>) {
        self.view = View::Network;
        self.set_scope(scope, cx);
    }

    fn set_scope(&mut self, scope: Option<String>, cx: &mut Context<Self>) {
        if self.net.scope != scope || self.net.project.is_none() {
            // A sandbox's project is its workspace.
            let ws = scope.as_ref().and_then(|s| self.sandboxes.iter().find(|x| &x.name == s)).map(|x| x.workspace.clone());
            if let Some(ws) = ws.filter(|w| !w.is_empty()) {
                self.net.project_dir.update(cx, |i, cx| i.set_text(ws, cx));
            }
            self.net.scope = scope;
            self.net.activity = None;
            self.net.check = None;
            self.load_project(cx);
        }
        self.refresh_network(cx);
        cx.notify();
    }

    /// Reload the rules and pending approvals.
    pub fn refresh_network(&mut self, cx: &mut Context<Self>) {
        if self.net.loading {
            return;
        }
        self.net.loading = true;
        let cli = self.cli.clone();
        cx.spawn(async move |this, cx| {
            let (policy, approvals) =
                cx.background_executor().spawn(async move { (cli.policy(), cli.approvals()) }).await;
            this.update(cx, |this, cx| {
                this.net.loading = false;
                match policy {
                    Ok(p) => {
                        this.net.policy = Some(p);
                        this.net.error = None;
                    }
                    Err(e) => this.net.error = Some(e),
                }
                // sbx and older gateways may not have approvals; that is not worth an error.
                this.net.approvals = approvals.unwrap_or_default();
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    // ------------------------------------------------------------- project

    fn project_dir(&self, cx: &App) -> Option<PathBuf> {
        let d = self.net.project_dir.read(cx).text();
        let d = d.trim();
        (!d.is_empty()).then(|| PathBuf::from(cli::expand_home(d)))
    }

    fn load_project(&mut self, cx: &mut Context<Self>) {
        self.net.project = self.project_dir(cx).map(|d| project::load(&d));
        cx.notify();
    }

    /// Run a project file change, then reload the project and say what happened.
    fn project_edit(&mut self, what: String, cx: &mut Context<Self>, f: impl FnOnce(&Path) -> Result<bool, String>) {
        let Some(dir) = self.project_dir(cx) else {
            self.notice = Some(Notice { text: "enter the project folder first".into(), error: true });
            cx.notify();
            return;
        };
        self.notice = Some(match f(&dir) {
            Ok(true) => Notice { text: format!("{what} ({})", dir.join(project::KIT_DIR).join("spec.yaml").display()), error: false },
            Ok(false) => Notice { text: "The project already has that rule.".into(), error: false },
            Err(e) => Notice { text: e, error: true },
        });
        self.load_project(cx);
    }

    fn save_to_project(&mut self, entry: Entry, allow: bool, cx: &mut Context<Self>) {
        let what = format!("Saved {} {} to the project", if allow { "allow" } else { "deny" }, entry.display());
        self.project_edit(what, cx, move |d| project::add(d, allow, entry));
    }

    /// "Save to project" in the Add rule form.
    fn save_form_to_project(&mut self, cx: &mut Context<Self>) {
        let n = &self.net;
        let entry = Entry::new(&n.resources.read(cx).text(), &n.methods.read(cx).text(), &n.path.read(cx).text());
        match entry {
            Ok(e) => {
                let allow = n.allow;
                self.save_to_project(e, allow, cx);
                if !self.notice.as_ref().is_some_and(|n| n.error) {
                    for i in [self.net.resources.clone(), self.net.methods.clone(), self.net.path.clone()] {
                        i.update(cx, |i, cx| i.set_text("", cx));
                    }
                }
            }
            Err(e) => {
                self.notice = Some(Notice { text: e, error: true });
                cx.notify();
            }
        }
    }

    fn reference_project(&mut self, cx: &mut Context<Self>) {
        let agent = self
            .net
            .scope
            .as_ref()
            .and_then(|s| self.sandboxes.iter().find(|x| &x.name == s))
            .map(|x| x.agent.clone())
            .unwrap_or_default();
        self.project_edit("Listed the kit in sbxenv.yaml".into(), cx, move |d| project::reference(d, &agent).map(|_| true));
    }

    /// Run commands one after another; stop at the first that fails.
    fn run_chain(&mut self, label: String, mut cmds: Vec<Vec<String>>, cx: &mut Context<Self>) {
        if cmds.is_empty() {
            return;
        }
        let first = cmds.remove(0);
        let next = label.clone();
        self.run(label, first, cx, move |this, _, cx| this.run_chain(next, cmds, cx));
    }

    fn load_activity(&mut self, cx: &mut Context<Self>) {
        if self.net.activity_loading {
            return;
        }
        self.net.activity_loading = true;
        cx.notify();
        let cli = self.cli.clone();
        let scope = self.net.scope.clone();
        cx.spawn(async move |this, cx| {
            let wanted = scope.clone();
            let res = cx.background_executor().spawn(async move { cli.activity(scope.as_deref()) }).await;
            this.update(cx, |this, cx| {
                this.net.activity_loading = false;
                if this.net.scope == wanted {
                    this.net.activity = Some(res);
                }
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    fn add_net_rule(&mut self, cx: &mut Context<Self>) {
        let n = &self.net;
        let req = RuleRequest {
            allow: n.allow,
            resources: n.resources.read(cx).text(),
            sandbox: n.scope.clone(),
            tcp: n.tcp,
            udp: n.udp,
            methods: n.methods.read(cx).text(),
            path: n.path.read(cx).text(),
        };
        match req.args() {
            Ok(args) => {
                let label = format!("{} {}", if req.allow { "Allow" } else { "Deny" }, args[3]);
                self.run(label, args, cx, |this, _, cx| {
                    for i in [&this.net.resources, &this.net.methods, &this.net.path] {
                        i.update(cx, |i, cx| i.set_text("", cx));
                    }
                });
            }
            Err(e) => {
                self.notice = Some(Notice { text: e, error: true });
                cx.notify();
            }
        }
    }

    /// Allow a host the activity log shows as blocked, for the sandbox that tried it.
    fn allow_blocked(&mut self, resource: String, sandbox: String, cx: &mut Context<Self>) {
        let req = RuleRequest { allow: true, resources: resource.clone(), sandbox: Some(sandbox), tcp: true, ..Default::default() };
        if let Ok(args) = req.args() {
            self.run(format!("Allow {resource}"), args, cx, |this, _, cx| this.load_activity(cx));
        }
    }

    fn run_check(&mut self, cx: &mut Context<Self>) {
        let args = match cli::check_args(&self.net.target.read(cx).text(), self.net.scope.as_deref()) {
            Ok(a) => a,
            Err(e) => {
                self.net.check = Some(Err(e));
                cx.notify();
                return;
            }
        };
        let cli = self.cli.clone();
        cx.spawn(async move |this, cx| {
            let res = cx.background_executor().spawn(async move { cli.check(&args) }).await;
            this.update(cx, |this, cx| {
                this.net.check = Some(res);
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    /// `policy reset` drops every added rule; `policy init` then installs the preset's defaults.
    fn switch_preset(&mut self, preset: &'static str, cx: &mut Context<Self>) {
        self.net.confirm_preset = None;
        let args = ["policy", "reset", "--force"].map(String::from).to_vec();
        self.run("Reset network policy", args, cx, move |this, _, cx| {
            let args = ["policy", "init", preset].map(String::from).to_vec();
            this.run(format!("Switch to {preset}"), args, cx, |_, _, _| {});
        });
    }

    fn respond(&mut self, id: String, option: &'static str, cx: &mut Context<Self>) {
        let args = ["policy", "approval", "respond", &id, "--option", option].map(String::from).to_vec();
        self.run(format!("Approval {option}"), args, cx, |_, _, _| {});
    }

    // ------------------------------------------------------------- rendering

    pub fn render_network(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let mut scopes = div().flex().flex_wrap().items_center().gap_2().child(div().text_sm().text_color(theme::muted()).child("Scope"));
        scopes = scopes.child(chip("scope-all", "All sandboxes", self.net.scope.is_none()).on_click(
            cx.listener(|this, _: &ClickEvent, _, cx| this.set_scope(None, cx)),
        ));
        for (ix, s) in self.sandboxes.iter().enumerate() {
            let name = s.name.clone();
            scopes = scopes.child(
                chip(("scope", ix), s.name.clone(), self.net.scope.as_ref() == Some(&s.name))
                    .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| this.set_scope(Some(name.clone()), cx))),
            );
        }
        let hint = match &self.net.scope {
            None => "New rules apply to every sandbox.".to_string(),
            Some(s) => format!("Showing the rules {s} runs under; new rules apply to {s} only."),
        };

        let left = div()
            .id("net-left")
            .flex()
            .flex_col()
            .gap_3()
            .w(px(400.))
            .flex_none()
            .overflow_y_scroll()
            .child(self.render_preset(cx))
            .child(self.render_check(cx))
            .child(self.render_add_rule(cx));
        let right = div()
            .id("net-right")
            .flex()
            .flex_col()
            .gap_3()
            .flex_1()
            .min_w_0()
            .overflow_y_scroll()
            .when(!self.net.approvals.is_empty(), |d| d.child(self.render_approvals(cx)))
            .child(self.render_rules(cx))
            .child(self.render_project(cx))
            .child(self.render_activity(cx));

        div()
            .flex()
            .flex_col()
            .flex_1()
            .min_w_0()
            .p_4()
            .gap_3()
            .child(scopes)
            .child(div().text_xs().text_color(theme::muted()).child(hint))
            .when_some(self.net.error.clone(), |d, e| d.child(div().text_sm().text_color(theme::danger()).child(e)))
            .child(div().flex().flex_1().min_h_0().gap_4().child(left).child(right))
    }

    fn render_preset(&self, cx: &mut Context<Self>) -> Div {
        let idle = self.busy.is_none();
        let current = self.net.policy.as_ref().and_then(|p| p.preset.clone()).unwrap_or_default();
        let mut chips = div().flex().gap_2();
        for p in cli::PRESETS {
            let on = current == *p;
            chips = chips.child(chip(SharedString::from(format!("preset:{p}")), *p, on).when(!on, |c| {
                c.on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                    this.net.confirm_preset = Some(p);
                    cx.notify();
                }))
            }));
        }
        let what = match current.as_str() {
            "allow-all" => "Every host is reachable unless a rule denies it.",
            "deny-all" => "Nothing is reachable unless a rule allows it.",
            "balanced" => "Common developer services (AI APIs, package registries, git hosts) are allowed; everything else is blocked.",
            _ => "",
        };
        let mut body = div().flex().flex_col().gap_2().child(chips).child(div().text_xs().text_color(theme::muted()).child(what));
        if let Some(p) = self.net.confirm_preset {
            body = body.child(
                div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .p_2()
                    .rounded_md()
                    .bg(rgb(theme::RAISED))
                    .child(div().text_sm().text_color(theme::warning()).child(format!(
                        "Switching to {p} removes every rule you added, for all sandboxes, and installs {p}'s defaults."
                    )))
                    .child(
                        div()
                            .flex()
                            .gap_2()
                            .child(button("preset-yes", format!("Switch to {p}"), Kind::Danger).when(idle, |b| {
                                b.on_click(cx.listener(move |this, _: &ClickEvent, _, cx| this.switch_preset(p, cx)))
                            }))
                            .child(button("preset-no", "Cancel", Kind::Normal).on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                                this.net.confirm_preset = None;
                                cx.notify();
                            }))),
                    ),
            );
        }
        section("Preset", body)
    }

    fn render_add_rule(&self, cx: &mut Context<Self>) -> Div {
        let n = &self.net;
        let idle = self.busy.is_none();
        let decision = div()
            .flex()
            .gap_2()
            .child(chip("rule-allow", "Allow", n.allow).on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                this.net.allow = true;
                cx.notify();
            })))
            .child(chip("rule-deny", "Deny", !n.allow).on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                // Like `policy deny`, block both protocols unless told otherwise.
                this.net.allow = false;
                this.net.udp = true;
                cx.notify();
            })))
            .child(div().w(px(12.)))
            .child(chip("proto-tcp", "tcp", n.tcp).on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                this.net.tcp = !this.net.tcp;
                cx.notify();
            })))
            .child(chip("proto-udp", "udp", n.udp).on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                this.net.udp = !this.net.udp;
                cx.notify();
            })));
        let scope = n.scope.clone().unwrap_or_else(|| "every sandbox".into());
        let body = div()
            .flex()
            .flex_col()
            .gap_2()
            .on_action(cx.listener(|this, _: &Submit, _, cx| this.add_net_rule(cx)))
            .child(decision)
            .child(field("Hosts", "Comma-separated hosts, *.domains, IPs or CIDRs, with an optional :port.", &n.resources))
            .child(field("HTTP methods", "", &n.methods))
            .child(field("HTTP path", "Methods or a path make it an HTTP rule; others match any traffic to the host.", &n.path))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(button("rule-add", if n.allow { "Add allow rule" } else { "Add deny rule" }, Kind::Primary).when(idle, |b| {
                        b.on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.add_net_rule(cx)))
                    }))
                    .child(button("rule-save", "Save to project", Kind::Normal).on_click(
                        cx.listener(|this, _: &ClickEvent, _, cx| this.save_form_to_project(cx)),
                    )),
            )
            .child(div().text_xs().text_color(theme::muted()).child(format!(
                "Add applies now, for {scope}. Save writes it to the project (see Project); protocols there are tcp for allow, tcp and udp for deny."
            )));
        section("Add rule", body)
    }

    fn render_check(&self, cx: &mut Context<Self>) -> Div {
        let result = self.net.check.as_ref().map(|r| match r {
            Ok(v) => {
                let (word, color) = if v.allowed { ("allowed", theme::success()) } else { ("denied", theme::danger()) };
                let why = match (&v.rule_resource, &v.policy) {
                    (Some(r), Some(p)) => format!("by rule {r} ({p})"),
                    (Some(r), None) => format!("by rule {r}"),
                    _ => "no rule matches (default deny)".into(),
                };
                div()
                    .flex()
                    .flex_wrap()
                    .gap_2()
                    .text_sm()
                    .child(div().text_color(color).font_weight(gpui::FontWeight::SEMIBOLD).child(word))
                    .child(div().child(v.resource.clone()))
                    .child(div().text_color(theme::muted()).child(why))
            }
            Err(e) => div().text_sm().text_color(theme::danger()).child(e.clone()),
        });
        let body = div()
            .flex()
            .flex_col()
            .gap_2()
            .child(
                div()
                    .flex()
                    .gap_2()
                    .on_action(cx.listener(|this, _: &Submit, _, cx| this.run_check(cx)))
                    .child(div().flex_1().child(self.net.target.clone()))
                    .child(button("check", "Check", Kind::Normal).on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.run_check(cx)))),
            )
            .children(result);
        section("Check access", body)
    }

    fn render_approvals(&self, cx: &mut Context<Self>) -> Div {
        let idle = self.busy.is_none();
        let mut body = div().flex().flex_col().gap_2();
        for (ix, a) in self.net.approvals.iter().enumerate() {
            let mut buttons = div().flex().gap_1();
            for (opt, label) in cli::APPROVAL_OPTIONS {
                let id = a.id.clone();
                let kind = if *opt == "deny" { Kind::SmallDanger } else { Kind::Small };
                buttons = buttons.child(button(SharedString::from(format!("appr:{ix}:{opt}")), *label, kind).when(idle, |b| {
                    b.on_click(cx.listener(move |this, _: &ClickEvent, _, cx| this.respond(id.clone(), opt, cx)))
                }));
            }
            body = body.child(
                div()
                    .flex()
                    .items_center()
                    .gap_3()
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .flex_1()
                            .min_w_0()
                            .child(div().text_sm().font_family("monospace").truncate().child(a.request.join(", ")))
                            .child(div().text_xs().text_color(theme::muted()).truncate().child(if a.binary.is_empty() {
                                a.sandbox.clone()
                            } else {
                                format!("{} · {}", a.sandbox, a.binary)
                            })),
                    )
                    .child(buttons),
            );
        }
        section("Waiting for approval", body).border_color(theme::warning())
    }

    fn render_rules(&self, cx: &mut Context<Self>) -> Div {
        let idle = self.busy.is_none();
        let Some(p) = &self.net.policy else {
            return section("Rules", div().text_sm().text_color(theme::muted()).child("Loading…"));
        };
        let scope = self.net.scope.as_deref();
        let filter = self.net.filter.read(cx).text().to_ascii_lowercase();
        let in_scope: Vec<_> = p.rules.iter().filter(|r| r.applies_to(scope)).collect();
        let defaults = in_scope.iter().filter(|r| r.policy == "default").count();
        let shown: Vec<_> = in_scope
            .into_iter()
            .filter(|r| self.net.show_defaults || r.policy != "default" || !filter.is_empty())
            .filter(|r| filter.is_empty() || r.display().to_ascii_lowercase().contains(&filter) || r.scope().contains(&filter))
            .collect();

        let toolbar = div()
            .flex()
            .items_center()
            .gap_2()
            .child(div().flex_1().child(self.net.filter.clone()))
            .child(chip("show-defaults", format!("Preset defaults ({defaults})"), self.net.show_defaults).on_click(
                cx.listener(|this, _: &ClickEvent, _, cx| {
                    this.net.show_defaults = !this.net.show_defaults;
                    cx.notify();
                }),
            ));

        let mut list = div().flex().flex_col();
        if shown.is_empty() {
            list = list.child(div().py_2().text_sm().text_color(theme::muted()).child(if filter.is_empty() {
                "No rules added. The preset decides."
            } else {
                "No rule matches the filter."
            }));
        }
        for r in shown.iter().take(MAX_RULES) {
            let color = if r.decision == "allow" { theme::success() } else { theme::danger() };
            let badge = match r.policy.as_str() {
                "local" => r.scope().to_string(),
                other => other.to_string(),
            };
            let id = r.id.clone();
            let actions = if self.net.confirm_rule.as_ref() == Some(&r.id) {
                let args = r.rm_args();
                let label = format!("Remove rule {}", r.display());
                div()
                    .flex()
                    .gap_1()
                    .child(button(SharedString::from(format!("rm-yes:{id}")), "Remove", Kind::SmallDanger).when(idle, |b| {
                        b.on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                            this.net.confirm_rule = None;
                            this.run(label.clone(), args.clone(), cx, |_, _, _| {});
                        }))
                    }))
                    .child(button(SharedString::from(format!("rm-no:{id}")), "Keep", Kind::Small).on_click(cx.listener(
                        |this, _: &ClickEvent, _, cx| {
                            this.net.confirm_rule = None;
                            cx.notify();
                        },
                    )))
            } else {
                let entry = Entry::from_rule(r);
                let allow = r.decision == "allow";
                div()
                    .flex()
                    .gap_1()
                    .when(r.policy != "default", |d| {
                        d.child(button(SharedString::from(format!("proj:{id}")), "→ Project", Kind::Small).on_click(cx.listener(
                            move |this, _: &ClickEvent, _, cx| this.save_to_project(entry.clone(), allow, cx),
                        )))
                    })
                    .child(button(SharedString::from(format!("rm:{id}")), "Remove", Kind::Small).on_click(cx.listener(
                        move |this, _: &ClickEvent, _, cx| {
                            this.net.confirm_rule = Some(id.clone());
                            cx.notify();
                        },
                    )))
            };
            list = list.child(
                div()
                    .flex()
                    .items_center()
                    .gap_3()
                    .h(px(30.))
                    .border_b_1()
                    .border_color(rgb(theme::RAISED))
                    .child(div().w(px(40.)).flex_none().text_xs().text_color(color).child(r.decision.clone()))
                    .child(div().flex_1().min_w_0().truncate().text_sm().font_family("monospace").child(r.display()))
                    .child(div().text_xs().text_color(theme::muted()).child(r.protocols.join(",")))
                    .child(
                        div()
                            .px_1()
                            .rounded_sm()
                            .bg(rgb(theme::RAISED))
                            .text_xs()
                            .text_color(if r.policy == "local" { theme::accent() } else { theme::muted().into() })
                            .child(badge),
                    )
                    .child(div().w(px(70.)).flex_none().text_xs().text_color(theme::muted()).child(r.created_via.clone()))
                    .child(actions),
            );
        }
        if shown.len() > MAX_RULES {
            list = list.child(
                div().py_1().text_xs().text_color(theme::muted()).child(format!("{} more; use the filter", shown.len() - MAX_RULES)),
            );
        }
        section("Rules", div().flex().flex_col().gap_2().child(toolbar).child(list))
    }

    fn render_project(&self, cx: &mut Context<Self>) -> Div {
        let idle = self.busy.is_none();
        let mut body = div()
            .flex()
            .flex_col()
            .gap_2()
            .child(div().text_xs().text_color(theme::muted()).child(
                "Rules saved here go into the project's .sbx/network kit, listed in its sbxenv.yaml. Commit both: \
                 sandboxes created from the project (osbx env create, or sbx) get these rules.",
            ))
            .child(
                div()
                    .flex()
                    .gap_2()
                    .on_action(cx.listener(|this, _: &Submit, _, cx| this.load_project(cx)))
                    .child(div().flex_1().child(self.net.project_dir.clone()))
                    .child(button("proj-open", "Open", Kind::Normal).on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.load_project(cx)))),
            );
        match &self.net.project {
            None => {}
            Some(Err(e)) => body = body.child(div().text_sm().text_color(theme::danger()).child(e.clone())),
            Some(Ok(p)) => {
                let entries: Vec<(bool, &Entry)> = p.allow.iter().map(|e| (true, e)).chain(p.deny.iter().map(|e| (false, e))).collect();
                if entries.is_empty() {
                    body = body.child(div().text_sm().text_color(theme::muted()).child(
                        "No project rules yet. Use \"Save to project\" in Add rule, or \"→ Project\" on a rule.",
                    ));
                }
                for (ix, (allow, e)) in entries.iter().enumerate() {
                    let (allow, e) = (*allow, (*e).clone());
                    let color = if allow { theme::success() } else { theme::danger() };
                    let label = e.display();
                    body = body.child(
                        div()
                            .flex()
                            .items_center()
                            .gap_3()
                            .h(px(28.))
                            .border_b_1()
                            .border_color(rgb(theme::RAISED))
                            .child(div().w(px(40.)).flex_none().text_xs().text_color(color).child(if allow { "allow" } else { "deny" }))
                            .child(div().flex_1().min_w_0().truncate().text_sm().font_family("monospace").child(label.clone()))
                            .child(button(("proj-rm", ix), "Remove", Kind::Small).on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                                let e = e.clone();
                                this.project_edit(format!("Removed {label} from the project"), cx, move |d| project::remove(d, allow, &e));
                            }))),
                    );
                }
                if p.kit_exists {
                    let (text, color, action) = match p.env {
                        EnvState::Referenced => ("sbxenv.yaml lists this kit.", theme::success(), None),
                        EnvState::NotReferenced => ("sbxenv.yaml doesn't list this kit yet.", theme::warning(), Some("Add to sbxenv.yaml")),
                        EnvState::Missing => ("The project has no sbxenv.yaml.", theme::warning(), Some("Create sbxenv.yaml")),
                    };
                    body = body.child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(div().text_xs().text_color(color).child(text))
                            .when_some(action, |d, a| {
                                d.child(button("proj-ref", a, Kind::Small).on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.reference_project(cx))))
                            }),
                    );
                }
                if let Some(sb) = self.net.scope.clone().filter(|_| !entries.is_empty()) {
                    let cmds = p.rule_args(&sb);
                    body = body.child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(button("proj-apply", format!("Apply to {sb} now"), Kind::Normal).flex_none().when(idle, |b| {
                                b.on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                                    this.run_chain(format!("Apply project rules to {sb}"), cmds.clone(), cx)
                                }))
                            }))
                            .child(div().flex_1().min_w_0().text_xs().text_color(theme::muted()).child("Project rules reach a sandbox when it is created; this adds them to a running one.")),
                    );
                }
            }
        }
        section("Project", body)
    }

    fn render_activity(&self, cx: &mut Context<Self>) -> Div {
        let idle = self.busy.is_none();
        let load_label = match (&self.net.activity, self.net.activity_loading) {
            (_, true) => "Reading logs…",
            (None, false) => "Load",
            (Some(_), false) => "Reload",
        };
        let mut body = div().flex().flex_col().gap_2().child(
            div()
                .flex()
                .items_center()
                .gap_2()
                .child(div().flex_1().min_w_0().text_xs().text_color(theme::muted()).child(
                    "Connections in the sandboxes' recent logs. Allowing a blocked host adds a rule for the sandbox that tried it.",
                ))
                .child(button("activity", load_label, Kind::Normal).flex_none().on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.load_activity(cx)))),
        );
        match &self.net.activity {
            None => {}
            Some(Err(e)) => body = body.child(div().text_sm().text_color(theme::danger()).child(e.clone())),
            Some(Ok(a)) => {
                let row = |r: &cli::ActivityRow| {
                    div()
                        .flex()
                        .items_center()
                        .gap_3()
                        .h(px(28.))
                        .child(div().w(px(44.)).flex_none().flex().justify_end().text_xs().text_color(theme::muted()).child(format!("{}×", r.count)))
                        .child(div().flex_1().min_w_0().truncate().text_sm().font_family("monospace").child(r.host.clone()))
                        .child(div().text_xs().text_color(theme::muted()).child(format!("{} · {}", r.sandbox, r.proxy)))
                };
                body = body.child(div().text_xs().font_weight(gpui::FontWeight::SEMIBOLD).text_color(theme::danger()).child(format!("BLOCKED ({})", a.blocked.len())));
                if a.blocked.is_empty() {
                    body = body.child(div().text_sm().text_color(theme::muted()).child("Nothing blocked."));
                }
                for (ix, r) in a.blocked.iter().enumerate() {
                    let (res, sb) = (r.resource().to_string(), r.sandbox.clone());
                    body = body.child(row(r).child(button(("allow-blocked", ix), "Allow", Kind::Small).when(idle && !res.is_empty(), |b| {
                        b.on_click(cx.listener(move |this, _: &ClickEvent, _, cx| this.allow_blocked(res.clone(), sb.clone(), cx)))
                    })));
                }
                body = body.child(div().mt_2().text_xs().font_weight(gpui::FontWeight::SEMIBOLD).text_color(theme::success()).child(format!("ALLOWED ({})", a.allowed.len())));
                for r in a.allowed.iter().take(30) {
                    let rule = if r.rule.is_empty() { String::new() } else { format!("rule {}", r.rule) };
                    body = body.child(row(r).child(div().w(px(120.)).truncate().text_xs().text_color(theme::muted()).child(rule)));
                }
            }
        }
        section("Activity", body)
    }
}

/// A toggle chip; highlighted when `on`.
pub fn chip(id: impl Into<ElementId>, label: impl Into<SharedString>, on: bool) -> Stateful<Div> {
    div()
        .id(id)
        .px_3()
        .py_1()
        .rounded_md()
        .border_1()
        .text_sm()
        .cursor_pointer()
        .border_color(if on { theme::accent() } else { theme::border().into() })
        .when(on, |d| d.bg(rgb(theme::SELECTED)))
        .when(!on, |d| d.hover(|d| d.bg(rgb(theme::HOVER))))
        .child(label.into())
}

/// A labelled input with an optional hint below it.
pub fn field(label: &str, hint: &str, input: &Entity<TextInput>) -> Div {
    div()
        .flex()
        .flex_col()
        .gap_1()
        .child(div().text_sm().child(label.to_string()))
        .child(input.clone())
        .when(!hint.is_empty(), |d| d.child(div().text_xs().text_color(theme::muted()).child(hint.to_string())))
}
