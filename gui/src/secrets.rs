//! Secrets the sandbox's kits ask for, in its Overview.
//!
//! A kit declares the secrets it uses (`credentials:` in its spec); osbx
//! records them when it creates the sandbox and reports each in
//! `inspect --json` with whether it is stored. Here the user provides the
//! missing ones, or replaces stored ones, if they want: the value goes to
//! `secret set SERVICE --password-stdin` on stdin, never in argv, and the
//! input is cleared as soon as it is read.

use super::*;
use cli::{Details, SecretRequest};
use network::chip;

pub struct SecretForm {
    /// Service whose value is being entered.
    editing: Option<String>,
    /// Store it for every sandbox rather than this one.
    global: bool,
    value: Entity<TextInput>,
}

impl SecretForm {
    pub fn new(cx: &mut Context<SandboxManager>) -> Self {
        SecretForm { editing: None, global: false, value: cx.new(|cx| TextInput::new("paste the secret", cx).masked()) }
    }

    /// Close the form and drop what was typed.
    pub fn close(&mut self, cx: &mut Context<SandboxManager>) {
        self.editing = None;
        self.value.update(cx, |i, cx| i.set_text("", cx));
    }
}

impl SandboxManager {
    fn edit_secret(&mut self, service: String, window: &mut Window, cx: &mut Context<Self>) {
        self.secret.close(cx);
        self.secret.editing = Some(service);
        self.secret.global = false;
        self.secret.value.read(cx).focus_handle(cx).focus(window);
        cx.notify();
    }

    fn save_secret(&mut self, cx: &mut Context<Self>) {
        let (Some(service), Some(sandbox)) = (self.secret.editing.clone(), self.selected.clone()) else { return };
        let value = self.secret.value.read(cx).text();
        if value.trim().is_empty() {
            self.notice = Some(Notice { text: format!("{service}: enter the secret first"), error: true });
            cx.notify();
            return;
        }
        let scope = if self.secret.global { None } else { Some(sandbox.as_str()) };
        let args = cli::secret_set_args(&service, scope);
        self.secret.value.update(cx, |i, cx| i.set_text("", cx));
        self.run_input(format!("Store the {service} secret"), args, Some(value), cx, |this, res, cx| {
            if res.is_ok() {
                this.secret.close(cx);
            }
        });
    }

    /// The kits' secret requests, missing required ones first; `None` without any.
    pub(crate) fn render_secret_requests(&self, d: &Details, cx: &mut Context<Self>) -> Option<Div> {
        if d.secret_requests.is_empty() {
            return None;
        }
        let mut reqs: Vec<&SecretRequest> = d.secret_requests.iter().collect();
        reqs.sort_by_key(|r| (!(r.required && r.provided.is_none() && !r.oauth), r.service.clone()));
        let idle = self.busy.is_none();
        let mut body = div().flex().flex_col().gap_2();
        for (ix, r) in reqs.into_iter().enumerate() {
            body = body.child(self.render_request(ix, r, idle, cx));
        }
        Some(section("Secrets requested by kits", body))
    }

    fn render_request(&self, ix: usize, r: &SecretRequest, idle: bool, cx: &mut Context<Self>) -> Div {
        let (status, color) = match (&r.provided, r.oauth, r.required) {
            (_, true, _) => ("sign in inside the sandbox".to_string(), theme::muted()),
            (Some(scope), _, _) if scope == "global" => ("provided for all sandboxes".into(), theme::success()),
            (Some(_), _, _) => ("provided for this sandbox".into(), theme::success()),
            (None, _, true) => ("missing (required)".into(), theme::danger()),
            (None, _, false) => ("not provided (optional)".into(), theme::muted()),
        };
        let mut detail = format!("from {}", r.kits.join(", "));
        if let Some(env) = &r.env {
            detail.push_str(&format!(" · ${env}"));
        }
        if !r.hosts.is_empty() {
            detail.push_str(&format!(" · sent to {}", r.hosts.join(", ")));
        }
        let editing = self.secret.editing.as_deref() == Some(r.service.as_str());
        let service = r.service.clone();
        let head = div()
            .flex()
            .items_center()
            .gap_2()
            .child(div().text_sm().font_family("monospace").child(r.service.clone()))
            .child(div().text_xs().text_color(color).child(status))
            .child(div().flex_1())
            .when(r.settable && !editing, |d| {
                let label = if r.provided.is_some() { "Replace" } else { "Provide" };
                d.child(button(("secret-edit", ix), label, Kind::Small).when(idle, |b| {
                    b.on_click(cx.listener(move |this, _: &ClickEvent, window, cx| this.edit_secret(service.clone(), window, cx)))
                }))
            });
        let mut row = div()
            .flex()
            .flex_col()
            .gap_1()
            .child(head)
            .child(div().text_xs().text_color(theme::muted()).min_w_0().child(detail));
        if !r.settable && !r.oauth {
            row = row.child(
                div().text_xs().text_color(theme::muted()).child("The kit names no hosts to send it to, so osbx cannot store it."),
            );
        }
        if editing {
            row = row.child(self.render_secret_form(idle, cx));
        }
        row
    }

    fn render_secret_form(&self, idle: bool, cx: &mut Context<Self>) -> Div {
        let global = self.secret.global;
        div()
            .flex()
            .flex_col()
            .gap_2()
            .mt_1()
            .on_action(cx.listener(|this, _: &Submit, _, cx| this.save_secret(cx)))
            .child(self.secret.value.clone())
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(chip("secret-sandbox", "This sandbox", !global).on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                        this.secret.global = false;
                        cx.notify();
                    })))
                    .child(chip("secret-global", "All sandboxes", global).on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                        this.secret.global = true;
                        cx.notify();
                    })))
                    .child(div().flex_1())
                    .child(button("secret-cancel", "Cancel", Kind::Small).on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                        this.secret.close(cx);
                        cx.notify();
                    })))
                    .child(button("secret-save", "Save", Kind::Primary).when(idle, |b| {
                        b.on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.save_secret(cx)))
                    })),
            )
            .child(
                div()
                    .text_xs()
                    .text_color(theme::muted())
                    .child("The sandbox sees a placeholder; the proxy sends the real value only to the hosts above."),
            )
    }
}
