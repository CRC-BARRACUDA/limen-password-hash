//! The one screen: what to do, the fields that go with it, and what came of it.

use crate::*;

impl PasswordHash {
    pub(crate) fn view(&self, lang: &str) -> Value {
        let t = |k: &str| catalog().tr(lang, k);
        let mut widgets = vec![
            label(t("ui.title")).heading(),
            label(t("ui.subtitle")).weak(),
            // What to do, then only the fields that go with the answer.
            select("task", Task::ALL.iter().map(|k| t(k.key())).collect())
                .label(t("ui.task"))
                .default(t(self.task.key()))
                .on_change(CAP, "task"),
        ];
        let stored = || {
            text("stored").label(t("ui.stored")).placeholder(t("ui.stored_hint")).default(self.stored.clone())
        };
        // Masked, and never given back. Its id changes each time a password is
        // used, so the form shows a new, empty field rather than the one Limen
        // still remembers the password in.
        let password = || text(self.password_field()).label(t("ui.password")).password();

        match self.task {
            Task::Identify => {
                widgets.push(stored());
                widgets.push(row(vec![
                    button(t("ui.identify"), CAP, "identify").primary(),
                    button(t("ui.clear"), CAP, "clear"),
                ]));
            }
            Task::Check => {
                widgets.push(stored());
                widgets.push(password());
                widgets.push(row(vec![
                    button(t("ui.check"), CAP, "check").primary(),
                    button(t("ui.clear"), CAP, "clear"),
                ]));
            }
            Task::Make => {
                widgets.push(
                    select("scheme", Scheme::MAKEABLE.iter().map(|s| s.label().to_string()).collect())
                        .label(t("make.scheme"))
                        .default(self.scheme.label())
                        .on_change(CAP, "scheme"),
                );
                // Only the settings the scheme has; each opens on what is
                // recommended today.
                let field = |id: &str, key: &str, value: &str| text(id).label(t(key)).default(value.to_string());
                match self.scheme {
                    Scheme::Argon2id => {
                        widgets.push(field("memory", "make.memory", &self.memory));
                        widgets.push(field("passes", "make.passes", &self.passes));
                        widgets.push(field("lanes", "make.lanes", &self.lanes));
                    }
                    Scheme::Scrypt => widgets.push(field("cost", "make.cost_scrypt", &self.cost)),
                    Scheme::Bcrypt => widgets.push(field("cost", "make.cost", &self.cost)),
                    Scheme::Pbkdf2Sha256 => widgets.push(field("rounds", "make.iterations", &self.rounds)),
                    Scheme::Sha512Crypt => widgets.push(field("rounds", "make.rounds", &self.rounds)),
                    _ => widgets.push(label(t("make.no_settings")).weak()),
                }
                widgets.push(password());
                widgets.push(row(vec![
                    button(t("ui.make"), CAP, "make").primary(),
                    button(t("ui.clear"), CAP, "clear"),
                ]));
            }
        }

        let Some(outcome) = &self.outcome else {
            return window(t("ui.title"), widgets);
        };
        widgets.push(separator());
        match outcome {
            Outcome::Unknown => {
                widgets.push(step(t("result.unknown"), "warning"));
                widgets.push(label(t("result.unknown_hint")).weak());
            }
            Outcome::Identified(id) => described(&mut widgets, id, lang),
            Outcome::Checked(id, result) => {
                match result {
                    Ok(true) => widgets.push(step(t("result.matches"), "done")),
                    Ok(false) => {
                        // For a bare 32 digits "no" has two readings, and the
                        // other one is said.
                        let key = if id.ambiguous { "result.differs_ambiguous" } else { "result.differs" };
                        widgets.push(step(t(key), "error"));
                    }
                    Err(Refusal::ReadOnly(scheme)) => {
                        widgets.push(step(t("result.read_only").replace("{what}", scheme.label()), "warning"));
                    }
                    Err(Refusal::TooCostly(why)) => {
                        widgets.push(step(t("result.too_costly").replace("{why}", why), "warning"));
                    }
                    Err(Refusal::Malformed(why)) => {
                        widgets.push(step(t("result.malformed").replace("{why}", why), "warning"));
                    }
                    Err(Refusal::Unknown) => widgets.push(step(t("result.unknown"), "warning")),
                }
                described(&mut widgets, id, lang);
            }
            Outcome::Made(hash, id) => {
                widgets.push(step(t("result.made").replace("{what}", id.scheme.label()), "done"));
                widgets.push(
                    table(vec![t("result.hash")], vec![vec![hash.clone()]])
                        .row_ids(vec!["made".to_string()])
                        .row_menu(vec![menu_item(t("result.copy"), CAP, "copy")])
                        .on_activate(CAP, "copy"),
                );
                widgets.push(row(vec![button(t("result.copy"), CAP, "copy")]));
                widgets.push(label(t("result.made_hint")).weak());
                described(&mut widgets, id, lang);
            }
        }
        window(t("ui.title"), widgets)
    }
}

/// What a hash says about itself: its scheme, how far that can be trusted, and
/// the settings it was made with.
fn described(widgets: &mut Vec<limen_sdk_rust::ui::Widget>, id: &Identified, lang: &str) {
    let t = |k: &str| catalog().tr(lang, k);
    widgets.push(label(id.scheme.label()).strong());
    let standing = id.scheme.standing();
    widgets.push(step(
        t(standing.key()),
        match standing {
            Standing::Good => "done",
            Standing::Acceptable | Standing::Dated => "warning",
            Standing::Weak => "error",
        },
    ));
    if id.ambiguous {
        widgets.push(label(format!("! {}", t("result.ambiguous"))).weak());
    }
    if !id.checkable {
        widgets.push(label(format!("! {}", t("result.read_only").replace("{what}", id.scheme.label()))).weak());
    }
    if let Some(why) = &id.too_costly {
        widgets.push(label(format!("! {}", t("result.too_costly").replace("{why}", why))).weak());
    }
    let mut rows = vec![vec![t("setting.format"), id.format.clone()]];
    rows.extend(id.settings.iter().map(|s| vec![t(s.key), s.value.clone()]));
    widgets.push(table(vec![t("result.setting"), t("result.value")], rows));
}
