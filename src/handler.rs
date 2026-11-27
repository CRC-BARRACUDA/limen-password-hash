//! The module itself: what it remembers between calls, and which method goes
//! where.
//!
//! What it remembers never includes a password. The form's other fields are
//! kept so a redraw does not empty them; the password is read out of the call
//! that carried it, used, and dropped.

use crate::*;

pub(crate) const CAP: &str = "password.hash";

/// What the screen is being used for.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Task {
    #[default]
    Identify,
    Check,
    Make,
}

impl Task {
    pub(crate) const ALL: [Task; 3] = [Task::Identify, Task::Check, Task::Make];

    pub(crate) fn key(self) -> &'static str {
        match self {
            Task::Identify => "task.identify",
            Task::Check => "task.check",
            Task::Make => "task.make",
        }
    }

    /// The task a dropdown's answer names. An option is its own value, so a
    /// person reading Ukrainian sends Ukrainian back.
    pub(crate) fn parse(answer: &str) -> Option<Task> {
        let answer = answer.trim();
        Task::ALL.into_iter().find(|t| {
            t.key().trim_start_matches("task.").eq_ignore_ascii_case(answer)
                || ["en", "uk"].iter().any(|lang| catalog().tr(lang, t.key()) == answer)
        })
    }
}

/// What the last press came to.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Outcome {
    /// A hash, read.
    Identified(Identified),
    /// A password, checked against a hash — or not, and why.
    Checked(Identified, Result<bool, Refusal>),
    /// A hash, made.
    Made(String, Identified),
    /// What was given is none of the formats known here.
    Unknown,
}

pub(crate) struct PasswordHash {
    pub(crate) task: Task,
    /// The stored hash in the form.
    pub(crate) stored: String,
    /// The scheme to make with, and its settings as they were typed — text,
    /// so that "12a" is shown back to be corrected rather than turned into 12.
    pub(crate) scheme: Scheme,
    pub(crate) memory: String,
    pub(crate) passes: String,
    pub(crate) lanes: String,
    pub(crate) cost: String,
    pub(crate) rounds: String,
    pub(crate) outcome: Option<Outcome>,
    /// How many passwords have been taken from the form. The password field's
    /// id carries it, so that after each use the form gets a *new* field:
    /// Limen remembers what was typed into a field by its id, and a field that
    /// kept its id would go on holding the password just used.
    pub(crate) password_fields: u32,
}

impl Default for PasswordHash {
    fn default() -> Self {
        let mut m = PasswordHash {
            task: Task::default(),
            stored: String::new(),
            scheme: Scheme::Argon2id,
            memory: String::new(),
            passes: String::new(),
            lanes: String::new(),
            cost: String::new(),
            rounds: String::new(),
            outcome: None,
            password_fields: 0,
        };
        m.usual_settings();
        m
    }
}

impl PasswordHash {
    /// Fill the settings with what is recommended for the scheme chosen.
    fn usual_settings(&mut self) {
        let usual = Recipe::usual(self.scheme);
        self.memory = usual.memory_mib.to_string();
        self.passes = usual.passes.to_string();
        self.lanes = usual.lanes.to_string();
        self.cost = usual.cost.to_string();
        self.rounds = usual.rounds.to_string();
    }

    /// The id of the password field as the form has it now.
    pub(crate) fn password_field(&self) -> String {
        format!("password{}", self.password_fields)
    }

    /// The password a call carried — under the field's current id, or plain
    /// `password` from a caller that is not the form — and a fresh field for
    /// the next draw, so the one it was typed into is not shown again.
    fn take_password(&mut self, params: &Value) -> String {
        let password = [self.password_field().as_str(), "password"]
            .iter()
            .find_map(|k| params.get(*k).and_then(Value::as_str))
            .unwrap_or("")
            .to_string();
        if !password.is_empty() {
            self.password_fields += 1;
        }
        password
    }

    /// Take in whatever of the form a call carried — except the password,
    /// which is not the form's to keep. A field that did not come is left.
    fn read_form(&mut self, params: &Value) {
        let field = |k: &str| params.get(k).and_then(Value::as_str);
        if let Some(task) = field("task").and_then(Task::parse) {
            self.task = task;
        }
        if let Some(stored) = field("stored") {
            self.stored = stored.trim().to_string();
        }
        if let Some(scheme) = field("scheme").and_then(Scheme::parse).filter(|s| Scheme::MAKEABLE.contains(s)) {
            if scheme != self.scheme {
                // Another scheme, other settings: a bcrypt cost of 12 is not
                // a number to carry over to scrypt.
                self.scheme = scheme;
                self.usual_settings();
                return;
            }
        }
        for (key, into) in [
            ("memory", &mut self.memory),
            ("passes", &mut self.passes),
            ("lanes", &mut self.lanes),
            ("cost", &mut self.cost),
            ("rounds", &mut self.rounds),
        ] {
            if let Some(value) = field(key) {
                *into = value.trim().to_string();
            }
        }
    }

    /// The task or the scheme was changed: show the fields that go with it.
    pub(crate) fn redraw(&mut self, params: &Value, lang: &str) -> Value {
        self.read_form(params);
        self.outcome = None;
        self.view(lang)
    }

    pub(crate) fn identify(&mut self, params: &Value, lang: &str) -> Value {
        self.read_form(params);
        self.outcome = None;
        if self.stored.is_empty() {
            return notice(self.view(lang), "warning", catalog().tr(lang, "ui.no_hash"));
        }
        self.outcome = Some(match identify(&self.stored) {
            Some(id) => Outcome::Identified(id),
            None => Outcome::Unknown,
        });
        self.view(lang)
    }

    pub(crate) fn check(&mut self, params: &Value, lang: &str) -> Value {
        let t = |k: &str| catalog().tr(lang, k);
        self.read_form(params);
        self.outcome = None;
        let password = self.take_password(params);
        let password = password.as_str();
        if self.stored.is_empty() {
            return notice(self.view(lang), "warning", t("ui.no_hash"));
        }
        // An empty password is a password, and some accounts have it — but an
        // empty field is far more often a field nobody filled in.
        if password.is_empty() {
            return notice(self.view(lang), "warning", t("ui.no_password"));
        }
        self.outcome = Some(match identify(&self.stored) {
            Some(id) => {
                let result = verify(&self.stored, password);
                Outcome::Checked(id, result)
            }
            None => Outcome::Unknown,
        });
        self.view(lang)
    }

    /// The settings in the form, as numbers — or which of them is not one.
    fn recipe(&self) -> Result<Recipe, &'static str> {
        let number = |text: &str, key: &'static str| text.parse::<u32>().map_err(|_| key);
        Ok(Recipe {
            memory_mib: number(&self.memory, "make.memory")?,
            passes: number(&self.passes, "make.passes")?,
            lanes: number(&self.lanes, "make.lanes")?,
            cost: number(&self.cost, "make.cost")?,
            rounds: number(&self.rounds, "make.rounds")?,
        })
    }

    pub(crate) fn make(&mut self, params: &Value, lang: &str) -> Value {
        let t = |k: &str| catalog().tr(lang, k);
        self.read_form(params);
        self.outcome = None;
        let password = self.take_password(params);
        let password = password.as_str();
        if password.is_empty() {
            return notice(self.view(lang), "warning", t("ui.no_password"));
        }
        let recipe = match self.recipe() {
            Ok(recipe) => recipe,
            Err(key) => {
                return notice(self.view(lang), "error", t("make.not_a_number").replace("{what}", &t(key)));
            }
        };
        match make(self.scheme, password, recipe) {
            Ok(hash) => {
                // Read back what was just written: the settings shown are the
                // ones in the hash, not the ones that were asked for.
                let id = identify(&hash).expect("a hash made here is one read here");
                self.outcome = Some(Outcome::Made(hash, id));
                self.view(lang)
            }
            Err(e) => notice(self.view(lang), "error", format!("{} {e}", t("make.out_of_range"))),
        }
    }

    /// The hash that was made, onto the clipboard.
    pub(crate) fn copy(&self, lang: &str) -> Value {
        let t = |k: &str| catalog().tr(lang, k);
        match &self.outcome {
            Some(Outcome::Made(hash, _)) if clipboard::copy_to_clipboard(hash) => {
                notice(self.view(lang), "ok", t("notice.copied"))
            }
            Some(Outcome::Made(..)) => notice(self.view(lang), "error", t("notice.no_clipboard")),
            _ => notice(self.view(lang), "error", t("notice.gone")),
        }
    }

    pub(crate) fn clear(&mut self, lang: &str) -> Value {
        // A fresh password field too: clearing must not leave one behind.
        *self = PasswordHash { task: self.task, password_fields: self.password_fields + 1, ..PasswordHash::default() };
        self.view(lang)
    }
}

impl Handler for PasswordHash {
    fn capabilities(&self) -> Vec<String> {
        vec![CAP.into()]
    }

    fn invoke(&mut self, _cap: &str, method: &str, params: Value, host: &Host) -> Result<Value, RpcError> {
        match method {
            // The screen.
            "ui" => Ok(self.view(&host.locale())),
            "task" | "scheme" => Ok(self.redraw(&params, &host.locale())),
            "identify" => Ok(self.identify(&params, &host.locale())),
            "check" => Ok(self.check(&params, &host.locale())),
            "make" => Ok(self.make(&params, &host.locale())),
            "copy" => Ok(self.copy(&host.locale())),
            "clear" => Ok(self.clear(&host.locale())),
            // For other modules: data, no screen. See `api`.
            "schemes" => Ok(api::schemes()),
            "describe" => api::describe(&params),
            "verify" => api::verify(&params),
            "hash" => api::hash(&params),
            other => Err(RpcError::new(rpc::METHOD_NOT_FOUND, format!("password-hash has no method {other}"))),
        }
    }
}
