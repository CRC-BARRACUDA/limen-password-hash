//! The screen: what it asks for, what it says, and what it never shows.

use super::*;

fn ids(v: &Value) -> Vec<String> {
    v["widgets"].as_array().unwrap().iter().filter_map(|w| w.get("id").and_then(Value::as_str).map(str::to_string)).collect()
}

fn steps(v: &Value) -> Vec<(String, String)> {
    v["widgets"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|w| w["kind"] == "step")
        .map(|s| (s["state"].as_str().unwrap().to_string(), s["label"].as_str().unwrap().to_string()))
        .collect()
}

/// One dropdown, and only the fields that go with its answer.
#[test]
fn the_form_shows_the_fields_of_the_task_chosen() {
    for lang in ["en", "uk"] {
        let t = |k: &str| catalog().tr(lang, k);
        let mut m = PasswordHash::default();
        assert_eq!(ids(&m.view(lang)), ["task", "stored"], "{lang}: it opens on identifying");

        let v = m.redraw(&json!({ "task": t("task.check") }), lang);
        assert_eq!(m.task, Task::Check);
        assert_eq!(ids(&v), ["task", "stored", "password0"], "{lang}");

        let v = m.redraw(&json!({ "task": t("task.make") }), lang);
        assert_eq!(ids(&v), ["task", "scheme", "memory", "passes", "lanes", "password0"], "{lang}");
        // The settings open on what is recommended.
        let default_of = |id: &str| v["widgets"].as_array().unwrap().iter().find(|w| w["id"] == id).unwrap()["default"].clone();
        assert_eq!((default_of("memory"), default_of("passes"), default_of("lanes")), (json!("19"), json!("2"), json!("1")));
    }
}

/// Each scheme has its own settings, and they are the scheme's own
/// recommended ones — a bcrypt cost is not carried over to scrypt.
#[test]
fn choosing_a_scheme_shows_its_settings_at_what_is_recommended() {
    let mut m = PasswordHash::default();
    m.redraw(&json!({ "task": "make" }), "en");
    for (scheme, fields, default) in [
        ("bcrypt", vec!["cost"], "12"),
        ("scrypt", vec!["cost"], "17"),
        ("PBKDF2-SHA256", vec!["rounds"], "600000"),
        ("SHA-512 crypt", vec!["rounds"], "656000"),
        ("yescrypt", vec![], ""),
    ] {
        let v = m.redraw(&json!({ "scheme": scheme, "cost": "4", "rounds": "1" }), "en");
        let mut expected = vec!["task", "scheme"];
        expected.extend(fields.iter());
        expected.push("password0");
        assert_eq!(ids(&v), expected, "{scheme}");
        if let Some(field) = fields.first() {
            let shown = v["widgets"].as_array().unwrap().iter().find(|w| w["id"] == *field).unwrap();
            assert_eq!(shown["default"], default, "{scheme}");
        }
    }
    // Only what can be made is offered.
    let v = m.view("en");
    let select = v["widgets"].as_array().unwrap().iter().find(|w| w["id"] == "scheme").unwrap();
    assert_eq!(select["options"].as_array().unwrap().len(), Scheme::MAKEABLE.len());
    for option in select["options"].as_array().unwrap() {
        assert!(Scheme::parse(option.as_str().unwrap()).is_some(), "{option}");
    }
}

/// The password is a secret while it is here: its field is masked, it is
/// never on the screen that comes back, and the module does not keep it.
#[test]
fn a_password_is_masked_and_never_comes_back() {
    let secret = "s3cr3t-and-unlikely-Ї";
    let mut m = PasswordHash::default();
    for (task, press) in [("check", "check"), ("make", "make")] {
        m.redraw(&json!({ "task": task, "scheme": "bcrypt" }), "en");
        m.redraw(&json!({ "cost": "4" }), "en");
        // The form sends the field under the id it was drawn with.
        let before = m.password_field();
        let params = json!({ "stored": REFERENCE[1].1, before.clone(): secret, "cost": "4" });
        let v = if press == "check" { m.check(&params, "en") } else { m.make(&params, "en") };
        assert!(!v.to_string().contains(secret), "{task}: the password is on the screen");
        let field = v["widgets"]
            .as_array()
            .unwrap()
            .iter()
            .find(|w| w["id"].as_str().is_some_and(|id| id.starts_with("password")))
            .unwrap();
        assert_eq!(field["password"], true, "{task}: {field}");
        assert!(field.get("default").is_none(), "{task}: the field comes back filled: {field}");
        // And it is a new field: Limen remembers what was typed into a field by
        // its id, so the one the password went into must not be drawn again.
        assert_ne!(field["id"], before, "{task}: the same field, still holding the password");
        // Nor on any later draw.
        assert!(!m.view("en").to_string().contains(secret));
    }
}

#[test]
fn identifying_says_the_scheme_its_standing_and_its_settings() {
    let mut m = PasswordHash::default();
    for lang in ["en", "uk"] {
        let v = m.identify(&json!({ "stored": ARGON2I }), lang);
        let s = v.to_string();
        assert!(s.contains("Argon2i") && s.contains("64 MiB"), "{lang}: {s}");
        assert_eq!(steps(&v), [("done".to_string(), catalog().tr(lang, "standing.good"))], "{lang}");

        let v = m.identify(&json!({ "stored": REFERENCE[5].1 }), lang);
        assert_eq!(steps(&v)[0].0, "error", "{lang}: MD5 crypt is weak, and the screen says so");

        let v = m.identify(&json!({ "stored": "not a hash" }), lang);
        assert_eq!(m.outcome, Some(Outcome::Unknown));
        assert_eq!(steps(&v)[0].0, "warning", "{lang}");
    }
    let v = m.identify(&json!({ "stored": "  " }), "en");
    assert_eq!(v["notice"]["level"], "warning");
    assert!(m.outcome.is_none());
}

#[test]
fn checking_says_yes_no_or_why_not() {
    let mut m = PasswordHash::default();
    m.redraw(&json!({ "task": "check" }), "en");
    let bcrypt = REFERENCE[1].1;
    for lang in ["en", "uk"] {
        let t = |k: &str| catalog().tr(lang, k);
        let v = m.check(&json!({ "stored": bcrypt, "password": PASSWORD }), lang);
        assert_eq!(steps(&v)[0], ("done".to_string(), t("result.matches")), "{lang}");

        let v = m.check(&json!({ "stored": bcrypt, "password": "wrong" }), lang);
        assert_eq!(steps(&v)[0], ("error".to_string(), t("result.differs")), "{lang}");

        // Could not be checked is neither: a warning, and it says why.
        let v = m.check(&json!({ "stored": "$2b$31$abcdefghijklmnopqrstuu23JPZtHcGhwXSF41f93o/7vBdDut3Xu", "password": "x" }), lang);
        let (state, label) = &steps(&v)[0];
        assert_eq!(state, "warning", "{lang}");
        assert!(label.contains("31") && !label.contains("{why}"), "{lang}: {label}");

        // A wrong guess at a bare 32 digits is said with its other reading.
        let v = m.check(&json!({ "stored": "8846f7eaee8fb117ad06bdd830b7586c", "password": "wrong" }), lang);
        assert_eq!(steps(&v)[0], ("error".to_string(), t("result.differs_ambiguous")), "{lang}");
    }
    // An empty field is asked about, not checked as the empty password.
    let v = m.check(&json!({ "stored": bcrypt, "password": "" }), "en");
    assert_eq!(v["notice"]["level"], "warning");
    assert!(m.outcome.is_none());
}

#[test]
fn making_shows_the_hash_and_what_it_was_made_with() {
    let mut m = PasswordHash::default();
    m.redraw(&json!({ "task": "make", "scheme": "bcrypt" }), "en");
    let v = m.make(&json!({ "password": PASSWORD, "cost": "4" }), "en");
    let Some(Outcome::Made(hash, id)) = &m.outcome else { panic!("{:?}", m.outcome) };
    assert!(hash.starts_with("$2b$04$"));
    assert_eq!(id.scheme, Scheme::Bcrypt);
    assert_eq!(verify(hash, PASSWORD), Ok(true));
    let table = v["widgets"].as_array().unwrap().iter().find(|w| w["kind"] == "table").unwrap();
    assert_eq!(table["rows"][0][0], hash.as_str());
    assert!(v.to_string().contains("\"method\":\"copy\""));

    // What was typed stays to be corrected, and says which field it was.
    let v = m.make(&json!({ "password": PASSWORD, "cost": "12a" }), "en");
    assert_eq!(v["notice"]["level"], "error");
    assert!(v["notice"]["text"].as_str().unwrap().contains("Cost"), "{}", v["notice"]["text"]);
    assert_eq!(m.cost, "12a");
    assert!(m.outcome.is_none());

    let v = m.make(&json!({ "password": PASSWORD, "cost": "99" }), "en");
    assert_eq!(v["notice"]["level"], "error");
    assert!(v["notice"]["text"].as_str().unwrap().contains("99"));

    // Nothing to copy any more.
    assert_eq!(m.copy("en")["notice"]["level"], "error");
}

#[test]
fn changing_the_task_keeps_the_hash_and_drops_the_result() {
    let mut m = PasswordHash::default();
    m.identify(&json!({ "stored": ARGON2I }), "en");
    assert!(m.outcome.is_some());
    let v = m.redraw(&json!({ "task": "check" }), "en");
    assert!(m.outcome.is_none());
    let stored = v["widgets"].as_array().unwrap().iter().find(|w| w["id"] == "stored").unwrap();
    assert_eq!(stored["default"], ARGON2I);
    // Clear empties the form and stays on the task.
    m.clear("en");
    assert_eq!((m.task, m.stored.as_str()), (Task::Check, ""));
}
