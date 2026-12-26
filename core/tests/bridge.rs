//! What every function of the app's bridges has to do, read from their code
//! (src/ffi.rs for Dart and Swift, src/android.rs for Kotlin), so a new one
//! can't miss it: a panic never leaves it, a pointer that comes with a length
//! may be null, and one that's only for tests (`pb_test_`, and `pb_use_agent_home`) is in
//! no other build.

/// What catches a panic: the helpers in ffi.rs that do, and the std's own.
const CATCHES: [&str; 15] = [
    "accounts_value(",
    "app_value(",
    "attachment_then(",
    "catch_unwind(",
    "caught(",
    "gathered_then(",
    "hand_over(",
    "on_updates(",
    "security_key_sign_in(",
    "upload_file(",
    "vault_value(",
    "waiting(",
    "with_a",
    "with_vault",
    " words(||",
];

/// The ones that catch nothing, since they do nothing that can panic: they
/// answer a constant, keep what they're given, or free it.
const PLAIN: [&str; 13] = [
    "pb_attach_limit",
    "pb_free",
    "pb_free_secret",
    "pb_security_key_cancel",
    "pb_send_file_limit",
    "pb_set_device_seal",
    "pb_set_managed",
    "pb_set_remove_biometric",
    "pb_sso_cancel",
    "pb_upload_cancel",
    "pb_upload_go",
    "pb_upload_progress",
    "pb_version",
];

struct Function {
    name: String,
    /// Its documentation and attributes.
    above: String,
    /// Its parameters and what it does.
    code: String,
}

impl Function {
    fn is_for_tests(&self) -> bool {
        self.name.starts_with("pb_test_") || self.name == "pb_use_agent_home"
    }
}

/// Every top-level function of `code` whose line `starts`, by its name.
fn functions(code: &str, starts: impl Fn(&str) -> Option<&str>) -> Vec<Function> {
    let mut found = Vec::new();
    let mut above = String::new();
    let mut lines = code.lines();
    while let Some(line) = lines.next() {
        if let Some(rest) = starts(line) {
            let is_name = |c: char| c.is_alphanumeric() || c == '_';
            let (name, code) = rest.split_at(rest.find(|c| !is_name(c)).unwrap());
            let mut code = code.to_owned();
            if !line.ends_with('}') {
                for line in lines.by_ref().take_while(|line| *line != "}") {
                    code.push_str(line);
                    code.push('\n');
                }
            }
            found.push(Function {
                name: name.to_owned(),
                above: std::mem::take(&mut above),
                code,
            });
        } else if line.starts_with("///") || line.starts_with("#[") {
            above.push_str(line);
            above.push('\n');
        } else {
            above.clear();
        }
    }
    found
}

fn bridge() -> Vec<Function> {
    let code = include_str!("../src/ffi.rs").replace("\r\n", "\n");
    let found = functions(&code, |line| {
        let rest = line.strip_prefix("pub ")?;
        let rest = rest.strip_prefix("unsafe ").unwrap_or(rest);
        rest.strip_prefix("extern \"C\" fn ")
    });
    // Nothing the list above would miss.
    assert_eq!(found.len(), code.matches("#[no_mangle]").count());
    assert!(found.len() > 200);
    found
}

#[test]
fn no_panic_leaves_the_bridge() {
    let missing: Vec<String> = bridge()
        .into_iter()
        .filter(|f| !f.is_for_tests() && !CATCHES.iter().any(|c| f.code.contains(c)))
        .map(|f| f.name)
        .filter(|name| !PLAIN.contains(&name.as_str()))
        .collect();
    assert!(
        missing.is_empty(),
        "a panic would stop the app: answer with `caught`, or one of the helpers around it: {missing:?}"
    );
}

#[test]
fn no_panic_leaves_androids_bridge() {
    let code = include_str!("../src/android.rs").replace("\r\n", "\n");
    let found: Vec<Function> = functions(&code, |line| line.strip_prefix("pub fn "))
        .into_iter()
        .filter(|f| f.above.contains("#[jni_mangle("))
        .collect();
    assert_eq!(found.len(), code.matches("\n#[jni_mangle(").count());
    assert!(found.len() > 30, "{} functions", found.len());
    // `with_env` catches it, and `resolve` hands it to Kotlin as an exception.
    let missing: Vec<&str> = found
        .iter()
        .filter(|f| !f.code.contains(".with_env(") || !f.code.contains(".resolve"))
        .map(|f| f.name.as_str())
        .collect();
    assert!(missing.is_empty(), "{missing:?}");
}

#[test]
fn a_pointer_with_a_length_may_be_null() {
    // `password_bytes` reads one, and `hand_over` writes the length.
    let code = include_str!("../src/ffi.rs").replace("\r\n", "\n");
    assert_eq!(code.matches("slice::from_raw_parts(").count(), 1);
    let (mut read, mut written) = (0, 0);
    for function in bridge() {
        if function.code.contains("*const u8") {
            read += 1;
            assert!(
                function.code.contains("password_bytes("),
                "{}",
                function.name
            );
        }
        if function.code.contains("*mut usize") {
            written += 1;
            assert!(function.code.contains("hand_over("), "{}", function.name);
        }
    }
    assert!(read > 10 && written > 1, "{read} and {written} functions");
}

#[test]
fn only_test_builds_have_the_calls_for_tests() {
    let bridge = bridge();
    let hooks = bridge.iter().filter(|f| f.is_for_tests());
    assert!(hooks.clone().count() > 15);
    for hook in hooks {
        assert!(
            hook.above.contains("feature = \"test-hooks\""),
            "{} is in every build",
            hook.name
        );
    }
}
