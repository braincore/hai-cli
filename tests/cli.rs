use assert_cmd::Command;
use predicates::str::{contains, ends_with};

fn default_cmd() -> Command {
    let mut cmd = Command::cargo_bin("hai").unwrap();
    cmd.current_dir(env!("CARGO_MANIFEST_DIR")); // Set to crate root
    cmd.arg("-u").arg("_").arg("bye").arg("-p");
    cmd
}

fn default_cmd_void_model(model: &str) -> Command {
    let mut cmd = Command::cargo_bin("hai").unwrap();
    cmd.current_dir(env!("CARGO_MANIFEST_DIR")); // Set to crate root
    cmd.arg("-u")
        .arg("_")
        .arg("-m")
        .arg(format!("void/{}", model))
        .arg("bye");
    cmd
}

#[test]
fn test_account() {
    default_cmd()
        .arg("/account")
        .assert()
        .stdout(contains("You have not logged into an account."));
}

#[test]
fn test_exec() {
    default_cmd()
        .arg("/exec ls")
        .assert()
        .stdout(contains("Cargo.toml"));

    default_cmd()
        .arg("/e ls")
        .assert()
        .stdout(contains("Cargo.toml"));

    default_cmd()
        .arg("$ ls")
        .assert()
        .stdout(contains("Cargo.toml"));
}

#[test]
fn test_tool_mode() {
    default_cmd()
        .arg("!sh")
        .assert()
        .stdout(contains("Adding !sh to toolbox."));
}

#[test]
fn test_new() {
    default_cmd()
        .arg("/new")
        .assert()
        .stdout(contains("New conversation begun"));

    default_cmd()
        .arg("/n")
        .assert()
        .stdout(contains("New conversation begun"));
}

#[test]
fn test_task() {
    default_cmd()
        .arg("/task ./tests/test-task.toml")
        .assert()
        .stdout(contains("TASK MODE ENABLED"));

    default_cmd()
        .arg("/task ./tests/test-task.toml")
        .arg("/task-end")
        .assert()
        .stdout(contains("task ended"));

    // Check that /new does not clear out task step messages
    default_cmd()
        .arg("/task ./tests/test-task.toml")
        .arg("/new")
        .arg("/dump")
        .assert()
        .stdout(ends_with("}\n")); // Verifies convo history is empty

    // Check that /new cleared out /ping because task ended
    default_cmd()
        .arg("/task ./tests/test-task.toml")
        .arg("/task-end")
        .arg("/new")
        .arg("/dump")
        .assert()
        .stdout(ends_with("/dump\n")); // Verifies convo history is empty
}

#[test]
fn test_ai_prompt_basic() {
    default_cmd_void_model("hello-world")
        .arg("hi")
        .assert()
        .stdout(ends_with("hello, world\n"));
}

// --

//
// Restricted sessions (e.g. a kernel of an asset-app)
//

const RESTRICTED_ACCESS: &str = r#"[
    {".tag": "kernel"},
    {
        ".tag": "public_asset",
        "perm": {"read": true, "write": false},
        "prefix_perm": {"create": false, "list": true}
    }
]"#;
const EVERYTHING_ACCESS: &str = r#"[{".tag": "everything"}]"#;

/// Returns combined stdout and stderr.
fn run_with_args(args: &[&str], hai_cmd: &str) -> String {
    let output = Command::cargo_bin("hai")
        .unwrap()
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["-u", "_"])
        .args(args)
        .args(["bye", "-p", hai_cmd])
        .timeout(std::time::Duration::from_secs(60))
        .output()
        .unwrap();
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

#[test]
fn test_asset_app_requires_unrestricted_access() {
    let cmd = "/asset-app.no_open /hai/app/hc";

    let out = run_with_args(&["--access", RESTRICTED_ACCESS], cmd);
    assert!(out.contains("requires unrestricted access"), "{out}");
    assert!(!out.contains("Gateway listening"), "{out}");
    assert!(!out.contains("/x/launch"), "{out}");

    let out = run_with_args(&["--access", EVERYTHING_ACCESS], cmd);
    assert!(out.contains("/x/launch?token="), "{out}");
}

#[test]
fn test_asset_app_dev_mode_requires_exec() {
    let cmd = "/asset-app.no_open.dev_mode=\"/nonexistent\" /hai/app/hc";
    let out = run_with_args(&["--cmd-deny", "exec"], cmd);
    assert!(out.contains("requires permission to execute"), "{out}");
    assert!(!out.contains("Launching vite"), "{out}");
}

#[test]
fn test_cmd_deny_exec() {
    let out = run_with_args(&["--cmd-deny", "exec"], "/exec echo $((40+2))");
    assert!(!out.contains("42"), "{out}");
}

#[test]
fn test_http_cat_local_requires_unrestricted_access() {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let _ = stream.read(&mut [0u8; 4096]);
            let _ = stream.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\
                  Content-Length: 10\r\nConnection: close\r\n\r\nlocal-data",
            );
        }
    });
    for host in ["localhost", "127.0.0.1"] {
        let cmd = format!("/http-cat.raw http://{host}:{port}/");
        let out = run_with_args(&["--access", RESTRICTED_ACCESS], &cmd);
        assert!(out.contains("access denied"), "{out}");
        assert!(!out.contains("local-data"), "{out}");

        let out = run_with_args(&["--access", EVERYTHING_ACCESS], &cmd);
        assert!(out.contains("local-data"), "{out}");
    }
}
