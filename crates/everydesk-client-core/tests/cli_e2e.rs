//! `everydesk-cli` de ponta a ponta contra um servidor IronRDP em processo (loopback): cadastro,
//! fixação de certificado, conexão com NLA e captura PNG, como a suíte T-160 vai usar.

use std::io::Write as _;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use everydesk_client_core::everydesk_rdp::real_engine_available;
use everydesk_client_core::everydesk_rdp::testing::{
    TestServer, TestServerOptions, spawn_test_server,
};

const USER: &str = "laboratorio";
const PASSWORD: &str = "senha-e2e-que-nao-pode-vazar";
/// BGRA do bloco desenhado pelo servidor; no PNG vira RGBA.
const BLOCK: [u8; 4] = [0x10, 0x80, 0xE0, 0xFF];

/// Servidor de teste em subprocesso (ver `everydesk_rdp::testing`); vive enquanto o valor existir.
fn spawn_server() -> TestServer {
    spawn_test_server(&TestServerOptions {
        size: Some((256, 160)),
        block: Some((0, 0, 64)),
        color: Some(BLOCK),
        interval_ms: Some(50),
        user: Some(USER.to_owned()),
        password: Some(PASSWORD.to_owned()),
        ..TestServerOptions::default()
    })
}

fn cli(config: &Path, args: &[&str], stdin: Option<&str>) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_everydesk-cli"))
        .arg("--config-dir")
        .arg(config)
        .args(args)
        .env_remove("EVERYDESK_LOG")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("executar everydesk-cli");
    let mut input = child.stdin.take().expect("stdin");
    if let Some(text) = stdin {
        input.write_all(text.as_bytes()).expect("escrever stdin");
    }
    drop(input);
    child.wait_with_output().expect("saída do everydesk-cli")
}

fn text(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

/// Sem motor real no build (features `freerdp`/`ironrdp` desligadas), só os testes que não
/// conectam rodam.
fn skip_without_engine() -> bool {
    if !real_engine_available() {
        eprintln!("ignorado: build sem motor RDP (habilite a feature `freerdp` ou `ironrdp`)");
    }
    !real_engine_available()
}

#[test]
fn add_pin_connect_and_capture_png() {
    if skip_without_engine() {
        return;
    }
    let server = spawn_server();
    let (port, fingerprint) = (server.addr.port(), server.fingerprint.clone());
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("cfg");
    let port = port.to_string();

    let added = cli(
        &config,
        &[
            "profile",
            "add",
            "lab",
            "127.0.0.1",
            "--port",
            &port,
            "--user",
            USER,
        ],
        None,
    );
    assert!(added.status.success(), "{}", text(&added));

    // Sem fixação e sem terminal, o certificado autoassinado é recusado com a impressão para conferência.
    let refused = cli(
        &config,
        &[
            "--no-vault",
            "connect",
            "lab",
            "--password-stdin",
            "--frames",
            "1",
        ],
        Some(&format!("{PASSWORD}\n")),
    );
    assert_eq!(refused.status.code(), Some(1), "{}", text(&refused));
    let refused_text = text(&refused);
    assert!(refused_text.contains("ED-CERT-002"), "{refused_text}");
    assert!(refused_text.contains("cert pin"), "{refused_text}");

    let pinned = cli(&config, &["cert", "pin", "lab", &fingerprint], None);
    assert!(pinned.status.success(), "{}", text(&pinned));

    let png_path = dir.path().join("tela.png");
    let connected = cli(
        &config,
        &[
            "--no-vault",
            "connect",
            "lab",
            "--password-stdin",
            "--screenshot",
            png_path.to_str().unwrap(),
            "--frames",
            "2",
            "--json",
            "--timeout",
            "30",
        ],
        Some(&format!("{PASSWORD}\n")),
    );
    let output = text(&connected);
    assert!(connected.status.success(), "{output}");
    assert!(!output.contains(PASSWORD), "senha vazou na saída");
    assert!(!output.contains(USER), "conta vazou na saída");
    assert!(output.contains("\"type\":\"connected\""), "{output}");
    assert!(
        output.contains("\"stage\":\"nla\",\"status\":{\"kind\":\"succeeded\"}"),
        "{output}"
    );

    let decoder = png::Decoder::new(std::io::Cursor::new(std::fs::read(&png_path).unwrap()));
    let mut reader = decoder.read_info().unwrap();
    let mut pixels = vec![0; reader.output_buffer_size().unwrap()];
    let info = reader.next_frame(&mut pixels).unwrap();
    assert_eq!((info.width, info.height), (256, 160));
    let offset = (10 * 256 + 10) * 4;
    let rgba = &pixels[offset..offset + 4];
    let expected = [BLOCK[2], BLOCK[1], BLOCK[0], BLOCK[3]];
    for (got, want) in rgba.iter().zip(expected) {
        assert!(
            got.abs_diff(want) <= 2,
            "pixel {rgba:?} longe de {expected:?}"
        );
    }

    let profile_json = cli(&config, &["profile", "show", "lab"], None);
    let profile_text = text(&profile_json);
    assert!(profile_text.contains(&fingerprint), "{profile_text}");
    assert!(!profile_text.contains(PASSWORD));
}

#[test]
fn wrong_password_exits_with_auth_code() {
    if skip_without_engine() {
        return;
    }
    let server = spawn_server();
    let (port, fingerprint) = (server.addr.port(), server.fingerprint.clone());
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("cfg");
    let port = port.to_string();
    let added = cli(
        &config,
        &[
            "profile",
            "add",
            "lab",
            "127.0.0.1",
            "--port",
            &port,
            "--user",
            USER,
        ],
        None,
    );
    assert!(added.status.success(), "{}", text(&added));
    assert!(
        cli(&config, &["cert", "pin", "lab", &fingerprint], None)
            .status
            .success()
    );
    let failed = cli(
        &config,
        &[
            "--no-vault",
            "connect",
            "lab",
            "--password-stdin",
            "--frames",
            "1",
        ],
        Some("senha-errada\n"),
    );
    assert_eq!(failed.status.code(), Some(1), "{}", text(&failed));
    assert!(text(&failed).contains("ED-AUTH-001"), "{}", text(&failed));
}

#[test]
fn corporate_policy_refuses_manual_pin() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("cfg");
    assert!(
        cli(&config, &["profile", "add", "lab", "host.example"], None)
            .status
            .success()
    );
    assert!(
        cli(&config, &["settings", "set", "--policy", "corporate"], None)
            .status
            .success()
    );
    let refused = cli(&config, &["cert", "pin", "lab", &"ab".repeat(32)], None);
    assert_eq!(refused.status.code(), Some(2));
    assert!(text(&refused).contains("ED-CLI-003"));
}

#[test]
fn replacing_a_different_pin_requires_explicit_flag() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("cfg");
    assert!(
        cli(&config, &["profile", "add", "lab", "host.example"], None)
            .status
            .success()
    );
    let first = "ab".repeat(32);
    let second = "cd".repeat(32);
    assert!(
        cli(&config, &["cert", "pin", "lab", &first], None)
            .status
            .success()
    );
    // Repetir a mesma impressão não é troca.
    assert!(
        cli(&config, &["cert", "pin", "lab", &first], None)
            .status
            .success()
    );
    let refused = cli(&config, &["cert", "pin", "lab", &second], None);
    assert_eq!(refused.status.code(), Some(2), "{}", text(&refused));
    assert!(text(&refused).contains("ED-CERT-001"), "{}", text(&refused));
    assert!(text(&refused).contains("--replace"), "{}", text(&refused));
    let replaced = cli(&config, &["cert", "pin", "lab", &second, "--replace"], None);
    assert!(replaced.status.success(), "{}", text(&replaced));
    let back = cli(&config, &["cert", "pin", "lab", &first], None);
    assert_eq!(
        back.status.code(),
        Some(2),
        "a troca efetiva gravou a nova impressão"
    );
}
