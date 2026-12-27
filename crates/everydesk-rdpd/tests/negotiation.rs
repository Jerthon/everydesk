//! Negociação de segurança do servidor próprio, vista como o mstsc a vê: só NLA é aceito, e quem
//! pede só TLS ou RDP Security recebe falha de negociação antes de qualquer TLS (sem rebaixamento).

use std::fs;
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::TcpStream;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

const SSL: u32 = 0x1;
const HYBRID: u32 = 0x2;
const HYBRID_EX: u32 = 0x8;
const HYBRID_REQUIRED_BY_SERVER: u32 = 0x5;

struct Server {
    child: Child,
    port: u16,
    _dir: tempfile::TempDir,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn private_file(path: &Path, content: &str) {
    fs::write(path, content).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

fn spawn() -> Server {
    let dir = tempfile::tempdir().unwrap();
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec!["localhost".to_owned()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let cert_path = dir.path().join("rdpd.crt");
    let key_path = dir.path().join("rdpd.key");
    let hash_path = dir.path().join("hash");
    fs::write(&cert_path, cert.pem()).unwrap();
    private_file(&key_path, &key.serialize_pem());
    private_file(&hash_path, "90eb12753d51c7c3ee2fe10fe224592f\n");
    let mut child = Command::new(env!("CARGO_BIN_EXE_everydesk-rdpd"))
        .args([
            "--listen",
            "127.0.0.1:0",
            "--user",
            "laboratorio",
            "--test-mode",
            "--display",
            "pattern",
        ])
        .arg("--cert")
        .arg(&cert_path)
        .arg("--key")
        .arg(&key_path)
        .arg("--nt-hash-file")
        .arg(&hash_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let ready = lines.next().unwrap().unwrap();
    let port = ready
        .split_whitespace()
        .find_map(|f| f.strip_prefix("port="))
        .and_then(|p| p.parse().ok())
        .unwrap_or_else(|| panic!("linha READY inesperada: {ready}"));
    Server {
        child,
        port,
        _dir: dir,
    }
}

/// Envia o X.224 Connection Request com `RDP_NEG_REQ` e devolve (tipo, valor) do `RDP_NEG_RSP`
/// (tipo 2, protocolo escolhido) ou do `RDP_NEG_FAILURE` (tipo 3, código).
fn negotiate(port: u16, requested: u32) -> (u8, u32) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut neg = vec![0x01, 0x00, 0x08, 0x00];
    neg.extend_from_slice(&requested.to_le_bytes());
    let mut x224 = vec![u8::try_from(neg.len() + 6).unwrap(), 0xE0, 0, 0, 0, 0, 0];
    x224.extend_from_slice(&neg);
    let total = u16::try_from(x224.len() + 4).unwrap();
    let mut packet = vec![3, 0];
    packet.extend_from_slice(&total.to_be_bytes());
    packet.extend_from_slice(&x224);
    stream.write_all(&packet).unwrap();
    let mut response = [0u8; 19];
    stream.read_exact(&mut response).unwrap();
    let value = u32::from_le_bytes(response[15..19].try_into().unwrap());
    (response[11], value)
}

#[test]
fn only_nla_is_negotiated() {
    let server = spawn();
    assert_eq!(
        negotiate(server.port, SSL | HYBRID | HYBRID_EX),
        (2, HYBRID_EX)
    );
    assert_eq!(negotiate(server.port, SSL | HYBRID), (2, HYBRID));
    assert_eq!(
        negotiate(server.port, SSL),
        (3, HYBRID_REQUIRED_BY_SERVER),
        "pedido só de TLS precisa ser recusado"
    );
    assert_eq!(
        negotiate(server.port, 0),
        (3, HYBRID_REQUIRED_BY_SERVER),
        "RDP Security precisa ser recusado"
    );
}
