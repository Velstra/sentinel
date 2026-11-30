//! A secret a `generate` setter mints is shown once — in the response of the
//! commit that made it — and never written to the API process's own output,
//! which on the appliance is the journal (audit 2026-11-27, P0-5b follow-up).
//! Runs the real binary as the management API, off-box (`--no-apply`).
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const TOKEN: &str = "generated-secret-test-token";
const PEER: &str = "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=";

struct Api {
    dir: PathBuf,
    child: Child,
    port: u16,
}

impl Api {
    fn start() -> Self {
        let mut nonce = [0u8; 16];
        getrandom::getrandom(&mut nonce).unwrap();
        let dir = std::env::temp_dir().join(format!(
            "sentinel-generated-secret-{}-{:032x}",
            std::process::id(),
            u128::from_ne_bytes(nonce)
        ));
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(dir.join("config.toml"), "[system]\nhostname = \"gen\"\n").unwrap();
        fs::write(dir.join("token"), format!("{TOKEN}\n")).unwrap();
        fs::set_permissions(dir.join("token"), fs::Permissions::from_mode(0o600)).unwrap();
        let mut seed = Command::new(env!("CARGO_BIN_EXE_sentinel"))
            .args(["configure", "--no-apply", "--config"])
            .arg(dir.join("config.toml"))
            .env("SENTINEL_CONFIG", dir.join("config.toml"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        seed.stdin
            .take()
            .unwrap()
            .write_all(
                b"set interface wg0 type wireguard\n\
                  set vpn wireguard wg0 listen-port 51820\n\
                  set vpn wireguard wg0 private-key AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n\
                  set services web enable true\n\
                  set services web tls false\n\
                  commit\nsave\nexit\n",
            )
            .unwrap();
        let seeded = seed.wait_with_output().unwrap();
        let said = String::from_utf8_lossy(&seeded.stderr);
        assert!(said.contains("commit ok"), "the seed was refused: {said}");

        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let child = Command::new(env!("CARGO_BIN_EXE_sentinel"))
            .current_dir(&dir)
            .args(["api", "--listen", &format!("127.0.0.1:{port}")])
            .args([
                "--config",
                "config.toml",
                "--token-file",
                "token",
                "--no-apply",
            ])
            .stdin(Stdio::null())
            .stdout(fs::File::create(dir.join("api.out")).unwrap())
            .stderr(fs::File::create(dir.join("api.err")).unwrap())
            .spawn()
            .unwrap();
        let api = Self { dir, child, port };
        let deadline = Instant::now() + Duration::from_secs(20);
        while TcpStream::connect(("127.0.0.1", port)).is_err() {
            assert!(
                Instant::now() < deadline,
                "the API never listened: {}",
                api.log()
            );
            std::thread::sleep(Duration::from_millis(100));
        }
        api
    }

    /// `POST /api/v1/configure` with `script`, as the machine credential.
    fn configure(&self, script: &str) -> serde_json::Value {
        let mut stream = TcpStream::connect(("127.0.0.1", self.port)).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(30)))
            .unwrap();
        write!(
            stream,
            "POST /api/v1/configure HTTP/1.1\r\nHost: 127.0.0.1\r\n\
             Authorization: Bearer {TOKEN}\r\nContent-Type: text/plain\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n{script}",
            script.len()
        )
        .unwrap();
        let mut answer = String::new();
        stream.read_to_string(&mut answer).unwrap();
        let (head, body) = answer.split_once("\r\n\r\n").expect("an HTTP answer");
        assert!(head.starts_with("HTTP/1.1 200"), "{answer}\n{}", self.log());
        serde_json::from_str(body).unwrap_or_else(|e| panic!("{e}: {body}"))
    }

    /// Everything the API process wrote to stdout and stderr.
    fn log(&self) -> String {
        let out = fs::read_to_string(self.dir.join("api.out")).unwrap_or_default();
        let err = fs::read_to_string(self.dir.join("api.err")).unwrap_or_default();
        format!("{out}{err}")
    }
}

impl Drop for Api {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn a_generated_key_is_answered_once_and_never_written_to_the_api_log() {
    let api = Api::start();
    let answer = api.configure(&format!(
        "set vpn wireguard wg0 peer {PEER} allowed-ips 10.8.0.3/32\n\
         set vpn wireguard wg0 peer {PEER} preshared-key generate\n\
         commit\n"
    ));
    let saved = fs::read_to_string(api.dir.join("config.toml")).unwrap();
    let psk = saved
        .lines()
        .find_map(|l| l.trim().strip_prefix("preshared-key = \""))
        .and_then(|rest| rest.strip_suffix('"'))
        .unwrap_or_else(|| panic!("no generated key was saved:\n{saved}"))
        .to_string();
    // Let a late write reach the log before it is read.
    std::thread::sleep(Duration::from_millis(300));
    let log = api.log();
    assert!(
        !log.is_empty(),
        "the API logged nothing at all; the check would prove nothing"
    );
    assert!(
        !log.contains(&psk),
        "the generated key reached the API's output:\n{log}"
    );

    let generated = answer["generated"].to_string();
    assert_eq!(generated.matches(&psk).count(), 1, "{answer}");

    let again = api.configure("set system hostname gen2\ncommit\n");
    assert!(!again.to_string().contains(&psk), "answered twice: {again}");
}
