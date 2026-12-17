use super::*;
use std::{
    convert::Infallible,
    sync::{Arc, Mutex},
    task::{Context as TaskContext, Poll},
};
use tonic::codegen::{Body, BoxFuture, StdError, http};
use velstra_proto::Ack;

const BASE: &str = r#"
[system]
hostname = "fw"

[[interface]]
name = "eth1"
zone = "wan"
address = "192.0.2.1/24"

[protocols.bgp]
local-as = 65001

[[protocols.bgp.neighbor]]
address = "192.0.2.2"
remote-as = 65001
evpn = true

[evpn]
vtep-ip = "192.0.2.1"
underlay-interface = "eth1"
"#;

const FABRIC: &str = r#"
[fabric]
controller = ["https://192.0.2.10:50052", "https://controller-b.example:50052"]
host-id = "edge-a"
ca-certificate = "/var/lib/sentinel/fabric/ca.pem"
client-certificate = "/var/lib/sentinel/fabric/client.pem"
client-key = "/var/lib/sentinel/fabric/client.key"
"#;

fn appliance(extra: &str) -> Appliance {
    Appliance::from_toml(&format!("{BASE}{FABRIC}{extra}")).expect("the fixture parses")
}

fn with(edit: impl FnOnce(&mut Fabric)) -> Appliance {
    let mut a = appliance("");
    edit(a.fabric.as_mut().unwrap());
    a
}

#[test]
fn a_complete_section_validates_and_is_part_of_the_appliance_check() {
    let a = appliance("");
    validate(&a).expect("valid");
    a.validate().expect("the appliance accepts it");
    // Absent means nothing to check, and nothing is contacted.
    let mut standalone = a.clone();
    standalone.fabric = None;
    validate(&standalone).unwrap();
    assert_eq!(intent(&standalone), None);
}

#[test]
fn registration_needs_an_evpn_vtep_and_refuses_srv6() {
    let mut a = appliance("");
    a.evpn = Default::default();
    let error = format!("{:#}", validate(&a).unwrap_err());
    assert!(error.contains("evpn"), "{error}");
    let mut a = appliance("");
    a.evpn.srv6_locator = Some("2001:db8:a::/48".into());
    a.evpn.srv6_source = Some("2001:db8:a::1".into());
    a.evpn.srv6_peers = vec!["2001:db8:a::2".into()];
    let error = format!("{:#}", validate(&a).unwrap_err());
    assert!(error.contains("SRv6"), "{error}");
}

#[test]
fn only_plain_https_endpoints_are_accepted() {
    for good in [
        "https://192.0.2.10:50052",
        "https://controller.example:50052",
        "https://[2001:db8::1]:50052",
        "https://controller.example",
        "https://controller.example:50052/",
    ] {
        validate(&with(|f| f.controller = vec![good.into()]))
            .unwrap_or_else(|e| panic!("{good}: {e:#}"));
    }
    for bad in [
        "http://192.0.2.10:50052",
        "192.0.2.10:50052",
        "https://user@192.0.2.10:50052",
        "https://192.0.2.10:0",
        "https://192.0.2.10:50052/api",
        "https://192.0.2.10:50052?x=1",
        "https://192.0.2.10:50052#frag",
        "https://",
        "",
    ] {
        assert!(
            validate(&with(|f| f.controller = vec![bad.into()])).is_err(),
            "{bad:?} was accepted"
        );
    }
    assert!(validate(&with(|f| f.controller.clear())).is_err());
    assert!(
        validate(&with(|f| f.controller = (0..9)
            .map(|i| format!("https://192.0.2.{i}:50052"))
            .collect()))
        .is_err()
    );
    assert!(
        validate(&with(|f| f.controller = vec![
            "https://192.0.2.10:50052".into(),
            "https://192.0.2.10:50052".into()
        ]))
        .is_err()
    );
    assert!(
        validate(&with(|f| f.controller = vec![
            "https://controller.example:50052".into(),
            "HTTPS://Controller.Example:50052".into()
        ]))
        .is_err(),
        "the same controller in another case is still the same controller"
    );
}

#[test]
fn identity_paths_names_and_intervals_are_checked() {
    for bad in ["", "a b", "a/b", "edge\n", &"x".repeat(129)] {
        assert!(
            validate(&with(|f| f.host_id = bad.into())).is_err(),
            "host-id {bad:?}"
        );
    }
    validate(&with(|f| f.host_id = "edge-a.dc1_2".into())).unwrap();
    assert!(validate(&with(|f| f.client_key = "client.key".into())).is_err());
    assert!(validate(&with(|f| f.ca_certificate = String::new())).is_err());
    assert!(validate(&with(|f| f.client_certificate = "/x\n/y".into())).is_err());
    validate(&with(|f| f.server_name = Some("controller.example".into()))).unwrap();
    assert!(validate(&with(|f| f.server_name = Some("not a name".into()))).is_err());
    validate(&with(|f| f.reassert_interval = Some(10))).unwrap();
    validate(&with(|f| f.reassert_interval = Some(86_400))).unwrap();
    assert!(validate(&with(|f| f.reassert_interval = Some(9))).is_err());
    assert!(validate(&with(|f| f.reassert_interval = Some(86_401))).is_err());
}

const VRRP: &str = r#"
[[protocols.vrrp]]
name = "edge"
interface = "eth1"
vrid = 10
virtual-address = ["192.0.2.254"]

[[protocols.vrrp]]
name = "edge6"
interface = "eth1"
vrid = 11
virtual-address = ["2001:db8::fe"]
"#;

#[test]
fn a_shared_vtep_is_refused_at_commit_and_quarantined_at_boot() {
    // A VRRP address moves between members while each member registers its
    // own host id: the controller would hold two hosts on one VTEP and borrow
    // either member's MAC, whichever is active.
    let per_member = appliance(VRRP);
    validate(&per_member).expect("a VTEP of the member's own is fine beside VRRP");

    let mut shared = per_member.clone();
    shared.evpn.vtep_ip = Some("192.0.2.254".into());
    let error = format!("{:#}", validate(&shared).unwrap_err());
    assert!(
        error.contains("192.0.2.254") && error.contains("edge"),
        "{error}"
    );
    assert!(error.contains("per-member VTEP"), "{error}");
    assert!(error.contains("operations/fabric.md"), "{error}");
    assert!(shared.validate().is_err(), "commit must refuse it");

    // The same address in another spelling is the same address.
    let mut spelled = per_member.clone();
    spelled.evpn.vtep_ip = Some("2001:DB8:0::FE".into());
    let error = format!("{:#}", validate(&spelled).unwrap_err());
    assert!(error.contains("edge6"), "{error}");

    // At boot the section is switched off, the rest of the box comes up.
    let printed = crate::fieldcheck::quarantine(&mut shared);
    assert_eq!(printed.len(), 1, "{printed:?}");
    assert!(printed[0].contains("does not register"), "{printed:?}");
    assert_eq!(shared.fabric, None);
    assert_eq!(shared.protocols.vrrp.len(), 2);
    assert!(shared.validate().is_ok());
}

#[test]
fn a_broken_section_is_quarantined_at_boot_and_refused_at_commit() {
    let mut a = with(|f| f.controller = vec!["http://192.0.2.10:50052".into()]);
    assert!(a.validate().is_err(), "commit must refuse it");
    let printed = crate::fieldcheck::quarantine(&mut a);
    assert_eq!(printed.len(), 1, "{printed:?}");
    assert!(printed[0].contains("does not register"), "{printed:?}");
    assert_eq!(a.fabric, None);
    a.validate()
        .expect("the rest of the configuration comes up");
}

#[test]
fn what_is_registered_comes_from_evpn() {
    let a = appliance("");
    let i = intent(&a).unwrap();
    let spec = i.host.spec(&i.fabric.host_id, "52:54:00:12:34:56");
    assert_eq!(spec.id, "edge-a");
    assert_eq!(spec.vtep, "192.0.2.1");
    assert_eq!(spec.underlay_iface, "eth1");
    assert_eq!(spec.underlay_mac, "52:54:00:12:34:56");
    assert_eq!(spec.encap, Encap::Vxlan as i32, "unset means VXLAN");
    assert_eq!((spec.udp_port, spec.underlay_mtu), (0, 0));
    assert!(spec.srv6_locator.is_empty());

    let mut a = appliance("");
    a.evpn.encapsulation = Some("geneve".into());
    a.evpn.udp_port = Some(6082);
    a.evpn.mtu = Some(9000);
    let i = intent(&a).unwrap();
    let spec = i.host.spec("edge-a", "52:54:00:12:34:56");
    assert_eq!(spec.encap, Encap::Geneve as i32);
    assert_eq!((spec.udp_port, spec.underlay_mtu), (6082, 9000));
}

#[test]
fn the_intent_round_trips_through_its_runtime_file() {
    let i = intent(&appliance("")).unwrap();
    let text = serde_json::to_string(&i).unwrap();
    assert_eq!(serde_json::from_str::<Intent>(&text).unwrap(), i);
    // Paths and names only: nothing in it is a secret.
    assert!(!text.contains("BEGIN"), "{text}");
}

#[test]
fn retries_back_off_to_five_minutes_with_bounded_jitter() {
    let plain: Vec<u64> = (1..=9).map(|n| retry_delay(n, 0.5)).collect();
    assert_eq!(plain, [5, 10, 20, 40, 80, 160, 300, 300, 300]);
    for n in 1..=20 {
        let base = retry_delay(n, 0.5) as f64;
        let low = retry_delay(n, 0.0) as f64;
        let high = retry_delay(n, 0.999_999) as f64;
        assert!(
            low >= (base * 0.8).floor() && high <= (base * 1.2).ceil(),
            "{n}"
        );
        assert!(low >= 1.0);
    }
    assert_eq!(retry_delay(u32::MAX, 0.5), 300);
}

#[test]
fn the_schedule_reasserts_backs_off_and_resends_a_changed_spec_at_once() {
    let template = intent(&appliance("")).unwrap().host;
    let spec = template.spec("edge-a", "52:54:00:00:00:01");
    let mut s = Schedule::default();
    assert!(s.due(1000, Some(&spec)), "the first attempt is immediate");

    let next = s.record(
        1000,
        Some(spec.clone()),
        &Outcome::Registered("e".into()),
        600,
        0.5,
    );
    assert_eq!(next, 1600);
    assert!(!s.due(1599, Some(&spec)));
    assert!(s.due(1600, Some(&spec)), "re-asserted at the interval");
    let moved = template.spec("edge-a", "52:54:00:00:00:02");
    assert!(s.due(1001, Some(&moved)), "a new MAC is registered at once");

    assert_eq!(
        s.record(
            1600,
            Some(spec.clone()),
            &Outcome::Transient("x".into()),
            600,
            0.5
        ),
        1605
    );
    assert_eq!(
        s.record(
            1605,
            Some(spec.clone()),
            &Outcome::Transient("x".into()),
            600,
            0.5
        ),
        1615
    );
    assert_eq!(s.failures(), 2);
    assert!(
        !s.due(1610, Some(&spec)),
        "unchanged spec waits out the backoff"
    );
    assert_eq!(
        s.record(
            1615,
            Some(spec.clone()),
            &Outcome::Refused("no".into()),
            600,
            0.5
        ),
        1915
    );
    assert_eq!(s.failures(), 3);
    s.record(
        1915,
        Some(spec.clone()),
        &Outcome::Registered("e".into()),
        600,
        0.5,
    );
    assert_eq!(s.failures(), 0, "success clears the failure count");
    // No spec (the link has no MAC yet) is only due by time.
    assert!(!s.due(1916, None));
}

#[test]
fn only_a_refusal_of_the_registration_itself_is_a_refusal() {
    for code in [
        tonic::Code::InvalidArgument,
        tonic::Code::PermissionDenied,
        tonic::Code::Unauthenticated,
    ] {
        assert!(is_refusal(&tonic::Status::new(code, "")), "{code:?}");
    }
    for code in [
        tonic::Code::FailedPrecondition, // a Raft follower: ask the next one
        tonic::Code::Unavailable,
        tonic::Code::Internal,
        tonic::Code::DeadlineExceeded,
        tonic::Code::Unimplemented,
    ] {
        assert!(!is_refusal(&tonic::Status::new(code, "")), "{code:?}");
    }
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "sentinel-fabric-{name}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn the_underlay_mac_is_read_from_the_link() {
    let sys = scratch("sysfs");
    for (name, text) in [
        ("eth1", "52:54:00:AB:CD:EF\n"),
        ("lo", "00:00:00:00:00:00\n"),
        ("tun0", "\n"),
    ] {
        std::fs::create_dir_all(sys.join(name)).unwrap();
        std::fs::write(sys.join(name).join("address"), text).unwrap();
    }
    assert_eq!(underlay_mac(&sys, "eth1").unwrap(), "52:54:00:ab:cd:ef");
    assert!(underlay_mac(&sys, "lo").is_err());
    assert!(underlay_mac(&sys, "tun0").is_err());
    assert!(underlay_mac(&sys, "eth9").is_err());
    for escape in ["", "..", ".", "../eth1", "a/b"] {
        assert!(underlay_mac(&sys, escape).is_err(), "{escape:?}");
    }
    std::fs::remove_dir_all(sys).unwrap();
}

#[test]
fn a_client_key_others_can_read_is_refused_without_echoing_it() {
    use std::os::unix::fs::PermissionsExt;
    let dir = scratch("creds");
    let key = dir.join("client.key");
    std::fs::write(&key, "-----BEGIN PRIVATE KEY-----\nzq-secret-material\n").unwrap();
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();
    let error = format!(
        "{:#}",
        read_credential("client-key", &key, true).unwrap_err()
    );
    assert!(error.contains("0600"), "{error}");
    assert!(!error.contains("zq-secret"), "{error}");
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(read_credential("client-key", &key, true).is_ok());
    // A certificate is public, but still has to be a bounded regular file.
    assert!(read_credential("ca-certificate", &dir, false).is_err());
    let missing = format!(
        "{:#}",
        read_credential("ca-certificate", &dir.join("nope.pem"), false).unwrap_err()
    );
    assert!(missing.contains("ca-certificate"), "{missing}");
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_commit_warns_about_identity_files_the_service_could_not_use() {
    use std::os::unix::fs::PermissionsExt;
    // Missing files are a warning, not a refusal: the files may be
    // provisioned after the commit, and a boot must not depend on them.
    let missing = appliance("");
    assert!(missing.validate().is_ok());
    let warnings = missing.warnings();
    for field in ["ca-certificate", "client-certificate", "client-key"] {
        assert!(
            warnings
                .iter()
                .any(|w| w.starts_with(&format!("fabric {field} /var/lib/sentinel/fabric/"))),
            "{field}: {warnings:?}"
        );
    }

    let dir = scratch("warn");
    for (name, mode) in [
        ("ca.pem", 0o644),
        ("client.pem", 0o644),
        ("client.key", 0o644),
    ] {
        std::fs::write(dir.join(name), "-----BEGIN zq-secret-material\n").unwrap();
        std::fs::set_permissions(dir.join(name), std::fs::Permissions::from_mode(mode)).unwrap();
    }
    let present = with(|f| {
        f.ca_certificate = dir.join("ca.pem").display().to_string();
        f.client_certificate = dir.join("client.pem").display().to_string();
        f.client_key = dir.join("client.key").display().to_string();
    });
    let warnings = credential_warnings(&present);
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(
        warnings[0].contains("client-key") && warnings[0].contains("0600"),
        "{warnings:?}"
    );
    assert!(!warnings[0].contains("zq-secret"), "{warnings:?}");
    std::fs::set_permissions(
        dir.join("client.key"),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    assert_eq!(credential_warnings(&present), Vec::<String>::new());
    assert_eq!(
        credential_warnings(&Appliance::from_toml(BASE).unwrap()),
        Vec::<String>::new()
    );
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn show_says_what_is_registered_and_what_went_wrong() {
    assert_eq!(
        render(None, None, 0),
        "(no fabric registration configured)\n"
    );
    let i = intent(&appliance("")).unwrap();
    let starting = render(Some(&i), None, 100);
    assert!(starting.contains("host-id:      edge-a"), "{starting}");
    assert!(starting.contains("starting"), "{starting}");

    let registered = Status::after(
        &Status::default(),
        &i,
        "52:54:00:00:00:01",
        &Outcome::Registered("https://192.0.2.10:50052".into()),
        1000,
        0,
        1600,
    );
    let text = render(Some(&i), Some(&registered), 1030);
    for want in [
        "state:        registered",
        "vtep 192.0.2.1, underlay eth1 (52:54:00:00:00:01), vxlan",
        "accepted by:  https://192.0.2.10:50052",
        "(30 s ago)",
        "next attempt: in 570 s",
    ] {
        assert!(text.contains(want), "{want:?} missing from:\n{text}");
    }
    assert!(!text.contains("last error"), "{text}");

    let failed = Status::after(
        &registered,
        &i,
        "52:54:00:00:00:01",
        &Outcome::Refused("https://192.0.2.10:50052: denied\n(PermissionDenied)".into()),
        1700,
        1,
        2000,
    );
    assert_eq!(
        failed.last_success,
        Some(1000),
        "a failure keeps the last success"
    );
    let text = render(Some(&i), Some(&failed), 1700);
    assert!(text.contains("state:        refused"), "{text}");
    assert!(
        text.contains("last error:   https://192.0.2.10:50052: denied (PermissionDenied)"),
        "{text}"
    );
    assert!(text.contains("failures:     1 in a row"), "{text}");

    // A status left by another identity is not this one's.
    let mut other = registered.clone();
    other.host_id = "edge-b".into();
    assert!(render(Some(&i), Some(&other), 1030).contains("starting"));
}

/// How the stand-in answers a spec: `None` accepts it, `Some` is the error.
type Answer = Arc<dyn Fn(&HostSpec) -> Option<tonic::Status> + Send + Sync>;

/// A controller stand-in that serves only `AddHost`, answering with whatever
/// `answer` says and remembering every spec it was sent.
#[derive(Clone)]
struct Mock {
    answer: Answer,
    seen: Arc<Mutex<Vec<HostSpec>>>,
}

struct AddHostCall(Mock);
impl tonic::server::UnaryService<HostSpec> for AddHostCall {
    type Response = Ack;
    type Future = BoxFuture<tonic::Response<Ack>, tonic::Status>;
    fn call(&mut self, request: tonic::Request<HostSpec>) -> Self::Future {
        let mock = self.0.clone();
        Box::pin(async move {
            let spec = request.into_inner();
            mock.seen.lock().unwrap().push(spec.clone());
            match (mock.answer)(&spec) {
                None => Ok(tonic::Response::new(Ack { ok: true })),
                Some(status) => Err(status),
            }
        })
    }
}

impl<B> tonic::codegen::Service<http::Request<B>> for Mock
where
    B: Body + Send + 'static,
    B::Error: Into<StdError> + Send + 'static,
{
    type Response = http::Response<tonic::body::BoxBody>;
    type Error = Infallible;
    type Future = BoxFuture<Self::Response, Self::Error>;
    fn poll_ready(&mut self, _: &mut TaskContext<'_>) -> Poll<std::result::Result<(), Infallible>> {
        Poll::Ready(Ok(()))
    }
    fn call(&mut self, request: http::Request<B>) -> Self::Future {
        let mock = self.clone();
        Box::pin(async move {
            if request.uri().path() == "/velstra.v1.VelstraOrchestrator/AddHost" {
                let mut grpc = tonic::server::Grpc::new(tonic::codec::ProstCodec::default());
                Ok(grpc.unary(AddHostCall(mock), request).await)
            } else {
                Ok(tonic::Status::unimplemented("mock").into_http())
            }
        })
    }
}

impl tonic::server::NamedService for Mock {
    const NAME: &'static str = "velstra.v1.VelstraOrchestrator";
}

/// Serve `answer` on a loopback port; returns the endpoint and what it saw.
async fn controller(
    answer: impl Fn(&HostSpec) -> Option<tonic::Status> + Send + Sync + 'static,
) -> (String, Arc<Mutex<Vec<HostSpec>>>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let mock = Mock {
        answer: Arc::new(answer),
        seen: Arc::default(),
    };
    let seen = mock.seen.clone();
    tokio::spawn(
        tonic::transport::Server::builder()
            .add_service(mock)
            .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener)),
    );
    (endpoint, seen)
}

/// A port nothing listens on.
fn dead_endpoint() -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    drop(listener);
    format!("http://{address}")
}

fn sample_spec() -> HostSpec {
    intent(&appliance(""))
        .unwrap()
        .host
        .spec("edge-a", "52:54:00:00:00:01")
}

#[tokio::test]
async fn a_controller_that_accepts_receives_the_spec() {
    let (endpoint, seen) = controller(|_| None).await;
    let spec = sample_spec();
    assert_eq!(
        register(std::slice::from_ref(&endpoint), None, &spec).await,
        Outcome::Registered(endpoint)
    );
    assert_eq!(*seen.lock().unwrap(), [spec]);
}

#[tokio::test]
async fn a_follower_or_a_dead_endpoint_hands_over_to_the_next() {
    let (follower, follower_seen) = controller(|_| {
        Some(tonic::Status::failed_precondition(
            "not the leader; current leader is node Some(2) — send writes there",
        ))
    })
    .await;
    let (leader, leader_seen) = controller(|_| None).await;
    let endpoints = [dead_endpoint(), follower, leader.clone()];
    assert_eq!(
        register(&endpoints, None, &sample_spec()).await,
        Outcome::Registered(leader)
    );
    assert_eq!(follower_seen.lock().unwrap().len(), 1);
    assert_eq!(leader_seen.lock().unwrap().len(), 1);

    // Nobody accepting is transient, and the message says why.
    let (follower, _) =
        controller(|_| Some(tonic::Status::failed_precondition("not the leader"))).await;
    match register(&[dead_endpoint(), follower], None, &sample_spec()).await {
        Outcome::Transient(message) => assert!(message.contains("not the leader"), "{message}"),
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn a_refusal_is_reported_as_one_even_if_another_endpoint_is_down() {
    let (denying, _) = controller(|spec| {
        Some(tonic::Status::permission_denied(format!(
            "not authorized to add/update host {:?}",
            spec.id
        )))
    })
    .await;
    match register(&[denying, dead_endpoint()], None, &sample_spec()).await {
        Outcome::Refused(message) => {
            assert!(message.contains("not authorized"), "{message}");
            assert!(message.contains("PermissionDenied"), "{message}");
        }
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn a_controller_that_never_answers_cannot_hold_the_service() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    // Accepts the connection and never speaks HTTP/2.
    let stall = tokio::spawn(async move {
        let (_connection, _) = listener.accept().await.unwrap();
        tokio::time::sleep(Duration::from_secs(60)).await;
    });
    let started = std::time::Instant::now();
    let outcome = tokio::time::timeout(
        Duration::from_secs(20),
        register(&[endpoint], None, &sample_spec()),
    )
    .await
    .expect("the attempt exceeded its own deadline");
    assert!(matches!(outcome, Outcome::Transient(_)), "{outcome:?}");
    assert!(started.elapsed() <= CALL_TIMEOUT + Duration::from_secs(2));
    stall.abort();
}

#[tokio::test]
async fn the_next_attempt_is_timed_from_when_the_last_one_ended() {
    // An attempt that took 12 s (endpoints that never answer) must not eat
    // the 5 s backoff that follows it.
    let sys = scratch("tick");
    std::fs::create_dir_all(sys.join("eth1")).unwrap();
    std::fs::write(sys.join("eth1/address"), "52:54:00:ab:cd:ef\n").unwrap();
    let intent = intent(&appliance("")).unwrap();
    let calls = std::sync::atomic::AtomicU64::new(0);
    let clock = || {
        if calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
            1000
        } else {
            1012
        }
    };
    let mut schedule = Schedule::default();
    let (outcome, status) = tick(
        &intent,
        &sys,
        &mut schedule,
        &Status::default(),
        false,
        &clock,
        0.5,
    )
    .await
    .expect("a first attempt is always due");
    assert!(matches!(outcome, Outcome::Transient(_)), "{outcome:?}");
    assert_eq!(status.last_attempt, Some(1000));
    assert_eq!(status.next_attempt, Some(1012 + retry_delay(1, 0.5)));
    // The fixture's credentials do not exist here: the error names the file.
    let error = status.last_error.unwrap();
    assert!(
        error.contains("fabric ca-certificate /var/lib/sentinel/fabric/ca.pem"),
        "{error}"
    );
    std::fs::remove_dir_all(sys).unwrap();
}

#[tokio::test]
async fn nothing_to_register_exits_without_a_status() {
    let dir = scratch("run");
    let status = dir.join("status.json");
    run(&dir.join("absent.json"), &status, false).await.unwrap();
    assert!(!status.exists());
    assert!(run(&dir.join("absent.json"), &status, true).await.is_err());
    assert!(!status.exists());
    std::fs::write(dir.join("broken.json"), "{").unwrap();
    assert!(run(&dir.join("broken.json"), &status, true).await.is_err());
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn the_cli_sets_shows_replays_and_deletes_every_field() {
    let dir = scratch("cli");
    let path = dir.join("appliance.toml");
    let mut a = appliance("");
    {
        let f = a.fabric.as_mut().unwrap();
        f.server_name = Some("controller.example".into());
        f.reassert_interval = Some(120);
    }
    crate::session::persist_appliance(&a, &path, false).unwrap();

    // The flat commands an operator copies to another box bring back the
    // whole section, both controllers included.
    let shown = crate::session::render_appliance(&a);
    assert!(shown.contains("fabric {"), "{shown}");
    let commands = crate::session::flatten_config(&shown);
    assert!(
        commands.iter().any(|c| c
            == "set fabric controller https://192.0.2.10:50052,https://controller-b.example:50052"),
        "{commands:?}"
    );
    let mut session = crate::session::Session::load(&path).unwrap();
    session.delete(&["fabric"]).unwrap();
    assert_eq!(session.commit().unwrap().fabric, None);
    for command in commands.iter().filter(|c| c.starts_with("set fabric ")) {
        let words = crate::repl::split_line(command).unwrap();
        let refs: Vec<_> = words.iter().skip(1).map(String::as_str).collect();
        session.set(&refs).unwrap();
    }
    assert_eq!(session.commit().unwrap().fabric, a.fabric);
    assert!(
        session
            .show_checked("fabric")
            .unwrap()
            .contains("host-id edge-a")
    );

    // One controller out of two, then a single field, then the section.
    session
        .delete(&["fabric", "controller", "https://controller-b.example:50052"])
        .unwrap();
    assert_eq!(
        session.commit().unwrap().fabric.unwrap().controller,
        ["https://192.0.2.10:50052"]
    );
    assert!(
        session
            .delete(&["fabric", "controller", "https://elsewhere.example:50052"])
            .is_err()
    );
    session.delete(&["fabric", "reassert-interval"]).unwrap();
    assert_eq!(
        session.commit().unwrap().fabric.unwrap().reassert_interval,
        None
    );
    assert!(session.set(&["fabric", "nonsense", "x"]).is_err());
    session.delete(&["fabric"]).unwrap();
    assert_eq!(session.commit().unwrap().fabric, None);
    assert!(!session.show_checked("fabric").unwrap().contains("host-id"));
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn an_incomplete_section_is_refused_at_commit_with_the_reason() {
    let dir = scratch("commit");
    let path = dir.join("appliance.toml");
    let mut a = appliance("");
    a.fabric = None;
    crate::session::persist_appliance(&a, &path, false).unwrap();
    let mut session = crate::session::Session::load(&path).unwrap();
    session
        .set(&["fabric", "controller", "https://192.0.2.10:50052"])
        .unwrap();
    let error = format!("{:#}", session.commit().unwrap_err());
    assert!(error.contains("fabric host-id"), "{error}");
    std::fs::remove_dir_all(dir).unwrap();
}
