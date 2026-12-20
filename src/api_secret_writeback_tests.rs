// Included only inside api::tests (audit 2026-11-27, P0-5a/P0-5b).
//
// Every door that hands a reader a configuration hands it with the secrets
// replaced by the redaction marker; every door that takes a configuration back
// must read the marker as "keep the secret that is there", never as the value
// to store. These go through the real handlers with apply disabled, so the
// write lands in the saved file exactly as a production save would.

/// The set of secret values a saved configuration holds.
fn saved_secrets(path: &Path) -> std::collections::BTreeSet<String> {
    redact::every_secret_value(&Appliance::load(path).unwrap())
        .into_iter()
        .collect()
}

/// A configuration read through `GET /config` and written straight back
/// through `PUT /config` keeps every secret — for the machine credential and
/// for a read-write account alike — and the saved file never holds the marker.
#[tokio::test]
async fn a_config_read_and_written_back_keeps_every_secret() {
    let (st, _, vera) = secret_state();
    let before = saved_secrets(&st.config_path);
    assert!(before.len() >= 25, "{before:?}");
    let app = router(st.clone());
    for token in [TOKEN, vera.as_str()] {
        let resp = app
            .clone()
            .oneshot(get("/api/v1/config", Some(token)))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = body_string(resp).await;
        assert!(body.contains(REDACTED), "the read is redacted: {body}");
        let resp = app
            .clone()
            .oneshot(put("/api/v1/config", token, &body))
            .await
            .unwrap();
        let status = resp.status();
        let answer = body_string(resp).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        assert_eq!(saved_secrets(&st.config_path), before, "a secret changed");
        let text = std::fs::read_to_string(&st.config_path).unwrap();
        assert!(!text.contains(REDACTED), "the marker was saved:\n{text}");
    }
}

/// A marker where the appliance holds no secret is not a secret either: it is
/// refused and names the place, rather than stored as the password.
#[tokio::test]
async fn a_marker_with_no_secret_behind_it_is_refused() {
    let path = seed("seed-host");
    let st = state(path.clone());
    let body = json!({
        "system": {"hostname": "seed-host"},
        "services": {"snmp": {"community": REDACTED}},
    })
    .to_string();
    let resp = router(st)
        .oneshot(put("/api/v1/config", TOKEN, &body))
        .await
        .unwrap();
    let status = resp.status();
    let answer = body_string(resp).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{answer}");
    assert!(answer.contains("services.snmp.community"), "{answer}");
    let saved = std::fs::read_to_string(&path).unwrap();
    assert!(!saved.contains(REDACTED), "{saved}");
}

/// A marker keeps the secret of the element it sits in, wherever that element
/// moved to — not whatever secret now sits at its old position. An element
/// whose identity changed has no secret to keep and is refused.
#[tokio::test]
async fn a_marker_follows_its_element_not_its_position() {
    let (st, _, _) = secret_state();
    let app = router(st.clone());
    let resp = app
        .clone()
        .oneshot(get("/api/v1/config", Some(TOKEN)))
        .await
        .unwrap();
    let read: Value = serde_json::from_str(&body_string(resp).await).unwrap();

    let mut reordered = read.clone();
    let neighbors = reordered["protocols"]["bgp"]["neighbor"]
        .as_array_mut()
        .unwrap();
    assert_eq!(neighbors.len(), 2);
    neighbors.reverse();
    let resp = app
        .clone()
        .oneshot(put("/api/v1/config", TOKEN, &reordered.to_string()))
        .await
        .unwrap();
    let status = resp.status();
    let answer = body_string(resp).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let after = Appliance::load(&st.config_path).unwrap();
    let neighbor = |address: &str| {
        after
            .protocols
            .bgp
            .as_ref()
            .unwrap()
            .neighbors
            .iter()
            .find(|n| n.address == address)
            .map(|n| serde_json::to_value(n).unwrap())
            .unwrap()
    };
    assert_eq!(neighbor("10.0.0.20")["password"], "zq-bgp-md5");
    assert_eq!(neighbor("10.0.0.20")["bfd-auth-key"], "zq-bgp-bfd");
    assert_eq!(neighbor("10.0.0.21")["ao-key"], "zq-bgp-ao-key");

    let mut renamed = read;
    let neighbors = renamed["protocols"]["bgp"]["neighbor"]
        .as_array_mut()
        .unwrap();
    let moved = neighbors
        .iter_mut()
        .find(|n| n["address"] == "10.0.0.21")
        .unwrap();
    moved["address"] = json!("10.0.0.22");
    let resp = app
        .clone()
        .oneshot(put("/api/v1/config", TOKEN, &renamed.to_string()))
        .await
        .unwrap();
    let status = resp.status();
    let answer = body_string(resp).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{answer}");
    assert!(answer.contains("10.0.0.22"), "names the element: {answer}");
    assert_eq!(
        serde_json::to_value(Appliance::load(&st.config_path).unwrap()).unwrap(),
        serde_json::to_value(&after).unwrap(),
        "nothing was written"
    );
}

/// P0-5b: a read-write account is an administrator, not a key escrow. No door
/// hands it another account's TOTP seed or password hash, or any VPN, AAA or
/// routing secret — and it can still edit the whole document, because what it
/// sends back keeps every secret it was not shown.
#[tokio::test]
async fn an_account_reads_no_secret_and_still_edits_the_whole_document() {
    let (st, _, vera) = secret_state();
    let before = saved_secrets(&st.config_path);
    let app = router(st.clone());
    let (toml, revision) = document_for(&app, &vera).await;
    let shown: Vec<_> = before
        .iter()
        .filter(|s| toml.contains(s.as_str()))
        .collect();
    assert!(shown.is_empty(), "the document showed {shown:?}");
    assert!(toml.contains(REDACTED));

    // Every `show` the account runs is told to withhold every secret.
    let caller = resolve_caller(&st, &vera).unwrap();
    let words = vec!["configuration".to_string()];
    let command = show_command(
        Path::new("/bin/true"),
        &words,
        &st.config_path,
        show_disclosure(&caller, &axum::http::HeaderMap::new()),
    );
    let level = command
        .get_envs()
        .find(|(k, _)| *k == redact::ENV)
        .and_then(|(_, v)| v.map(|v| v.to_string_lossy().into_owned()));
    assert_eq!(level.as_deref(), Some("secrets"));

    let edited = toml.replace("hostname = \"fixture\"", "hostname = \"edited\"");
    assert_ne!(edited, toml);
    let resp = app
        .clone()
        .oneshot(request_as(
            "POST",
            "/api/v1/config/document",
            &vera,
            json!({"toml": edited, "expected_revision": revision}).to_string(),
        ))
        .await
        .unwrap();
    let status = resp.status();
    let body = body_string(resp).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let pending: Value = serde_json::from_str(&body).unwrap();
    let resp = app
        .clone()
        .oneshot(request_as(
            "POST",
            "/api/v1/config/confirm",
            &vera,
            json!({"id": pending["pending"]["id"]}).to_string(),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        Appliance::load(&st.config_path).unwrap().system.hostname,
        "edited"
    );
    assert_eq!(saved_secrets(&st.config_path), before, "a secret changed");
}

/// The CLI door the console stages through cannot store the marker either:
/// typed as a value, it is refused at commit with the place named.
#[tokio::test]
async fn the_configure_door_refuses_the_marker_as_a_value() {
    let path = seed("seed-host");
    let st = state(path.clone());
    let script = format!("set services snmp community {REDACTED}\ncommit\n");
    let resp = router(st)
        .oneshot(request_as("POST", "/api/v1/configure", TOKEN, script))
        .await
        .unwrap();
    let status = resp.status();
    let answer = body_string(resp).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{answer}");
    assert!(answer.contains("services.snmp.community"), "{answer}");
    let saved = std::fs::read_to_string(&path).unwrap();
    assert!(!saved.contains(REDACTED), "{saved}");
}

/// A secret the appliance mints with `generate` has to be carried to the far
/// end, and no later read shows it (P0-5b). So the committing response returns
/// it exactly once; a validation-only run returns nothing, and neither the
/// document nor a later answer carries it again.
#[tokio::test]
async fn a_generated_preshared_key_is_returned_once_by_the_commit_that_made_it() {
    let (st, _, vera) = secret_state();
    let app = router(st.clone());
    let peer = "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=";
    let lines = format!(
        "set vpn wireguard wg0 peer {peer} allowed-ips 10.8.0.3/32\n\
         set vpn wireguard wg0 peer {peer} preshared-key generate\n"
    );
    let configure = |script: String| {
        let app = app.clone();
        let vera = vera.clone();
        async move {
            let resp = app
                .oneshot(request_as("POST", "/api/v1/configure", &vera, script))
                .await
                .unwrap();
            let status = resp.status();
            let body = body_string(resp).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            serde_json::from_str::<Value>(&body).unwrap()
        }
    };

    let checked = configure(lines.clone()).await;
    assert!(
        checked.get("generated").is_none_or(|g| g == &json!([])),
        "a validation run handed out a key that was never stored: {checked}"
    );

    let committed = configure(format!("{lines}commit\n")).await;
    let saved = Appliance::load(&st.config_path).unwrap();
    let psk = saved
        .vpn
        .wireguard
        .iter()
        .flat_map(|w| &w.peers)
        .find(|p| p.public_key == peer)
        .and_then(|p| p.preshared_key.clone())
        .expect("the generated key was stored");
    let generated = committed["generated"].as_array().expect("returned");
    let carrying: Vec<_> = generated
        .iter()
        .filter(|line| line.as_str().is_some_and(|l| l.contains(&psk)))
        .collect();
    assert_eq!(carrying.len(), 1, "{committed}");
    assert!(
        !committed["output"].as_str().unwrap_or("").contains(&psk),
        "the key belongs in `generated`, not in the transcript"
    );

    let again = configure("set system hostname fixture\ncommit\n".into()).await;
    assert!(!again.to_string().contains(&psk), "returned twice: {again}");
    let (toml, _) = document_for(&app, &vera).await;
    assert!(
        !toml.contains(&psk),
        "the document showed the generated key"
    );
}

/// [`secret_state`] for the SPB bridge fixture, whose key the every-secret
/// fixture cannot hold.
fn spb_secret_state() -> (Arc<ApiState>, String) {
    let path = temp_config();
    redact::spb_secret_fixture(&path);
    let mut configured = Arc::try_unwrap(state(path.clone())).ok().unwrap();
    configured.tokens_dir = path.parent().unwrap().join("tokens");
    sync_user_tokens(&configured).unwrap();
    let vera = open_test_session(&configured, "vera");
    (Arc::new(configured), vera)
}

/// The SPB authentication key goes the way of every other protocol key: no
/// caller reads it through `GET /config` or the document, and a read written
/// straight back keeps it.
#[tokio::test]
async fn the_spb_authentication_key_is_read_by_nobody_and_kept_on_write_back() {
    let (st, vera) = spb_secret_state();
    let key = redact::SPB_AUTH_KEY;
    assert_eq!(saved_secrets(&st.config_path), [key.to_string()].into());
    let app = router(st.clone());
    for token in [TOKEN, vera.as_str()] {
        let resp = app
            .clone()
            .oneshot(get("/api/v1/config", Some(token)))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = body_string(resp).await;
        assert!(!body.contains(key), "the read showed the key: {body}");
        assert!(body.contains(REDACTED), "{body}");
        let resp = app
            .clone()
            .oneshot(put("/api/v1/config", token, &body))
            .await
            .unwrap();
        let status = resp.status();
        let answer = body_string(resp).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        assert_eq!(saved_secrets(&st.config_path), [key.to_string()].into());
        let text = std::fs::read_to_string(&st.config_path).unwrap();
        assert!(!text.contains(REDACTED), "the marker was saved:\n{text}");
    }
    let (toml, _) = document_for(&app, &vera).await;
    assert!(!toml.contains(key), "the document showed the key:\n{toml}");
    assert!(toml.contains(REDACTED), "{toml}");
}
