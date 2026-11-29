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
