//! The `protocols spb` grammar: what `set`, `delete` and `show configuration`
//! do with the Shortest Path Bridging section.
//!
//! The section is carried whole in the candidate (its shape is already the
//! configuration's), so each verb is a function of the [`Spb`] value alone.
//! Keyed objects are addressed VyOS-style by what identifies them on the wire:
//! a port by its name, a VID by its number, a service by its I-SID, an SPBV
//! address by its MAC.
//!
//! ```text
//! set protocols spb system-id 0200.5e00.0001
//! set protocols spb interface eth1 metric 20
//! set protocols spb bvid 4051 mode spbm
//! set protocols spb bvid 100 mode spbv
//! set protocols spb bvid 100 spvid 101
//! set protocols spb spvid-pool 101-199
//! set protocols spb mcid-name Campus North
//! set protocols spb service 10000 bvid 4051
//! set protocols spb service 10000 attachment eth3 vid 300
//! set protocols spb bvid 100 attachment eth4
//! set protocols spb spbv-mac 01:00:5e:00:00:01 vid 100
//! ```
//!
//! `set` checks what a single value can be checked for (a number is a number,
//! a mode is one of two words); everything that depends on the rest of the
//! section is [`crate::spb::validate`]'s, at commit.

use anyhow::{Context, Result, bail};

use crate::config::{AutoOr, Spb, SpbAttachment, SpbBvid, SpbInterface, SpbService, SpbvMac};

/// A number written in decimal or, as bridge identifiers usually are, in hex
/// with a `0x` prefix.
fn number<T: TryFrom<u64>>(field: &str, v: &str) -> Result<T> {
    let parsed = match v.strip_prefix("0x").or_else(|| v.strip_prefix("0X")) {
        Some(hex) => u64::from_str_radix(hex, 16),
        None => v.parse::<u64>(),
    };
    let wide = parsed.with_context(|| format!("protocols spb {field}: {v:?} is not a number"))?;
    T::try_from(wide).map_err(|_| anyhow::anyhow!("protocols spb {field}: {v} is out of range"))
}

/// A number, or `auto` to have the daemon allocate one.
fn auto_or<T: TryFrom<u64>>(field: &str, v: &str) -> Result<AutoOr<T>> {
    if v == "auto" {
        return Ok(AutoOr::Auto);
    }
    number(field, v)
        .map(AutoOr::Value)
        .context("expected a number or auto")
}

/// A value as shown. An empty one is written `""`: a key with nothing after it
/// would not be a value when the line is replayed.
fn or_quotes(v: &str) -> String {
    match v.trim() {
        "" => "\"\"".to_string(),
        v => v.to_string(),
    }
}

fn switch(field: &str, v: &str) -> Result<bool> {
    match v {
        "true" | "on" | "yes" => Ok(true),
        "false" | "off" | "no" => Ok(false),
        _ => bail!("protocols spb {field}: invalid boolean {v:?} (expected true|false)"),
    }
}

fn mac(field: &str, v: &str) -> Result<String> {
    if crate::spb::parse_mac(v).is_none() {
        bail!(
            "protocols spb {field}: {v:?} is not a MAC address (02:00:5e:00:00:01 or 0200.5e00.0001)"
        );
    }
    Ok(v.to_string())
}

fn port<'a>(spb: &'a mut Spb, name: &str) -> Result<&'a mut SpbInterface> {
    crate::config::validate_iface_name(name)
        .with_context(|| format!("protocols spb interface {name:?}"))?;
    if let Some(i) = spb.interfaces.iter().position(|p| p.name == name) {
        return Ok(&mut spb.interfaces[i]);
    }
    spb.interfaces.push(SpbInterface {
        name: name.to_string(),
        ..SpbInterface::default()
    });
    Ok(spb.interfaces.last_mut().expect("just pushed"))
}

fn bvid<'a>(spb: &'a mut Spb, key: &str) -> Result<&'a mut SpbBvid> {
    let vid: u16 = number("bvid", key)?;
    if let Some(i) = spb.bvids.iter().position(|b| b.vid == vid) {
        return Ok(&mut spb.bvids[i]);
    }
    spb.bvids.push(SpbBvid {
        vid,
        ..SpbBvid::default()
    });
    Ok(spb.bvids.last_mut().expect("just pushed"))
}

fn service<'a>(spb: &'a mut Spb, key: &str) -> Result<&'a mut SpbService> {
    let isid: u32 = number("service", key)?;
    if let Some(i) = spb.services.iter().position(|s| s.isid == isid) {
        return Ok(&mut spb.services[i]);
    }
    spb.services.push(SpbService {
        isid,
        ..SpbService::default()
    });
    Ok(spb.services.last_mut().expect("just pushed"))
}

fn spbv_mac<'a>(spb: &'a mut Spb, key: &str) -> Result<&'a mut SpbvMac> {
    let key = mac("spbv-mac", key)?;
    let wanted = crate::spb::parse_mac(&key);
    if let Some(i) = spb
        .spbv_macs
        .iter()
        .position(|m| crate::spb::parse_mac(&m.mac) == wanted)
    {
        return Ok(&mut spb.spbv_macs[i]);
    }
    spb.spbv_macs.push(SpbvMac {
        mac: key,
        ..SpbvMac::default()
    });
    Ok(spb.spbv_macs.last_mut().expect("just pushed"))
}

fn attachment<'a>(list: &'a mut Vec<SpbAttachment>, name: &str) -> Result<&'a mut SpbAttachment> {
    crate::config::validate_iface_name(name)
        .with_context(|| format!("protocols spb attachment {name:?}"))?;
    if let Some(i) = list.iter().position(|a| a.interface == name) {
        return Ok(&mut list[i]);
    }
    list.push(SpbAttachment {
        interface: name.to_string(),
        vid: None,
    });
    Ok(list.last_mut().expect("just pushed"))
}

/// `… attachment <if> [vid <n>]` under a service or a VID.
fn set_attachment(list: &mut Vec<SpbAttachment>, rest: &[&str]) -> Result<()> {
    match rest {
        [name] => {
            attachment(list, name)?;
        }
        [name, "vid", v] => attachment(list, name)?.vid = Some(number("attachment vid", v)?),
        [_, other, _] => bail!("protocols spb attachment has no field {other:?}"),
        _ => bail!("protocols spb attachment: expected <interface> [vid <0-4094>]"),
    }
    Ok(())
}

fn delete_attachment(list: &mut Vec<SpbAttachment>, rest: &[&str]) -> Result<()> {
    match rest {
        [name] => remove(
            list,
            |a| a.interface == *name,
            &format!("attachment {name}"),
        ),
        [name, "vid"] => {
            let Some(a) = list.iter_mut().find(|a| a.interface == *name) else {
                bail!("no protocols spb attachment {name}");
            };
            a.vid = None;
            Ok(())
        }
        [_, other] => bail!("protocols spb attachment has no field {other:?}"),
        _ => bail!("protocols spb attachment: expected <interface> [vid]"),
    }
}

/// `set protocols spb <path…>`, `path` being everything after `spb`.
pub(crate) fn set(spb: &mut Spb, path: &[&str]) -> Result<()> {
    match path {
        ["interface", name] => {
            port(spb, name)?;
        }
        ["interface", name, field, v] => {
            let p = port(spb, name)?;
            match *field {
                "metric" => p.metric = Some(number("interface metric", v)?),
                "port-id" => p.port_id = Some(number("interface port-id", v)?),
                other => bail!("protocols spb interface has no field {other:?}"),
            }
        }
        ["bvid", key] => {
            bvid(spb, key)?;
        }
        ["bvid", key, "attachment", rest @ ..] => {
            set_attachment(&mut bvid(spb, key)?.attachments, rest)?
        }
        ["bvid", key, field, v] => {
            let b = bvid(spb, key)?;
            match *field {
                "mode" => {
                    if !crate::spb::MODES.contains(v) {
                        bail!("protocols spb bvid mode {v:?}: expected spbm or spbv");
                    }
                    b.mode = Some((*v).to_string());
                }
                "ect" => b.ect = Some(number("bvid ect", v)?),
                "spvid" => b.spvid = Some(auto_or("bvid spvid", v)?),
                other => bail!("protocols spb bvid has no field {other:?}"),
            }
        }
        ["service", key] => {
            service(spb, key)?;
        }
        ["service", key, "attachment", rest @ ..] => {
            set_attachment(&mut service(spb, key)?.attachments, rest)?
        }
        ["service", key, field, v] => {
            let s = service(spb, key)?;
            match *field {
                "bvid" => s.bvid = Some(number("service bvid", v)?),
                "transmit" => s.transmit = Some(switch("service transmit", v)?),
                "receive" => s.receive = Some(switch("service receive", v)?),
                other => bail!("protocols spb service has no field {other:?}"),
            }
        }
        ["spbv-mac", key] => {
            spbv_mac(spb, key)?;
        }
        ["spbv-mac", key, field, v] => {
            let m = spbv_mac(spb, key)?;
            match *field {
                "vid" => m.vid = Some(number("spbv-mac vid", v)?),
                "transmit" => m.transmit = Some(switch("spbv-mac transmit", v)?),
                "receive" => m.receive = Some(switch("spbv-mac receive", v)?),
                other => bail!("protocols spb spbv-mac has no field {other:?}"),
            }
        }
        ["mcid-name" | "spvid-pool"] => bail!("protocols spb {}: name a value", path[0]),
        // A name may hold spaces, and a list of VIDs may be typed with them.
        ["mcid-name", words @ ..] => {
            let name = words.join(" ");
            crate::spb_region::check_mcid_name(&name)?;
            spb.mcid_name = Some(name);
        }
        ["spvid-pool", items @ ..] => {
            let pool = items.join(" ");
            crate::spb_region::parse_pool(&pool)?;
            spb.spvid_pool = Some(pool.replace(' ', ""));
        }
        [field, v] => set_global(spb, field, v)?,
        [] => bail!("protocols spb: name a setting (see `set protocols spb ?`)"),
        _ => bail!("unknown set path: protocols spb {}", path.join(" ")),
    }
    Ok(())
}

fn set_global(spb: &mut Spb, field: &str, v: &str) -> Result<()> {
    match field {
        "system-id" => spb.system_id = Some(mac("system-id", v)?),
        "bridge-priority" => spb.bridge_priority = Some(number(field, v)?),
        "sp-source-id" => spb.sp_source_id = Some(auto_or(field, v)?),
        "mt-id" => spb.mt_id = Some(number(field, v)?),
        "mcid-revision" => spb.mcid_revision = Some(number(field, v)?),
        "mcid-check" => {
            crate::spb_region::check_mcid_check(v)?;
            spb.mcid_check = Some(v.to_string());
        }
        "digest-convention" => {
            crate::spb_region::check_digest_convention(v)?;
            spb.digest_convention = Some(v.to_string());
        }
        "area" => spb.area = Some(v.to_string()),
        "hello-interval" => spb.hello_interval = Some(number(field, v)?),
        "hello-multiplier" => spb.hello_multiplier = Some(number(field, v)?),
        "max-lsps" => spb.max_lsps = Some(number(field, v)?),
        "unicast-entries" => spb.unicast_entries = Some(number(field, v)?),
        "multicast-entries" => spb.multicast_entries = Some(number(field, v)?),
        "learned-macs" => spb.learned_macs = Some(number(field, v)?),
        "auth-type" => {
            if !crate::spb::AUTH_TYPES.contains(&v) {
                bail!(
                    "protocols spb auth-type {v:?}: expected one of {}",
                    crate::spb::AUTH_TYPES.join(", ")
                );
            }
            spb.auth_type = Some(v.to_string());
        }
        "auth-key" => spb.auth_key = Some(v.to_string()),
        "auth-key-id" => spb.auth_key_id = Some(number(field, v)?),
        other => bail!("protocols spb has no field {other:?}"),
    }
    Ok(())
}

/// Remove the keyed entry `key` from `list`, or say it was never there.
fn remove<T>(list: &mut Vec<T>, matches: impl Fn(&T) -> bool, what: &str) -> Result<()> {
    let before = list.len();
    list.retain(|e| !matches(e));
    if list.len() == before {
        bail!("no protocols spb {what}");
    }
    Ok(())
}

/// `delete protocols spb [<path…>]`: the whole section, one object, or one of
/// its settings.
pub(crate) fn delete(spb: &mut Spb, path: &[&str]) -> Result<()> {
    match path {
        [] => *spb = Spb::default(),
        ["interface", name] => remove(
            &mut spb.interfaces,
            |p| p.name == *name,
            &format!("interface {name}"),
        )?,
        ["interface", name, field] => {
            let Some(p) = spb.interfaces.iter_mut().find(|p| p.name == *name) else {
                bail!("no protocols spb interface {name}");
            };
            match *field {
                "metric" => p.metric = None,
                "port-id" => p.port_id = None,
                other => bail!("protocols spb interface has no field {other:?}"),
            }
        }
        ["bvid", key] => {
            let vid: u16 = number("bvid", key)?;
            remove(&mut spb.bvids, |b| b.vid == vid, &format!("bvid {vid}"))?;
        }
        ["bvid", key, "attachment", rest @ ..] => {
            let vid: u16 = number("bvid", key)?;
            let Some(b) = spb.bvids.iter_mut().find(|b| b.vid == vid) else {
                bail!("no protocols spb bvid {vid}");
            };
            delete_attachment(&mut b.attachments, rest)?;
        }
        ["bvid", key, field] => {
            let vid: u16 = number("bvid", key)?;
            let Some(b) = spb.bvids.iter_mut().find(|b| b.vid == vid) else {
                bail!("no protocols spb bvid {vid}");
            };
            match *field {
                "mode" => b.mode = None,
                "ect" => b.ect = None,
                "spvid" => b.spvid = None,
                other => bail!("protocols spb bvid has no field {other:?}"),
            }
        }
        ["service", key] => {
            let isid: u32 = number("service", key)?;
            remove(
                &mut spb.services,
                |s| s.isid == isid,
                &format!("service {isid}"),
            )?;
        }
        ["service", key, "attachment", rest @ ..] => {
            let isid: u32 = number("service", key)?;
            let Some(s) = spb.services.iter_mut().find(|s| s.isid == isid) else {
                bail!("no protocols spb service {isid}");
            };
            delete_attachment(&mut s.attachments, rest)?;
        }
        ["service", key, field] => {
            let isid: u32 = number("service", key)?;
            let Some(s) = spb.services.iter_mut().find(|s| s.isid == isid) else {
                bail!("no protocols spb service {isid}");
            };
            match *field {
                "bvid" => s.bvid = None,
                "transmit" => s.transmit = None,
                "receive" => s.receive = None,
                other => bail!("protocols spb service has no field {other:?}"),
            }
        }
        ["spbv-mac", key] => {
            let wanted = crate::spb::parse_mac(key);
            remove(
                &mut spb.spbv_macs,
                |m| wanted.is_some() && crate::spb::parse_mac(&m.mac) == wanted,
                &format!("spbv-mac {key}"),
            )?;
        }
        ["spbv-mac", key, field] => {
            let wanted = crate::spb::parse_mac(key);
            let Some(m) = spb
                .spbv_macs
                .iter_mut()
                .find(|m| wanted.is_some() && crate::spb::parse_mac(&m.mac) == wanted)
            else {
                bail!("no protocols spb spbv-mac {key}");
            };
            match *field {
                "vid" => m.vid = None,
                "transmit" => m.transmit = None,
                "receive" => m.receive = None,
                other => bail!("protocols spb spbv-mac has no field {other:?}"),
            }
        }
        [field] => match *field {
            "system-id" => spb.system_id = None,
            "bridge-priority" => spb.bridge_priority = None,
            "sp-source-id" => spb.sp_source_id = None,
            "mt-id" => spb.mt_id = None,
            "mcid-name" => spb.mcid_name = None,
            "mcid-revision" => spb.mcid_revision = None,
            "mcid-check" => spb.mcid_check = None,
            "spvid-pool" => spb.spvid_pool = None,
            "digest-convention" => spb.digest_convention = None,
            "area" => spb.area = None,
            "hello-interval" => spb.hello_interval = None,
            "hello-multiplier" => spb.hello_multiplier = None,
            "max-lsps" => spb.max_lsps = None,
            "unicast-entries" => spb.unicast_entries = None,
            "multicast-entries" => spb.multicast_entries = None,
            "learned-macs" => spb.learned_macs = None,
            "auth-type" => spb.auth_type = None,
            "auth-key" => spb.auth_key = None,
            "auth-key-id" => spb.auth_key_id = None,
            other => bail!("protocols spb has no field {other:?}"),
        },
        _ => bail!("unknown delete path: protocols spb {}", path.join(" ")),
    }
    Ok(())
}

/// The `spb { … }` block of `show configuration`, indented to sit inside
/// `protocols { … }`. Empty when nothing is configured.
pub(crate) fn show(spb: &Spb) -> String {
    if spb.is_empty() {
        return String::new();
    }
    let mut out = String::from("    spb {\n");
    let mut line = |indent: usize, text: String| {
        out.push_str(&" ".repeat(indent));
        out.push_str(&text);
        out.push('\n');
    };
    let globals: [(&str, Option<String>); 19] = [
        ("system-id", spb.system_id.clone()),
        (
            "bridge-priority",
            spb.bridge_priority.map(|v| v.to_string()),
        ),
        ("sp-source-id", spb.sp_source_id.map(|v| v.to_string())),
        ("mt-id", spb.mt_id.map(|v| v.to_string())),
        ("mcid-name", spb.mcid_name.as_deref().map(or_quotes)),
        ("mcid-revision", spb.mcid_revision.map(|v| v.to_string())),
        ("mcid-check", spb.mcid_check.clone()),
        ("spvid-pool", spb.spvid_pool.as_deref().map(or_quotes)),
        ("digest-convention", spb.digest_convention.clone()),
        ("area", spb.area.clone()),
        ("hello-interval", spb.hello_interval.map(|v| v.to_string())),
        (
            "hello-multiplier",
            spb.hello_multiplier.map(|v| v.to_string()),
        ),
        ("max-lsps", spb.max_lsps.map(|v| v.to_string())),
        (
            "unicast-entries",
            spb.unicast_entries.map(|v| v.to_string()),
        ),
        (
            "multicast-entries",
            spb.multicast_entries.map(|v| v.to_string()),
        ),
        ("learned-macs", spb.learned_macs.map(|v| v.to_string())),
        ("auth-type", spb.auth_type.clone()),
        ("auth-key", spb.auth_key.clone()),
        ("auth-key-id", spb.auth_key_id.map(|v| v.to_string())),
    ];
    for (key, value) in globals {
        if let Some(v) = value {
            line(8, format!("{key} {v}"));
        }
    }
    let opt = |key: &str, v: Option<String>| v.map(|v| format!("{key} {v}"));
    for p in &spb.interfaces {
        line(8, format!("interface {} {{", p.name));
        for f in [
            opt("metric", p.metric.map(|v| v.to_string())),
            opt("port-id", p.port_id.map(|v| v.to_string())),
        ]
        .into_iter()
        .flatten()
        {
            line(12, f);
        }
        line(8, "}".into());
    }
    for b in &spb.bvids {
        line(8, format!("bvid {} {{", b.vid));
        for f in [
            opt("mode", b.mode.clone()),
            opt("ect", b.ect.map(|v| v.to_string())),
            opt("spvid", b.spvid.map(|v| v.to_string())),
        ]
        .into_iter()
        .flatten()
        {
            line(12, f);
        }
        show_attachments(&mut line, &b.attachments);
        line(8, "}".into());
    }
    for s in &spb.services {
        line(8, format!("service {} {{", s.isid));
        for f in [
            opt("bvid", s.bvid.map(|v| v.to_string())),
            opt("transmit", s.transmit.map(|v| v.to_string())),
            opt("receive", s.receive.map(|v| v.to_string())),
        ]
        .into_iter()
        .flatten()
        {
            line(12, f);
        }
        show_attachments(&mut line, &s.attachments);
        line(8, "}".into());
    }
    for m in &spb.spbv_macs {
        line(8, format!("spbv-mac {} {{", m.mac));
        for f in [
            opt("vid", m.vid.map(|v| v.to_string())),
            opt("transmit", m.transmit.map(|v| v.to_string())),
            opt("receive", m.receive.map(|v| v.to_string())),
        ]
        .into_iter()
        .flatten()
        {
            line(12, f);
        }
        line(8, "}".into());
    }
    out.push_str("    }\n");
    out
}

fn show_attachments(line: &mut impl FnMut(usize, String), list: &[SpbAttachment]) {
    for a in list {
        match a.vid {
            Some(vid) => {
                line(12, format!("attachment {} {{", a.interface));
                line(16, format!("vid {vid}"));
                line(12, "}".into());
            }
            None => line(12, format!("attachment {}", a.interface)),
        }
    }
}

#[cfg(test)]
#[path = "spb_cli_tests.rs"]
mod tests;
