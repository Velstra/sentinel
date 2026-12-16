//! What the first-boot setup's answers become: the `set` lines it saves, the
//! checks each answer passes where it is typed, and what is shown back.
//!
//! Pure: nothing here reads the box or touches it, so every decision about the
//! configuration a console setup produces is testable without one.

use anyhow::{Context, Result};

use crate::config::Appliance;
use crate::wizard;

/// The zone the management interface is put in.
pub(crate) const MGMT_ZONE: &str = "mgmt";
/// The local zone: "this appliance" as a rule's destination.
pub(crate) const LOCAL_ZONE: &str = "firewall";
/// The port the web console is served on.
pub(crate) const WEB_PORT: u16 = 8443;

/// The management interface's address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Address {
    Dhcp,
    Static {
        /// `192.0.2.10/24`.
        cidr: String,
        /// The default gateway, if one was given.
        gateway: Option<String>,
    },
}

/// Everything the setup collects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Plan {
    pub(crate) username: String,
    pub(crate) password: String,
    pub(crate) nic: String,
    pub(crate) mac: String,
    pub(crate) address: Address,
}

impl Plan {
    /// The address the web console binds: the static one, or every address
    /// for a DHCP lease that is not known yet. The firewall, not the bind, is
    /// what keeps other zones out.
    pub(crate) fn listen_address(&self) -> &str {
        match &self.address {
            Address::Dhcp => "0.0.0.0",
            Address::Static { cidr, .. } => cidr.split('/').next().unwrap_or(cidr),
        }
    }
}

/// The configuration the setup saves, as `set` lines: the installer's account
/// and interface lines, plus a management zone that admits SSH and the web
/// console to the box from that zone only, and the web console on it.
pub(crate) fn setup_lines(plan: &Plan) -> Vec<String> {
    let w = wizard::word;
    let mut out = wizard::account_lines(&plan.username, &plan.password, "");
    // Bound to the NIC's MAC, so a re-ordered or renamed NIC cannot move the
    // management address to another port.
    out.push(format!(
        "set interface {} hw-id {}",
        w(&plan.nic),
        w(&plan.mac)
    ));
    let (address, gateway) = match &plan.address {
        Address::Dhcp => ("dhcp", ""),
        Address::Static { cidr, gateway } => (cidr.as_str(), gateway.as_deref().unwrap_or("")),
    };
    out.extend(wizard::interface_lines(
        &plan.nic, MGMT_ZONE, address, gateway,
    ));
    out.push(format!("set firewall zone {MGMT_ZONE} default-action drop"));
    out.push(format!("set firewall zone {LOCAL_ZONE} local true"));
    let mut rule = |name: &str, proto: &str, port: u16, to_box: bool| {
        out.push(format!("set firewall rule {name} from {MGMT_ZONE}"));
        if to_box {
            out.push(format!("set firewall rule {name} to {LOCAL_ZONE}"));
        }
        out.push(format!("set firewall rule {name} proto {proto}"));
        out.push(format!("set firewall rule {name} port {port}"));
        out.push(format!("set firewall rule {name} action accept"));
    };
    // A DHCP reply cannot be matched as an established flow before the box
    // has the address it is for.
    if plan.address == Address::Dhcp {
        rule("mgmt-dhcp", "udp", 68, false);
    }
    rule("mgmt-ssh", "tcp", 22, true);
    rule("mgmt-web", "tcp", WEB_PORT, true);
    out.push("set services web enable true".into());
    out.push(format!(
        "set services web listen-address {}",
        plan.listen_address()
    ));
    out.push(format!("set services web port {WEB_PORT}"));
    out
}

/// Whether `lines`, applied over `base`, still make a valid configuration —
/// the grammar and the whole-document validation an operator's commit gets.
/// The reason is the root cause alone: the step number means nothing here.
pub(crate) fn validated(base: &Appliance, lines: &[String]) -> Result<()> {
    wizard::config_over(Some(base), lines)
        .map(drop)
        .map_err(|error| anyhow::anyhow!("{}", error.root_cause()))
}

pub(crate) fn check_username(base: &Appliance, username: &str) -> Result<()> {
    validated(
        base,
        &[
            format!(
                "set system group {} permission read-write",
                wizard::ADMIN_GROUP
            ),
            format!(
                "set system login {} group {}",
                wizard::word(username),
                wizard::ADMIN_GROUP
            ),
        ],
    )
}

/// `dhcp`, or an IPv4 address with its prefix length on `nic`.
pub(crate) fn parse_address(base: &Appliance, nic: &str, answer: &str) -> Result<Address> {
    if answer.eq_ignore_ascii_case("dhcp") {
        return Ok(Address::Dhcp);
    }
    anyhow::ensure!(
        answer.contains('/'),
        "give the prefix length too, e.g. 192.0.2.10/24 — or `dhcp`"
    );
    validated(base, &wizard::interface_lines(nic, MGMT_ZONE, answer, ""))?;
    Ok(Address::Static {
        cidr: answer.to_string(),
        gateway: None,
    })
}

/// A default gateway for `nic` at `cidr`.
pub(crate) fn check_gateway(base: &Appliance, nic: &str, cidr: &str, gateway: &str) -> Result<()> {
    validated(
        base,
        &wizard::interface_lines(nic, MGMT_ZONE, cidr, gateway),
    )
}

/// A NIC as the setup lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NicChoice {
    pub(crate) name: String,
    pub(crate) mac: String,
    pub(crate) state: String,
}

/// The NIC an answer names: its number in the list, or its name.
pub(crate) fn pick_nic<'a>(nics: &'a [NicChoice], answer: &str) -> Result<&'a NicChoice> {
    if let Ok(number) = answer.parse::<usize>() {
        return number
            .checked_sub(1)
            .and_then(|i| nics.get(i))
            .with_context(|| format!("there is no interface [{number}]"));
    }
    nics.iter()
        .find(|n| n.name == answer)
        .with_context(|| format!("there is no interface {answer:?}"))
}

/// The review shown before anything is saved. Never the password.
pub(crate) fn review(plan: &Plan) -> String {
    let address = match &plan.address {
        Address::Dhcp => "address by DHCP".to_string(),
        Address::Static {
            cidr,
            gateway: None,
        } => format!("{cidr}, no default gateway"),
        Address::Static {
            cidr,
            gateway: Some(gateway),
        } => format!("{cidr}, default gateway {gateway}"),
    };
    format!(
        "\nThe box will be set up as:\n\
         \x20 administrator  {user} (password set, not shown)\n\
         \x20 management     {nic} ({mac}) in zone {MGMT_ZONE}, {address}\n\
         \x20 reachable      SSH (port 22) and the web console (HTTPS, port {WEB_PORT}),\n\
         \x20                from zone {MGMT_ZONE} only\n",
        user = plan.username,
        nic = plan.nic,
        mac = plan.mac,
    )
}

/// The first global IPv4 address `ip -j addr` reports.
pub(crate) fn ipv4_from_ip_json(json: &str) -> Option<String> {
    let links: serde_json::Value = serde_json::from_str(json).ok()?;
    links.as_array()?.iter().find_map(|link| {
        link.get("addr_info")?.as_array()?.iter().find_map(|a| {
            (a.get("family")?.as_str()? == "inet" && a.get("scope")?.as_str()? == "global")
                .then(|| a.get("local")?.as_str().map(str::to_string))
                .flatten()
        })
    })
}

/// What the operator is told at the end.
pub(crate) struct Report {
    pub(crate) username: String,
    pub(crate) nic: String,
    /// The address to open, when it is known.
    pub(crate) address: Option<String>,
    pub(crate) fingerprint: std::result::Result<String, String>,
}

pub(crate) fn render_report(r: &Report) -> String {
    let mut out = String::from("\nSetup complete: the configuration is saved and applied.\n\n");
    match &r.address {
        Some(address) => out.push_str(&format!(
            "  Web console  https://{address}:{WEB_PORT}/\n  SSH          ssh {}@{address}\n",
            r.username
        )),
        None => out.push_str(&format!(
            "  Web console  https://<address of {nic}>:{WEB_PORT}/\n  \
             {nic} has no DHCP lease yet. Log in here and run\n  \
             `sentinel show interfaces` to see the address it gets.\n",
            nic = r.nic
        )),
    }
    match &r.fingerprint {
        Ok(fingerprint) => out.push_str(&format!(
            "  Certificate  SHA-256 {fingerprint}\n  \
             The certificate is self-signed: check that your browser shows this\n  \
             fingerprint before you sign in.\n"
        )),
        Err(why) => out.push_str(&format!("  Certificate  not available: {why}\n")),
    }
    out.push_str(&format!(
        "\n  Only zone {MGMT_ZONE} ({}) reaches SSH and the web console.\n  \
         Log in on this console as {} to continue here.\n",
        r.nic, r.username
    ));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::PortSpec;

    /// The image's factory default, as `example-appliance.toml` ships it.
    fn factory() -> Appliance {
        Appliance::from_toml(include_str!("../../example-appliance.toml")).unwrap()
    }

    fn plan(address: Address) -> Plan {
        Plan {
            username: "admin".into(),
            password: "correct horse \"battery\"".into(),
            nic: "eth1".into(),
            mac: "52:54:00:12:34:56".into(),
            address,
        }
    }

    /// What the setup saves on a factory box, through the real grammar and
    /// validation.
    fn document(plan: &Plan) -> Appliance {
        let text = wizard::config_over(Some(&factory()), &setup_lines(plan)).unwrap();
        Appliance::from_toml(&text).unwrap()
    }

    fn rules(a: &Appliance) -> Vec<(String, String, Option<String>, Vec<PortSpec>)> {
        let mut rules: Vec<_> = a
            .rules
            .iter()
            .map(|r| (r.name.clone(), r.from.clone(), r.to.clone(), r.port.clone()))
            .collect();
        rules.sort_by(|x, y| x.0.cmp(&y.0));
        rules
    }

    #[test]
    fn a_static_setup_is_the_installer_account_and_a_management_zone_only() {
        let plan = plan(Address::Static {
            cidr: "192.0.2.1/24".into(),
            gateway: Some("192.0.2.254".into()),
        });
        let a = document(&plan);
        // The factory's own settings stay.
        assert_eq!(a.system.hostname, factory().system.hostname);
        let login = &a.system.logins[0];
        assert_eq!(a.system.logins.len(), 1);
        assert_eq!(login.username, "admin");
        assert_eq!(login.group.as_deref(), Some(wizard::ADMIN_GROUP));
        assert!(
            crate::passwd::verify(&plan.password, login.hashed_password.as_deref().unwrap())
                .unwrap()
        );
        assert!(
            a.system
                .groups
                .iter()
                .any(|g| g.name == wizard::ADMIN_GROUP && g.permission.may_write())
        );
        // No key was asked for, so the password works over SSH as well.
        assert!(a.services.ssh.enable && a.services.ssh.password_authentication);
        assert_eq!(a.interfaces.len(), 1);
        let nic = &a.interfaces[0];
        assert_eq!(nic.name, "eth1");
        assert_eq!(nic.hw_id.as_deref(), Some("52:54:00:12:34:56"));
        assert_eq!(nic.zone.as_deref(), Some(MGMT_ZONE));
        assert_eq!(nic.address.as_deref(), Some("192.0.2.1/24"));
        assert!(a.services.web.enable && a.services.web.tls);
        assert_eq!(a.services.web.listen_address.as_deref(), Some("192.0.2.1"));
        assert_eq!(a.services.web.port, Some(WEB_PORT));
        // SSH and the console, to the box, from the management zone; nothing
        // else, and no rule for DHCP replies the box does not ask for.
        assert_eq!(
            rules(&a),
            [
                (
                    "mgmt-ssh".into(),
                    MGMT_ZONE.into(),
                    Some(LOCAL_ZONE.into()),
                    vec![PortSpec::Single(22)]
                ),
                (
                    "mgmt-web".into(),
                    MGMT_ZONE.into(),
                    Some(LOCAL_ZONE.into()),
                    vec![PortSpec::Single(WEB_PORT)]
                ),
            ]
        );
        let lines = setup_lines(&plan);
        assert!(
            lines
                .iter()
                .any(|l| l == "set protocols static 0.0.0.0/0 via 192.0.2.254")
        );
        assert!(lines.contains(&format!(
            "set firewall zone {MGMT_ZONE} default-action drop"
        )));
    }

    #[test]
    fn a_dhcp_setup_admits_the_lease_and_serves_on_whatever_address_it_gets() {
        let a = document(&plan(Address::Dhcp));
        assert_eq!(a.interfaces[0].address.as_deref(), Some("dhcp"));
        assert_eq!(a.services.web.listen_address.as_deref(), Some("0.0.0.0"));
        let rules = rules(&a);
        assert_eq!(
            rules[0],
            (
                "mgmt-dhcp".into(),
                MGMT_ZONE.into(),
                None,
                vec![PortSpec::Single(68)]
            )
        );
        assert!(
            rules[1..]
                .iter()
                .all(|r| r.1 == MGMT_ZONE && r.2.as_deref() == Some(LOCAL_ZONE))
        );
    }

    #[test]
    fn the_review_and_the_shown_lines_never_carry_the_password() {
        let plan = plan(Address::Dhcp);
        let shown = review(&plan);
        assert!(!shown.contains("horse"), "{shown}");
        assert!(shown.contains("admin") && shown.contains("eth1") && shown.contains("DHCP"));
        for line in setup_lines(&plan) {
            assert!(!wizard::review_line(&line).contains("horse"), "{line}");
        }
    }

    #[test]
    fn answers_are_refused_where_they_are_typed() {
        let base = factory();
        assert!(check_username(&base, "admin").is_ok());
        assert!(check_username(&base, "bad name").is_err());
        assert!(check_username(&base, "").is_err());
        assert_eq!(parse_address(&base, "eth1", "DHCP").unwrap(), Address::Dhcp);
        assert!(parse_address(&base, "eth1", "192.0.2.10").is_err());
        assert!(parse_address(&base, "eth1", "192.0.2.300/24").is_err());
        assert_eq!(
            parse_address(&base, "eth1", "192.0.2.10/24").unwrap(),
            Address::Static {
                cidr: "192.0.2.10/24".into(),
                gateway: None
            }
        );
        assert!(check_gateway(&base, "eth1", "192.0.2.10/24", "192.0.2.1").is_ok());
        assert!(check_gateway(&base, "eth1", "192.0.2.10/24", "gateway").is_err());
        let nics = vec![
            NicChoice {
                name: "eth0".into(),
                mac: "52:54:00:00:00:01".into(),
                state: "link up".into(),
            },
            NicChoice {
                name: "eth1".into(),
                mac: "52:54:00:00:00:02".into(),
                state: "no link".into(),
            },
        ];
        assert_eq!(pick_nic(&nics, "2").unwrap().name, "eth1");
        assert_eq!(pick_nic(&nics, "eth0").unwrap().name, "eth0");
        for bad in ["0", "3", "eth9", ""] {
            assert!(pick_nic(&nics, bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn the_report_names_the_url_and_the_fingerprint() {
        let text = render_report(&Report {
            username: "admin".into(),
            nic: "eth1".into(),
            address: Some("192.0.2.1".into()),
            fingerprint: Ok("AB:CD".into()),
        });
        assert!(text.contains("https://192.0.2.1:8443/"), "{text}");
        assert!(text.contains("ssh admin@192.0.2.1") && text.contains("SHA-256 AB:CD"));
        let text = render_report(&Report {
            username: "admin".into(),
            nic: "eth1".into(),
            address: None,
            fingerprint: Err("not yet".into()),
        });
        assert!(text.contains("no DHCP lease yet") && text.contains("not available: not yet"));
    }

    #[test]
    fn the_lease_is_the_first_global_ipv4_address() {
        let json = r#"[{"ifname":"eth1","addr_info":[
            {"family":"inet","local":"169.254.1.1","scope":"link"},
            {"family":"inet","local":"192.0.2.77","prefixlen":24,"scope":"global"}]}]"#;
        assert_eq!(ipv4_from_ip_json(json).as_deref(), Some("192.0.2.77"));
        assert_eq!(ipv4_from_ip_json(r#"[{"addr_info":[]}]"#), None);
        assert_eq!(ipv4_from_ip_json("not json"), None);
    }
}
