//! What an EVPN instance does not do yet, said at every commit.

use crate::config::Appliance;

/// One warning for the whole configuration, however many instances it has.
pub(crate) fn warnings(appliance: &Appliance) -> Option<String> {
    let evpn = &appliance.evpn;
    if evpn.instances.is_empty() && evpn.ip_vrfs.is_empty() {
        return None;
    }
    Some(
        "evpn: no traffic passes between the boxes of an instance or ip-vrf yet. This box \
         exchanges the EVPN routes with its BGP neighbours, but its firewall, which has to send \
         and receive the tunnel traffic, does not get them. To connect the networks of two \
         sites, use a routed VPN, for example WireGuard"
            .to_string(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const BOX: &str = "[system]\nhostname = \"leaf1\"\n\
         [[interface]]\nname = \"eth0\"\nzone = \"underlay\"\naddress = \"10.0.0.1/24\"\n\
         [protocols]\nrouter-id = \"10.0.0.1\"\n\
         [protocols.bgp]\nlocal-as = 65001\n\
         [[protocols.bgp.neighbor]]\naddress = \"10.0.0.2\"\nremote-as = 65001\nevpn = true\n\
         [[protocols.vrf]]\nname = \"blue\"\ntable = 100\n\
         [evpn]\nvtep-ip = \"10.0.0.1\"\nunderlay-interface = \"eth0\"\n";
    const RED: &str = "[[evpn.instance]]\nname = \"red\"\nevi = 1\nvni = 10001\n";
    const GREEN: &str = "[[evpn.instance]]\nname = \"green\"\nevi = 2\nvni = 10002\n";
    const BLUE: &str = "[[evpn.ip-vrf]]\nname = \"blue\"\nl3-vni = 10999\n";

    /// What a commit of `BOX` with `more` says about EVPN.
    fn said(more: &str) -> Vec<String> {
        let a = Appliance::from_toml(&format!("{BOX}{more}")).unwrap();
        let all = a.warnings().into_iter();
        all.filter(|w| w.starts_with("evpn:")).collect()
    }

    #[test]
    fn an_instance_or_an_ip_vrf_is_said_to_carry_no_traffic() {
        for more in [RED, BLUE] {
            let said = said(more);
            let [warning] = said.as_slice() else {
                panic!("{more}: {said:?}");
            };
            assert!(warning.contains("no traffic"), "{warning}");
        }
    }

    #[test]
    fn several_instances_draw_one_warning() {
        assert_eq!(said(&format!("{RED}{GREEN}{BLUE}")).len(), 1);
    }

    #[test]
    fn a_tunnel_end_without_an_instance_draws_none() {
        assert_eq!(said(""), [""; 0]);
    }
}
