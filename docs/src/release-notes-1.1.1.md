# Sentinel 1.1.1 release notes

**1.1.1 closes a way past the firewall rules on appliances with a bond. 1.1.0 and earlier
versions have it. If you use a bond, upgrade soon.**

It also starts the firewall on a high-availability member that has a bond, and brings security
fixes for OpenSSL, which every appliance uses.

A first `v1.1.1` tag of 1 January 2027 was withdrawn before the release: it lacked the OpenSSL
fixes. If you fetched it with git, run `git fetch --tags --force`.

## What changes

- **A bond with a zone is closed until the firewall holds it**, at every boot and when a commit
  creates the bond or makes it anew. If the firewall does not start, the bond stays closed.
  Interfaces without a zone stay reachable, as before.
- **A disabled bond is closed.** Its member cards stay down until you enable it.
- **The firewall starts on a high-availability member that has a bond.** Before, it ended at
  every start there.
- **OpenSSL 3.5.9 has the fixes for six more CVEs**, which wait for OpenSSL 3.5.11. The
  [changelog](https://github.com/Velstra/sentinel/blob/main/CHANGELOG.md) names them.
- **SQLite has the fix for one CVE** in its full-text search, which nothing in Sentinel uses.
- **Multipath TCP is off by default.** Nothing in Sentinel uses it.

`sentinel show interfaces` names a bond that is still closed. If the firewall hung during a boot,
or a commit was interrupted, a bond can stay closed although the firewall runs again. The next
`commit` or a reboot opens it.

## Before you upgrade

- **Do you manage the appliance through a bond with a zone?** That bond now stays closed if the
  firewall does not start. Keep the console or an interface without a zone at hand.
- **High-availability members with a bond:** the firewall did not run there. Check the rules
  before you upgrade, since they take effect with 1.1.1. Update one member at a time.
- After a boot, traffic through a bond starts one to two seconds later than with 1.1.0.
- **Does anything use Multipath TCP to the appliance itself?** Then keep it on with
  `set system sysctl net.mptcp.enabled value 1`, `commit` and `save`; 1.1.0 already accepts
  this. Traffic through the appliance is not affected.
- **The known limitations in the [1.1.0 release notes](release-notes-1.1.0.md) still apply**,
  among them the one for a card that joins a bond later.
- Coming from 1.0.x, read the 1.1.0 release notes first.
