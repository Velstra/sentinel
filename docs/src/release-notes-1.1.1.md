# Sentinel 1.1.1 release notes

**1.1.1 closes a way past the firewall rules on appliances with a bond. 1.1.0 and earlier
versions have it. If you use a bond, upgrade soon.**

It also starts the firewall on a high-availability member that has a bond. Without a bond, there
is no hurry.

## What changes

- **A bond with a zone is closed until the firewall holds it**, at every boot and when a commit
  creates or changes the bond. If the firewall does not start, the bond stays closed. Interfaces
  without a zone stay reachable, as before.
- **A disabled bond is closed.** Its member cards stay down until you enable it.
- **The firewall starts on a high-availability member that has a bond.** Before, it ended at
  every start there.

`sentinel show interfaces` names a bond that is still closed. If the firewall hung during a boot,
or a commit was interrupted, a bond can stay closed although the firewall runs again. The next
`commit` or a reboot opens it.

## Before you upgrade

- **Do you manage the appliance through a bond with a zone?** That bond now stays closed if the
  firewall does not start. Keep the console or an interface without a zone at hand.
- **High-availability members with a bond:** the firewall did not run there. Check the rules
  before you upgrade, since they take effect with 1.1.1. Update one member at a time.
- After a boot, traffic through a bond starts one to two seconds later than with 1.1.0.
- Coming from 1.0.x, read the [1.1.0 release notes](release-notes-1.1.0.md) first. The known
  limitations listed there still apply.
