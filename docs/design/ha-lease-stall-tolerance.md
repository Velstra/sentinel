# HA lease stall tolerance (1.1 follow-up)

Status: 1.0.1 raised the witness-mode defaults to a 1000 ms lease and a 250 ms
exchange budget. This note records what 1.1 should change instead, in Wren and
the agent, so the lease can shrink again without the flapping that the 1.0.1
change addresses.

## The defect 1.0.1 works around

With 1.0.0's 250 ms lease / 80 ms exchange, a member that has no peer to hand
over to (its partner is down) dropped and re-took its VIPs under a new term
whenever any of these stalled for more than about 100–170 ms: the data-plane
agent (its report goes stale after Wren's fixed 100 ms FRESH bound, the request
goes out ineligible, the witness does not renew), Wren's exchange (abandoned
after the I/O budget), or the guest as a whole (CPU steal, a heavy commit, a
blocked journal). Every lapse is correct fencing: once the lease has lapsed the
witness may have granted the peer. On a sole member it is only an outage.

Reproduced deterministically (`checks.ha-pair`, sole-member assertion): the
agent stopped for 300 ms three times while the peer is down gave three
withdrawals and terms 24 → 27 at 250/80, none at 1000/250.

## What 1.0.1 costs

A takeover after a member dies waits up to one lease: about 1 s longer for a
paused or crashed owner. A stopped Wren fences its own data plane after the role
freshness (one exchange budget plus two polls) but the standby is only granted
when the lease ends, so the outage starts early and lasts up to the lease.

## Proposed for 1.1 (Wren and the agent, not Sentinel defaults)

1. **Renew early, retry fast.** Keep the coordinator's 25 ms poll, but when an
   exchange fails or is ineligible, retry immediately rather than at the next
   tick, and treat "remaining lease below two exchange budgets" as urgent. The
   lease then has to outlast a stall, not a stall plus a whole exchange.
2. **Decouple agent staleness from renewal eligibility.** A stale agent report
   (FRESH, 100 ms) should stop *announcing* (no new grant on stale state) but
   not stop *renewing* an authority the member already holds while the agent's
   kernel deadline is still being extended, up to a separate, longer bound
   (e.g. half the lease). A wedged agent is still fenced by its own kernel
   deadline, which is the safety property; the VIPs need not move for a
   100 ms hiccup.
3. **Fence on the deadline, not on role freshness alone.** The data plane fences
   when the role stops being rewritten even though the role's deadline is still
   valid and nobody else can be granted before it ends. Fencing at the deadline
   (which is never later than the witness's lease) keeps safety and removes the
   early-outage half of the 1.0.1 cost.
4. **Measure, then shrink.** With 1–3 in place, re-run the sole-member
   assertion and the `ha-witness-failover` classes at 250/80 and 500/150 and
   choose the shortest lease that holds under a 300 ms agent stall.

Two-node mode kept 250/80 in 1.0.1: its peer timeout (750–1200 ms) must span
four leases inside the data plane's 1500 ms complete-state freshness budget. It
still flaps (measured 2026-11-29: three 300 ms agent stalls on a member whose
peer was down withdrew the VIPs three times, term kept), and 1.0.1 documents it
as a known limit. Item 2 above (decoupling agent staleness from renewing an
authority already held, while the agent's kernel deadline still advances) is
the fix for both modes; two-node needs it most, because it cannot buy stall
tolerance with a longer lease. `checks.ha-two-node` records the current
behaviour (VIP withdrawals printed as KNOWN LIMIT, term must be kept); turn it
into the witness-mode assertion (no withdrawal) when the fix lands.
