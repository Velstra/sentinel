import importlib.util
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location("flows", Path(__file__).with_name("nat-cps-flows.py"))
assert spec and spec.loader
flows = importlib.util.module_from_spec(spec)
spec.loader.exec_module(flows)

WAN, LAN, CLIENT, SERVER = 40000, 50000, 1000, 9000
NEXT_CLIENT, NEXT_SERVER = 5_000_000, 7_000_000
F, S, R, A, P = 1, 2, 4, 16, 8
DEFAULT, RULE = "dropped_default", "dropped_rule"


def line(t, way, port, flags, seq, ack=0, payload=0):
    return f"{t:.6f} {way} {port} {flags:x} {seq} {ack} {payload}"


def text(lines):
    return "\n".join(["port 9200", *lines, f"end {len(lines)} 0 {len(lines)}"])


def parse(lines):
    return flows.parse(text(list(lines)), 9200)


def opened(c=CLIENT, s=SERVER, t=1.0):
    return [line(t, ">", WAN, S, c), line(t + .01, "<", WAN, S | A, s, c + 1),
            line(t + .02, "<", WAN, A | P, s + 1, c + 5, 35), line(t + .03, "<", WAN, F | A, s + 36, c + 5),
            line(t + .04, ">", WAN, F | A, c + 5, s + 36)]


def passed(lines, later=0.0):
    """What the firewall records of `lines` if it accepts them: the server's packets carry the client's own port there."""
    result = []
    for one in lines:
        t, way, _, *rest = one.split()
        result.append(" ".join([f"{float(t) + later:.6f}", way, str(LAN if way == "<" else WAN), *rest]))
    return result


def judge(server, firewall, default=0, rule=0, **window):
    return flows.explain(parse(server), parse(firewall), {(WAN, DEFAULT): default, (WAN, RULE): rule}, **window)


def because(client=0, server=0, state=0, nobody=0):
    return {"client": client, "server": server, "state": state, "nobody": nobody}


class Explain(unittest.TestCase):
    def test_a_refusal_without_any_reset_is_caused_by_nobody(self):
        late = [line(2.0, "<", WAN, F | A, SERVER + 36, CLIENT + 6)]
        result = judge(opened() + late, passed(opened()), default=1)
        self.assertEqual(result["because"], because(nobody=1))
        self.assertEqual(len(result["unexplained"][WAN]["connections"][0]["packets"]), 6)

    def test_the_servers_first_reset_passes_and_its_second_is_refused(self):
        reset = [line(2.0 + i / 100, "<", WAN, R, SERVER + 37) for i in range(2)]
        firewall = passed(opened() + reset[:1])
        self.assertEqual(judge(opened() + reset, firewall, default=1)["because"], because(server=1))
        self.assertEqual(judge(opened() + reset, firewall, default=2)["because"], because(server=1, nobody=1))
        self.assertEqual(judge(opened() + reset[:1], firewall, default=1)["because"], because(nobody=1))

    def test_a_reset_that_never_reached_the_firewall_explains_nothing(self):
        reset = [line(2.0 + i / 100, "<", WAN, R, SERVER + 37) for i in range(2)]
        self.assertEqual(judge(opened() + reset, passed(opened()), default=1)["because"], because(nobody=1))

    def test_a_reset_lost_behind_the_firewall_explains_what_comes_after_it(self):
        late = [line(2.0, "<", WAN, F | A, SERVER + 36, CLIENT + 6)]
        firewall = passed(opened()) + [line(1.5, ">", WAN, R, CLIENT + 6)]
        self.assertEqual(judge(opened() + late, firewall, default=1)["because"], because(client=1))
        self.assertEqual(judge(opened(), firewall, default=1)["because"], because(nobody=1))

    def test_what_was_sent_before_the_reset_and_reached_the_firewall_after_it_may_be_refused(self):
        # Three packets wait on the way for seconds; the clocks differ as well.
        waiting = [line(2.0 + i, "<", WAN, A, SERVER + 37, CLIENT + 6) for i in range(3)]
        firewall = passed(opened(), later=-100) + passed(waiting[:1], later=-93) + [line(-90.5, ">", WAN, R, CLIENT + 6)]
        self.assertEqual(judge(opened() + waiting, firewall, default=2)["because"], because(client=2))
        self.assertEqual(judge(opened() + waiting, firewall, default=3)["because"], because(client=2, nobody=1))

    def test_a_packet_missing_before_one_that_was_accepted_was_refused_without_a_reason(self):
        late = [line(2.0, "<", WAN, A, SERVER + 37, CLIENT + 6), line(2.1, "<", WAN, F | A, SERVER + 36, CLIENT + 6)]
        firewall = passed(opened() + late[1:]) + [line(3.0, ">", WAN, R, CLIENT + 6)]
        self.assertEqual(judge(opened() + late, firewall, default=1)["because"], because(nobody=1))

    def test_a_repeated_syn_ack_may_be_refused_by_state_after_the_clients_fin(self):
        again = [line(3.0, "<", WAN, S | A, SERVER, CLIENT + 1)]
        begun = opened()[:2]
        fin = [line(2.0, ">", WAN, F | A, CLIENT + 5, SERVER + 1)]
        self.assertEqual(judge(begun + again, passed(begun) + fin, rule=1)["because"], because(state=1))
        self.assertEqual(judge(begun + again, passed(begun), rule=1)["because"], because(nobody=1))
        self.assertEqual(judge(begun + again, passed(begun) + fin, default=1)["because"], because(nobody=1))
        other = [line(3.0, "<", WAN, A, SERVER + 1, CLIENT + 6)]
        self.assertEqual(judge(begun + other, passed(begun) + fin, rule=1)["because"], because(nobody=1))

    def test_the_previous_connection_may_be_refused_by_state_once_the_next_has_begun(self):
        late = [line(3.1, "<", WAN, F | A, SERVER + 36, CLIENT + 5)]
        # The SYN of the next connection is lost behind the firewall.
        firewall = passed(opened()) + [line(3.0, ">", WAN, S, NEXT_CLIENT)]
        self.assertEqual(judge(opened() + late, firewall, rule=1)["because"], because(state=1))
        self.assertEqual(judge(opened() + late, passed(opened()), rule=1)["because"], because(nobody=1))

    def test_one_packet_explains_one_refusal_and_not_one_of_each_kind(self):
        late = [line(4.0, "<", WAN, F | A, SERVER + 36, CLIENT + 5)]
        firewall = passed(opened()) + [line(2.0, ">", WAN, R, CLIENT + 6), line(3.0, ">", WAN, S, NEXT_CLIENT)]
        for default, rule, nobody in ((1, 0, 0), (0, 1, 0), (1, 1, 1)):
            self.assertEqual(judge(opened() + late, firewall, default=default, rule=rule)["because"]["nobody"], nobody)

    def test_a_reset_of_the_previous_connection_does_not_explain_a_refusal_on_the_next(self):
        reset = [line(3.005, ">", WAN, R, CLIENT + 6)]
        begun = opened(NEXT_CLIENT, NEXT_SERVER, 3.0)[:2]
        self.assertEqual(judge(opened() + begun, passed(opened() + begun[:1]) + reset, default=1)["because"], because(nobody=1))

    def test_an_accepted_packet_that_does_not_line_up_is_reported(self):
        late = [line(2.0, "<", WAN, A, SERVER + 37, CLIENT + 6), line(2.1, "<", WAN, F | A, SERVER + 36, CLIENT + 6)]
        good = passed(opened() + late)
        self.assertEqual(judge(opened() + late, good)["unmatched"], [])
        turned = judge(opened() + late, good[:-2] + [good[-1], good[-2]])["unmatched"]
        self.assertEqual([p["flags"] for p in turned], [A])
        never_sent = judge(opened() + late, good + passed([line(2.2, "<", WAN, A, SERVER + 99, CLIENT + 6)]))["unmatched"]
        self.assertEqual([p["seq"] for p in never_sent], [SERVER + 99])

    def test_sequence_numbers_wrap(self):
        top = (1 << 32) - 3
        server = [line(1.0, ">", WAN, S, CLIENT), line(1.1, "<", WAN, S | A, top, CLIENT + 1),
                  line(1.2, "<", WAN, R, 20), line(1.3, "<", WAN, R, 20)]
        self.assertEqual(judge(server, passed(server[:3]), default=1)["because"], because(server=1))

    def test_a_connection_from_before_the_recording_explains_nothing_without_a_reset(self):
        self.assertEqual(judge([line(1.0, "<", WAN, A | P, 77, 88, 35)], [], default=1)["because"], because(nobody=1))

    def test_a_refusal_on_an_unknown_port_or_for_another_reason_is_caused_by_nobody(self):
        self.assertEqual(judge([], [], default=2)["because"], because(nobody=2))
        result = flows.explain(parse(opened()), parse(passed(opened())), {(WAN, "malformed"): 1})
        self.assertEqual(result["because"], because(nobody=1))

    def test_only_what_the_server_sent_in_the_phase_explains_a_refusal_in_it(self):
        reset = [line(t, "<", WAN, R, SERVER + 37) for t in (2.0, 50.0)]
        firewall = passed(opened() + reset[:1])
        self.assertEqual(judge(opened() + reset, firewall, default=1, until=40.0)["because"], because(nobody=1))
        late = judge(opened() + reset, firewall, default=1, since=40.0)
        self.assertEqual((late["because"], late["refusable"]), (because(server=1), {DEFAULT: 1, RULE: 0}))

    def test_only_ports_without_a_reset_are_still_held(self):
        server, firewall = parse(opened()), parse(passed(opened()))
        self.assertEqual(flows.ports_held(server, firewall, 60.0, 120), 1)
        self.assertEqual(flows.ports_held(server, firewall, 200.0, 120), 0)
        reset = [line(2.0, "<", WAN, R, SERVER + 37)]
        self.assertEqual(flows.ports_held(parse(opened() + reset), parse(passed(opened() + reset)), 60.0, 120), 0)

    def test_fins_that_did_not_leave_the_firewall_are_counted(self):
        sent = [line(t, ">", LAN, F | A, CLIENT + 5, SERVER + 36) for t in (1.0, 2.0, 3.0)]
        left = [line(2.1, ">", WAN, F | A, CLIENT + 5, SERVER + 36)]
        self.assertEqual(flows.fins_lost_before(parse(sent), parse(left)), 2)

    def test_an_incomplete_recording_is_refused(self):
        good = text(opened())
        for bad in (good.replace("end 5 0 5", "end 6 1 5"), good.replace("end 5 0 5", "end 6 0 6"),
                    good.rsplit("\n", 1)[0], good.replace("port 9200", "port 1")):
            with self.assertRaisesRegex(ValueError, "capture incomplete"):
                flows.parse(bad, 9200)


if __name__ == "__main__":
    unittest.main()
