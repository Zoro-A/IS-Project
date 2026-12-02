"""Tests for behavioural detection, traffic readers and the live monitor.
Run: python -m pytest -q
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from dgaguard.behaviour import (STATUS_INFECTED, STATUS_LEXICAL, STATUS_NX,  # noqa: E402
                                STATUS_OK, BehaviourTracker)
from dgaguard.detector import Result  # noqa: E402
from dgaguard.domain import is_internet_name, normalise  # noqa: E402
from dgaguard.live import LiveMonitor  # noqa: E402
from dgaguard.sources import analyse_records, read_log, read_pcap  # noqa: E402


class StubDetector:
    """Flags names starting with 'zz' as DGA; no trained models needed."""

    def analyse(self, domains):
        return [Result(domain=d, name=d.split(".")[0], verdict="DGA" if d.startswith("zz") else "legit",
                       score=0.99 if d.startswith("zz") else 0.01, rf_score=0, cnn_score=0,
                       families=[("emotet", 0.9)]) for d in domains]


def _bot(tracker, host, names, *, nx=True, dga=False, start=0.0, step=2.0):
    for i, n in enumerate(names):
        tracker.observe(start + i * step, host, n, nx=nx, dga=dga)
    return start + (len(names) - 1) * step


def test_unknown_tld_and_local_names():
    assert normalise("abcdefgh.test") == ("abcdefgh", "test")
    assert is_internet_name("google.com")
    for local in ("hxqzpwdlkv", "printer.local", "1.1.168.192.in-addr.arpa", "10.0.0.1"):
        assert not is_internet_name(local)


def test_nxdomain_storm_flags_word_based_bot():
    t = BehaviourTracker()
    now = _bot(t, "10.0.0.9", [f"word{i}garden.net" for i in range(15)], nx=True, dga=False)
    status, reasons = t.classify(t.stats("10.0.0.9", now))
    assert status == STATUS_NX
    assert any("NXDOMAIN" in r for r in reasons) and any("regular timing" in r for r in reasons)


def test_both_signals_mean_infected_and_typos_are_ok():
    t = BehaviourTracker()
    now = _bot(t, "bot", [f"zz{i}qx.com" for i in range(12)], nx=True, dga=True)
    assert t.classify(t.stats("bot", now))[0] == STATUS_INFECTED
    _bot(t, "human", [f"site{i}.com" for i in range(30)], nx=False)
    _bot(t, "human", ["gooogle.com", "wikipeida.org"], nx=True, start=100)
    assert t.classify(t.stats("human", 120))[0] == STATUS_OK


def test_without_answers_only_lexical_evidence_counts():
    t = BehaviourTracker()
    now = _bot(t, "h", [f"zz{i}.com" for i in range(5)], nx=None, dga=True)
    status, reasons = t.classify(t.stats("h", now))
    assert status == STATUS_LEXICAL and any("no DNS answers" in r for r in reasons)


def test_window_forgets_old_failures():
    t = BehaviourTracker()
    _bot(t, "h", [f"n{i}.com" for i in range(12)], nx=True, start=0)
    assert t.classify(t.stats("h", 30))[0] == STATUS_NX
    assert t.stats("h", 30 + 601)["nx_domains"] == 0


def test_dnsmasq_log_with_answers(tmp_path):
    p = tmp_path / "pihole.log"
    p.write_text("Nov 23 09:00:00 dnsmasq[1]: query[A] a.example.com from 10.0.0.5\n"
                 "Nov 23 09:00:00 dnsmasq[1]: forwarded a.example.com to 8.8.8.8\n"
                 "Nov 23 09:00:00 dnsmasq[1]: reply a.example.com is NXDOMAIN\n"
                 "Nov 23 09:00:01 dnsmasq[1]: query[A] b.example.com from 10.0.0.5\n"
                 "Nov 23 09:00:01 dnsmasq[1]: reply b.example.com is 1.2.3.4\n")
    ev = read_log(p)
    assert [(e.host, e.domain, e.rcode) for e in ev] == [
        ("10.0.0.5", "a.example.com", "NXDOMAIN"), ("10.0.0.5", "b.example.com", "NOERROR")]
    assert ev[1].ts - ev[0].ts == 1


def _pcap(tmp_path, n_bot=12):
    from scapy.all import DNS, DNSQR, IP, UDP, Ether, wrpcap
    pkts = []
    for i in range(n_bot):
        q = Ether() / IP(src="10.0.0.7", dst="10.0.0.1") / UDP(sport=5000 + i, dport=53) / \
            DNS(id=i, rd=1, qd=DNSQR(qname=f"zz{i}abcxyz.com"))
        a = Ether() / IP(src="10.0.0.1", dst="10.0.0.7") / UDP(sport=53, dport=5000 + i) / \
            DNS(id=i, qr=1, rcode=3, qd=DNSQR(qname=f"zz{i}abcxyz.com"))
        q.time, a.time = 1000.0 + 2 * i, 1000.01 + 2 * i
        pkts += [q, a]
    path = tmp_path / "bot.pcap"
    wrpcap(str(path), pkts)
    return path


def test_pcap_answers_are_matched_and_host_flagged(tmp_path):
    ev = read_pcap(_pcap(tmp_path))
    assert len(ev) == 12 and all(e.rcode == "NXDOMAIN" for e in ev)
    _, hosts = analyse_records(StubDetector(), ev)
    assert hosts.iloc[0].status == STATUS_INFECTED


def test_live_monitor_replay_raises_alert(tmp_path):
    lines = []
    mon = LiveMonitor(StubDetector(), out_dir=tmp_path / "state", printer=lines.append)
    mon.run_replay(_pcap(tmp_path), speed=1000)
    assert mon.status["10.0.0.7"] == STATUS_INFECTED
    assert any("ALERT" in s for s in lines)
    assert (tmp_path / "state" / "state.json").exists()
    assert (tmp_path / "state" / "alerts.jsonl").read_text().strip()


def test_heartbeat_reports_progress(tmp_path):
    lines = []
    mon = LiveMonitor(StubDetector(), printer=lines.append, heartbeat_s=10)
    mon.run_replay(_pcap(tmp_path), speed=1000)
    first = mon.heartbeat()
    assert "12 DNS lookups (+12 new) from 1 host" in first and "12 failed" in first
    assert "(+0 new)" in mon.heartbeat()  # counts only what arrived since the last line


def test_bot_uses_fresh_names_unless_seeded(capsys):
    sys.path.insert(0, str(ROOT / "scripts"))
    import simulate_bot
    assert simulate_bot.bot_names("classic", 5, 1) == simulate_bot.bot_names("classic", 5, 1)
    assert simulate_bot.bot_names("classic", 5, 1) != simulate_bot.bot_names("classic", 5, 2)
    simulate_bot.lookup_os = lambda name: "stub"  # no real DNS lookups in tests
    seeds = set()
    for _ in range(3):
        simulate_bot.main(["--family", "classic", "--count", "1", "--interval", "0"])
        seeds.add(capsys.readouterr().out.split("(seed ")[1].split(";")[0])
    assert len(seeds) > 1
