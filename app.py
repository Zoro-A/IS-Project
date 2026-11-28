"""DGA-Guard dashboard.  Run with:  streamlit run app.py"""
from __future__ import annotations

import datetime as dt
import json
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import joblib
import pandas as pd
import streamlit as st

from dgaguard.attack import classic_dga
from dgaguard.detector import Detector
from dgaguard.sources import analyse_records, read_any

ROOT = Path(__file__).resolve().parent
REPORTS = ROOT / "reports"

st.set_page_config(page_title="DGA-Guard", layout="wide")
st.markdown("""
<style>
.block-container {padding-top: 2rem; max-width: 1200px;}
.verdict {display:inline-block; padding:2px 10px; border-radius:6px; font-weight:600; font-size:0.85rem;}
.v-dga {background:#fde8e8; color:#a4161a;} .v-legit {background:#e3f4ec; color:#0b6b46;}
.v-invalid {background:#eeeeec; color:#52514e;}
.dom {font-family: ui-monospace, Consolas, monospace; font-size:1.05rem; font-weight:600;}
</style>""", unsafe_allow_html=True)


@st.cache_resource
def detector() -> Detector:
    return Detector()


@st.cache_resource
def smart_dga():
    p = ROOT / "models" / "markov_dga.joblib"
    return joblib.load(p) if p.exists() else None


def badge(verdict: str) -> str:
    cls = {"DGA": "v-dga", "legit": "v-legit"}.get(verdict, "v-invalid")
    text = {"DGA": "DGA / botnet", "legit": "Legitimate"}.get(verdict, "Invalid")
    return f'<span class="verdict {cls}">{text}</span>'


def result_card(r):
    with st.container(border=True):
        c1, c2, c3 = st.columns([2.2, 1.4, 2])
        c1.markdown(f'<div class="dom">{r.domain or "(empty)"}</div>{badge(r.verdict)}',
                    unsafe_allow_html=True)
        c1.caption(f"Registered name analysed: `{r.name}`" if r.name else "")
        c2.metric("DGA score", f"{r.score:.0%}")
        c2.caption(f"Random Forest {r.rf_score:.0%} · CNN {r.cnn_score:.0%}")
        if r.verdict == "DGA" and r.families:
            c3.markdown("**Most likely family**")
            for fam, p in r.families:
                c3.progress(min(max(p, 0.0), 1.0), text=f"{fam} · {p:.0%}")
        elif r.verdict == "legit":
            c3.markdown("**No botnet family matched**")
            c3.caption("The name looks like a human-chosen domain.")
        if r.reasons and r.verdict == "DGA":
            st.caption("Why flagged: " + " · ".join(r.reasons))
        elif r.reasons and r.verdict == "legit":
            st.caption("Unusual traits, not enough to flag: " + " · ".join(r.reasons))


def results_table(df: pd.DataFrame):
    st.dataframe(
        df, hide_index=True, width="stretch",
        column_config={
            "score": st.column_config.ProgressColumn("DGA score", min_value=0, max_value=1, format="%.2f"),
            "family_prob": st.column_config.NumberColumn("family prob.", format="%.2f"),
            "nx_share": st.column_config.ProgressColumn("NXDOMAIN share", min_value=0, max_value=1,
                                                        format="%.2f"),
            "nx_domains": st.column_config.NumberColumn("NXDOMAIN names"),
            "dga_domains": st.column_config.NumberColumn("DGA-like names"),
        })


# ---------------------------------------------------------------- live monitor helpers
LIVE = ROOT / "live_state"


def _monitor_proc():
    p = st.session_state.get("monitor_proc")
    return p if p is not None and p.poll() is None else None


def _stop_monitor():
    p = _monitor_proc()
    if p is not None:
        p.terminate()
        try:
            p.wait(timeout=5)
        except subprocess.TimeoutExpired:
            p.kill()
    st.session_state.pop("monitor_proc", None)


def _start_monitor(extra: list[str]):
    _stop_monitor()
    LIVE.mkdir(exist_ok=True)
    (LIVE / "state.json").unlink(missing_ok=True)
    log = open(LIVE / "monitor.log", "w")
    st.session_state["monitor_proc"] = subprocess.Popen(
        [sys.executable, str(ROOT / "monitor.py"), "--out", str(LIVE), "--quiet", *extra],
        cwd=ROOT, stdout=log, stderr=subprocess.STDOUT)


@st.fragment(run_every=2)
def live_view():
    state_file = LIVE / "state.json"
    proc = _monitor_proc()
    if not state_file.exists():
        if proc is None and (LIVE / "monitor.log").exists():
            tail = (LIVE / "monitor.log").read_text(errors="ignore").strip().splitlines()[-6:]
            if tail:
                st.code("\n".join(tail), language=None)
        st.info("No monitor running yet. Start one above, or run `python monitor.py` in a terminal.")
        return
    try:
        s = json.loads(state_file.read_text())
    except (json.JSONDecodeError, OSError):
        return  # file is being replaced; next refresh picks it up
    age = time.time() - s["updated"]
    running = "running" if proc is not None or age < 5 else "stopped"
    st.caption(f"{s['source']} · {running} · capture clock {s['capture_time']} · "
               f"updated {age:.0f} s ago")
    c = s["counts"]
    hosts = pd.DataFrame(s["hosts"])
    flagged = hosts[hosts.status != "ok"] if not hosts.empty else hosts
    m = st.columns(4)
    m[0].metric("DNS queries", f"{c.get('queries', 0):,}")
    m[1].metric("NXDOMAIN answers", f"{c.get('nxdomain', 0):,}")
    m[2].metric("DGA-like names", f"{len(s['flagged'])}")
    m[3].metric("Hosts flagged", f"{len(flagged)} / {len(hosts)}")
    for a in reversed(s["alerts"][-5:]):
        clock = dt.datetime.fromtimestamp(a["time"]).strftime("%H:%M:%S")
        fam = f" · likely family: {a['likely_family']}" if a["likely_family"] else ""
        box = st.error if a["status"] == "INFECTED" else st.warning
        box(f"**{clock} · {a['host']} · {a['status']}**{fam}\n\n" + "\n".join(f"- {r}" for r in a["reasons"]))
    if not hosts.empty:
        st.markdown("**Hosts** (counts since monitoring started; `burst_now` = new names in the last 60 s)")
        results_table(hosts.sort_values(["status", "dga_domains"], ascending=[True, False]))
    if s["flagged"]:
        st.markdown("**Latest DGA-like names**")
        recent = pd.DataFrame(s["flagged"][-15:][::-1])
        recent["time"] = recent.time.map(lambda t: dt.datetime.fromtimestamp(t).strftime("%H:%M:%S"))
        results_table(recent)


st.title("DGA-Guard")
st.caption("Machine-learning detection of botnet domains created by Domain Generation Algorithms (DGAs).")

tab_check, tab_scan, tab_live, tab_how, tab_report = st.tabs(
    ["Check domains", "Scan DNS traffic", "Live monitor", "How DGAs work", "Model report"])

# ---------------------------------------------------------------- check
with tab_check:
    text = st.text_area("Domains or URLs, one per line",
                        "google.com\nwww.dawn.com\nxjkq8vze2lpa.com\nmvtqrbx7oeqhz.net\nsunflowerbridge.com",
                        height=150)
    domains = [d.strip() for d in text.splitlines() if d.strip()]
    if st.button("Analyse", type="primary") and domains:
        results = detector().analyse(domains)
        n_dga = sum(r.verdict == "DGA" for r in results)
        st.markdown(f"**{n_dga} of {len(results)}** flagged as DGA.")
        if len(results) <= 12:
            for r in results:
                result_card(r)
        else:
            results_table(pd.DataFrame([{
                "verdict": r.verdict, "score": r.score, "domain": r.domain,
                "likely_family": r.families[0][0] if r.verdict == "DGA" and r.families else "",
                "reasons": "; ".join(r.reasons)} for r in results]))

# ---------------------------------------------------------------- scan
with tab_scan:
    st.write("Upload a packet capture (`.pcap`, `.pcapng`) or a DNS server log. DGA-Guard extracts "
             "every DNS query, scores each domain, and flags hosts that look infected.")
    up = st.file_uploader("Capture or log file", type=["pcap", "pcapng", "cap", "log", "txt", "csv"])
    demo = st.button("Use the demo office capture")
    path = None
    if up is not None:
        tmp = Path(tempfile.gettempdir()) / f"dgaguard_upload{Path(up.name).suffix}"
        tmp.write_bytes(up.getvalue())
        path = tmp
    elif demo:
        path = ROOT / "samples" / "demo_capture.pcap"
    if path is not None:
        with st.spinner("Reading DNS queries and scoring domains ..."):
            records = read_any(path)
            doms, hosts = analyse_records(detector(), records)
        if doms.empty:
            st.warning("No DNS queries found in that file.")
        else:
            infected = hosts[hosts.status != "ok"]
            for h in infected.itertuples():
                box = st.error if h.status == "INFECTED" else st.warning
                box(f"**{h.host} · {h.status}**" + (f" · likely family: {h.likely_family}" if h.likely_family else "")
                    + "\n\n" + "\n".join(f"- {r}" for r in h.reasons.split("; ") if r))
            c1, c2, c3 = st.columns(3)
            c1.metric("DNS queries", f"{len(records):,}")
            c2.metric("Unique domains flagged", f"{(doms.verdict == 'DGA').sum()} / {len(doms)}")
            c3.metric("Hosts suspected infected", f"{len(infected)} / {len(hosts)}")
            st.subheader("Hosts")
            results_table(hosts)
            st.subheader("Flagged domains")
            results_table(doms[doms.verdict == "DGA"].drop(columns=["verdict"]))
            with st.expander("All domains"):
                results_table(doms)
            st.download_button("Download report (JSON)", json.dumps(
                {"hosts": hosts.to_dict("records"), "domains": doms.to_dict("records")},
                indent=2, default=str), file_name="dga_guard_report.json")

# ---------------------------------------------------------------- live
with tab_live:
    st.write("Watches DNS traffic as it happens. Each host is judged two ways: the **names** it looks up "
             "(the ML models) and its **behaviour**: a bot hunting for its command server gets "
             "*NXDOMAIN* (no such domain) again and again, in bursts. Behaviour catches word-based DGAs "
             "that look like normal names.")
    b = st.columns([1.3, 1.3, 1, 3])
    if b[0].button("Start demo replay", type="primary", help="Replays samples/demo_capture.pcap at 30x speed"):
        _start_monitor(["--replay", str(ROOT / "samples" / "demo_capture.pcap"), "--speed", "30"])
    if b[1].button("Start live capture", help="Needs Npcap and an Administrator terminal for the dashboard"):
        _start_monitor([])
    if b[2].button("Stop"):
        _stop_monitor()
    b[3].caption("Simulate an infected PC safely while capturing: "
                 "`python scripts/simulate_bot.py --family suppobox`")
    live_view()

# ---------------------------------------------------------------- how
with tab_how:
    st.write("A DGA lets malware and its operator independently compute the same list of "
             "domains for each day. The operator registers one; the bots try them all. "
             "Blocklists can't keep up because tomorrow's list is entirely new.")
    day = st.date_input("Pick a date", dt.date.today())
    c1, c2 = st.columns(2)
    with c1:
        st.markdown("**Classic DGA** (random letters, seeded by date)")
        today, tomorrow = classic_dga(day, 8), classic_dga(day + dt.timedelta(days=1), 8)
        res = {r.domain: r for r in detector().analyse(today + tomorrow)}
        st.dataframe(pd.DataFrame({
            f"{day:%d %b}": today, "score": [res[d].score for d in today],
            f"{day + dt.timedelta(days=1):%d %b}": tomorrow,
            "score ": [res[d].score for d in tomorrow]}), hide_index=True, width="stretch")
        st.caption("Same date gives the same list every time: that is how bot and operator agree.")
    with c2:
        gen = smart_dga()
        st.markdown("**Smart DGA** (mimics letter patterns of real domains)")
        if gen is None:
            st.info("Run `python scripts/experiments.py` to build the smart-DGA demo.")
        else:
            smart = gen.domains_for_date(day, 8)
            res = detector().analyse(smart)
            st.dataframe(pd.DataFrame({"domain": smart, "score": [r.score for r in res],
                                       "verdict": [r.verdict for r in res]}),
                         hide_index=True, width="stretch")
            st.caption("Pronounceable random names are much harder to catch. "
                       "See the Model report for the full evasion experiment.")

# ---------------------------------------------------------------- report
with tab_report:
    mfile, efile = REPORTS / "metrics.json", REPORTS / "experiments.json"
    if not mfile.exists():
        st.info("Run `python scripts/train.py` to generate the report.")
    else:
        m = json.loads(mfile.read_text())
        b, f = m["binary"]["ensemble"], m["family"]["ensemble"]
        fp = m["fresh_benign_false_positive_rate"]
        c = st.columns(5)
        c[0].metric("Accuracy", f"{b['accuracy']:.2%}")
        c[1].metric("Detection rate", f"{b['recall']:.2%}")
        c[2].metric("False alarms (test)", f"{b['false_positive_rate']:.2%}")
        c[3].metric("False alarms (new sites)", f"{fp['tranco_top_10k']['ensemble']:.2%}",
                    help="Tranco top-10k sites that never appear in the training data")
        c[4].metric("Family accuracy", f"{f['accuracy']:.2%}")
        rows = [{"model": k.replace("_", " ").title(), **{kk: round(vv, 4) for kk, vv in v.items()}}
                for k, v in m["binary"].items()]
        st.dataframe(pd.DataFrame(rows), hide_index=True, width="stretch")
        g1, g2 = st.columns(2)
        g1.image(str(REPORTS / "figures" / "roc.png"))
        g2.image(str(REPORTS / "figures" / "family_recall.png"))
        g1.image(str(REPORTS / "figures" / "feature_importance.png"))
        g2.image(str(REPORTS / "figures" / "family_confusion.png"))
        if efile.exists():
            st.subheader("Security experiments")
            e1, e2 = st.columns(2)
            e1.image(str(REPORTS / "figures" / "unseen_families.png"))
            e2.image(str(REPORTS / "figures" / "evasion_attack.png"))
