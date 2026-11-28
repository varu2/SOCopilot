import sqlite3
import sys
from datetime import datetime
from pathlib import Path

import pandas as pd
import streamlit as st

# Make the scripts in src/ importable from the app folder
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from config import DB_PATH, DATASET  # noqa: E402
from enrichment import load_alerts, load_lookups, enrich_alert  # noqa: E402
from evaluate import load_labels, load_results, POSITIVE  # noqa: E402
from compare_runs import score  # noqa: E402

st.set_page_config(page_title="SOCopilot", layout="wide")

VERDICT_TEXT = {"true_positive": "Threat", "false_positive": "Benign"}
VERDICT_COLOR = {"true_positive": "red", "false_positive": "green"}


# ---------- data helpers ----------
def db():
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        """CREATE TABLE IF NOT EXISTS reviews (
            run_id TEXT, alert_id TEXT, agrees_with_ai INTEGER, final_verdict TEXT,
            note TEXT, reviewed_at TEXT, PRIMARY KEY (run_id, alert_id))"""
    )
    return conn


def list_runs():
    conn = db()
    try:
        rows = conn.execute(
            "SELECT run_id FROM triage_results WHERE error IS NULL "
            "GROUP BY run_id ORDER BY MIN(created_at) DESC"
        ).fetchall()
    except sqlite3.OperationalError:  # table does not exist yet
        rows = []
    conn.close()
    return [r[0] for r in rows]


def get_results(run_id):
    conn = db()
    results = load_results(conn, run_id)
    conn.close()
    return results


def get_reviews(run_id):
    conn = db()
    rows = conn.execute(
        "SELECT alert_id, agrees_with_ai, final_verdict, note FROM reviews WHERE run_id = ?",
        (run_id,),
    ).fetchall()
    conn.close()
    return {r[0]: {"agrees": bool(r[1]), "final": r[2], "note": r[3] or ""} for r in rows}


def save_review(run_id, alert_id, agrees, final, note):
    conn = db()
    conn.execute(
        "INSERT OR REPLACE INTO reviews VALUES (?, ?, ?, ?, ?, ?)",
        (run_id, alert_id, int(agrees), final, note,
         datetime.now().isoformat(timespec="seconds")),
    )
    conn.commit()
    conn.close()


@st.cache_data
def load_static():
    return load_alerts(), load_lookups(), load_labels()


def confusion(labels, results):
    tp = fp = fn = tn = 0
    for aid, truth in labels.items():
        r = results.get(aid)
        if not r:
            continue
        actual = truth["label"] == POSITIVE
        pred = r["verdict"] == POSITIVE
        tp += actual and pred
        fn += actual and not pred
        fp += (not actual) and pred
        tn += (not actual) and (not pred)
    return int(tp), int(fp), int(fn), int(tn)


def show_dict(d):
    for key, value in d.items():
        st.markdown(f"- **{key.replace('_', ' ')}:** {value}")


# ---------- page ----------
alerts_list, lookups, labels = load_static()
alerts = {a["alert_id"]: a for a in alerts_list}

st.title("SOCopilot")
st.caption("AI-assisted first-pass triage of SOC alerts. The analyst makes the final decision.")

runs = list_runs()
if not runs:
    st.warning("No triage results found. Run `py src/run_batch.py` first.")
    st.stop()

with st.sidebar:
    st.header("Settings")
    run_id = st.selectbox("Triage run", runs)
    st.caption(f"Dataset: {DATASET}")

results = get_results(run_id)
reviews = get_reviews(run_id)

with st.sidebar:
    st.header("Review progress")
    st.metric("Alerts reviewed", f"{len(reviews)} / {len(results)}")
    st.metric("Disagreed with AI", sum(1 for r in reviews.values() if not r["agrees"]))

tab_triage, tab_eval = st.tabs(["Alert triage", "Evaluation"])

# ---------- tab 1: triage ----------
with tab_triage:
    left, right = st.columns([1, 2])

    with left:
        view = st.radio(
            "Show", ["All", "AI: threat", "AI: benign", "Not yet reviewed"]
        )
        ids = sorted(results)
        if view == "AI: threat":
            ids = [i for i in ids if results[i]["verdict"] == POSITIVE]
        elif view == "AI: benign":
            ids = [i for i in ids if results[i]["verdict"] != POSITIVE]
        elif view == "Not yet reviewed":
            ids = [i for i in ids if i not in reviews]

        def fmt(aid):
            r = results[aid]
            mark = "reviewed" if aid in reviews else "new"
            return f"{aid} | {VERDICT_TEXT[r['verdict']]} | {r['severity']} | {mark}"

        selected = None
        if ids:
            with st.container(height=520):
                selected = st.radio(
                    "Alerts", ids, format_func=fmt, label_visibility="collapsed"
                )
        else:
            st.info("No alerts match this filter.")

    with right:
        if "saved_msg" in st.session_state:
            st.success(st.session_state.pop("saved_msg"))

        if selected:
            a = alerts[selected]
            r = results[selected]
            enriched = enrich_alert(a, lookups)

            st.subheader(f"{a['alert_id']} - {a['rule_name']}")
            st.caption(a["timestamp"])
            st.write(a["description"])

            c1, c2 = st.columns(2)
            with c1:
                st.markdown("##### Alert details")
                show_dict({k: v for k, v in a.items()
                           if k not in ("alert_id", "timestamp", "rule_name", "description")})
            with c2:
                st.markdown("##### Context")
                st.markdown("**User**")
                show_dict(enriched["user_context"])
                st.markdown("**Destination asset**")
                show_dict(enriched["asset_context"])
                st.markdown("**Source IP**")
                show_dict(enriched["source_ip_context"])

            st.divider()
            st.markdown(f"### AI triage: :{VERDICT_COLOR[r['verdict']]}[{VERDICT_TEXT[r['verdict']]}]")
            m1, m2, m3 = st.columns(3)
            m1.metric("Severity", r["severity"])
            m2.metric("Confidence", f"{r['confidence']}%")
            m3.metric("MITRE technique", r["mitre_technique"])
            st.markdown("**Reasoning**")
            st.write(r["reasoning"])
            st.markdown("**Recommended action**")
            st.write(r["recommended_action"])

            st.divider()
            st.markdown("### Analyst review")
            existing = reviews.get(selected)
            with st.form(f"review_{run_id}_{selected}"):
                choice = st.radio(
                    "Your decision",
                    ["Agree with AI", "Disagree with AI"],
                    index=1 if existing and not existing["agrees"] else 0,
                    horizontal=True,
                )
                note = st.text_area(
                    "Note (optional)", value=existing["note"] if existing else ""
                )
                submitted = st.form_submit_button("Save review")

            if submitted:
                agrees = choice == "Agree with AI"
                other = "false_positive" if r["verdict"] == POSITIVE else "true_positive"
                final = r["verdict"] if agrees else other
                save_review(run_id, selected, agrees, final, note)
                st.session_state["saved_msg"] = (
                    f"Review saved for {selected}. Final verdict: {VERDICT_TEXT[final]}."
                )
                st.rerun()

# ---------- tab 2: evaluation ----------
with tab_eval:
    st.caption(
        "For evaluators: compares AI results with the answer key. "
        "Analysts do not see the answer key."
    )

    tp, fp, fn, tn = confusion(labels, results)
    n, acc, prec, rec, f1, sev, mex, mtot = score(labels, results)

    st.markdown(f"#### Selected run: {run_id}")
    k1, k2, k3, k4 = st.columns(4)
    k1.metric("Accuracy", f"{acc:.1%}")
    k2.metric("Precision", f"{prec:.1%}")
    k3.metric("Recall", f"{rec:.1%}")
    k4.metric("F1-score", f"{f1:.1%}")
    st.caption(f"Severity exact match: {sev}/{n}   |   MITRE exact match: {mex}/{mtot} (real threats only)")

    st.markdown("**Confusion matrix** (positive = real threat)")
    st.dataframe(
        pd.DataFrame(
            [[tp, fn], [fp, tn]],
            index=["Actual threat", "Actual benign"],
            columns=["AI: threat", "AI: benign"],
        )
    )

    wrong = [
        (aid, t) for aid, t in labels.items()
        if aid in results and (t["label"] == POSITIVE) != (results[aid]["verdict"] == POSITIVE)
    ]
    st.markdown(f"**Wrong verdicts:** {len(wrong)}")
    for aid, t in wrong:
        with st.expander(f"{aid}: truth = {t['label']}, AI = {results[aid]['verdict']}"):
            st.write(f"Scenario: {t['scenario']}")
            st.write(f"AI reasoning: {results[aid]['reasoning']}")

    st.markdown("#### All runs")
    conn = db()
    rows = []
    for rid in reversed(runs):  # oldest first
        res = load_results(conn, rid)
        rn, racc, rp, rr, rf1, rsev, rmex, rmtot = score(labels, res)
        rows.append({
            "run": rid, "alerts": rn, "accuracy": f"{racc:.1%}", "precision": f"{rp:.1%}",
            "recall": f"{rr:.1%}", "F1": f"{rf1:.1%}",
            "severity": f"{rsev}/{rn}", "MITRE": f"{rmex}/{rmtot}",
        })
    conn.close()
    st.dataframe(pd.DataFrame(rows), hide_index=True)

    st.markdown("#### Human review outcome")
    if reviews:
        rev_rows = []
        for aid, rv in sorted(reviews.items()):
            truth = labels.get(aid, {}).get("label")
            rev_rows.append({
                "alert": aid,
                "AI verdict": results[aid]["verdict"] if aid in results else "",
                "analyst agreed": "yes" if rv["agrees"] else "no",
                "final verdict": rv["final"],
                "answer key": truth or "",
                "note": rv["note"],
            })
        st.dataframe(pd.DataFrame(rev_rows), hide_index=True)
    else:
        st.info("No reviews saved yet for this run.")
