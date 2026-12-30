import joblib
import pandas as pd
import streamlit as st
from features import FEATURES, extract
from twin import DEFENCES, SCENARIOS, defend, simulate

st.set_page_config(page_title="AI network security twin", layout="wide")

@st.cache_resource
def models():
    return joblib.load("models.joblib")

def detect(packets):
    f = extract(packets)
    if f.empty:
        return f.assign(prediction=[], anomaly=[])
    m = models()
    f["prediction"] = m["rf"].predict(f[FEATURES])
    f["anomaly"] = m["iso"].predict(f[FEATURES]) == -1
    return f

def show(packets, f):
    a, b, c, d = st.columns(4)
    a.metric("Packets", len(packets))
    b.metric("Sources", packets.Source.nunique())
    c.metric("Attack windows", int((f.prediction != "Normal").sum()))
    d.metric("Anomalous windows", int(f.anomaly.sum()))
    st.subheader("Packets per 5 seconds")
    st.line_chart(f.pivot_table(index="window", columns="Source", values="packets", aggfunc="sum").fillna(0))
    st.subheader("Detected classes")
    st.bar_chart(f.prediction.value_counts())
    st.subheader("Suspicious activity")
    bad = f[(f.prediction != "Normal") | f.anomaly]
    if bad.empty:
        st.success("No suspicious activity found.")
    else:
        st.dataframe(bad, hide_index=True)

page = st.sidebar.radio("Page", ["Analyse capture", "Digital twin"])
st.title(page)

if page == "Analyse capture":
    file = st.file_uploader("Upload a Wireshark CSV export", type="csv")
    if file:
        try:
            packets = pd.read_csv(file, encoding_errors="replace")
            f = detect(packets)
            if f.empty:
                st.warning("No usable packets in this file.")
            else:
                show(packets, f)
                st.download_button("Download results", f.to_csv(index=False), "results.csv")
        except ValueError as e:
            st.error(str(e))
    else:
        st.info("No capture yet? Upload sample_capture.csv from the project folder.")
else:
    scenario = st.selectbox("Scenario", SCENARIOS, index=1)
    defence = st.selectbox("Defence", DEFENCES)
    seconds = st.slider("Duration (seconds)", 30, 180, 60, 10)
    before = simulate(scenario, seconds, seed=42)
    after = defend(before, defence)
    x, y = st.columns(2)
    x.metric("Packets reaching server", len(after), len(after) - len(before), delta_color="off")
    y.metric("Dropped", f"{1 - len(after) / len(before):.0%}")
    show(after, detect(after))
