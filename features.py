"""Turns Wireshark-style packet rows into one feature row per source IP per 5 s."""
import pandas as pd

WINDOW = 5
FEATURES = ["packets", "bytes", "avg_len", "unique_dst", "unique_ports",
            "syn_ratio", "udp_ratio", "icmp_ratio"]
REQUIRED = ["Time", "Source", "Destination", "Protocol", "Length", "Info"]

def extract(df):
    missing = [c for c in REQUIRED if c not in df.columns]
    if missing:
        raise ValueError(f"CSV is missing columns: {', '.join(missing)}")
    d = df[REQUIRED].dropna(subset=["Time", "Source", "Destination"]).copy()
    t = pd.to_numeric(d["Time"], errors="coerce")
    if t.isna().all():  # date/time display format
        stamp = pd.to_datetime(d["Time"], errors="coerce")
        t = (stamp - stamp.min()).dt.total_seconds()
    d["window"] = t // WINDOW
    info = d["Info"].fillna("").astype(str)
    d["port"] = info.str.extract(r"\d+\s*(?:>|→)\s*(\d+)")[0]
    d["syn"] = info.str.contains("[SYN]", regex=False)
    proto = d["Protocol"].astype(str).str.upper()
    d["udp"] = proto.isin(["UDP", "DNS", "QUIC", "MDNS", "SSDP"])
    d["icmp"] = proto.str.startswith("ICMP")
    d["Length"] = pd.to_numeric(d["Length"], errors="coerce").fillna(0)
    return d.groupby(["window", "Source"]).agg(
        packets=("Length", "size"), bytes=("Length", "sum"),
        avg_len=("Length", "mean"), unique_dst=("Destination", "nunique"),
        unique_ports=("port", "nunique"), syn_ratio=("syn", "mean"),
        udp_ratio=("udp", "mean"), icmp_ratio=("icmp", "mean"),
    ).reset_index()
