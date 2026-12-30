"""Digital twin: a small virtual network that produces traffic and applies defences."""
import numpy as np
import pandas as pd

SERVER = "10.0.0.10"
CLIENTS = [f"10.0.0.{i}" for i in range(21, 27)]
ATTACKER = "10.0.0.99"
SCENARIOS = ["Normal", "Port scan", "SYN flood", "UDP flood"]
DEFENCES = ["None", "Block attacker", "Rate limit"]

def simulate(scenario="Normal", seconds=60, seed=0):
    rng = np.random.default_rng(seed)
    rows = []
    def add(t, src, dst, proto, length, info):
        rows.append((t, src, dst, proto, int(length), info))
    for sec in range(seconds):
        for c in CLIENTS:
            for _ in range(rng.poisson(3)):
                udp = rng.random() < 0.2
                port = 53 if udp else int(rng.choice([80, 443]))
                flag = "[SYN]" if not udp and rng.random() < 0.08 else "[ACK]"
                add(sec + rng.random(), c, SERVER, "UDP" if udp else "TCP",
                    rng.integers(60, 1400), f"{rng.integers(40000, 60000)} > {port} {'' if udp else flag}")
        # attack runs through the middle of the capture
        if scenario == "Normal" or not seconds // 4 <= sec < 3 * seconds // 4:
            continue
        for _ in range(int(rng.integers(40, 120))):
            t = sec + rng.random()
            if scenario == "Port scan":
                add(t, ATTACKER, SERVER, "TCP", 60, f"44444 > {rng.integers(1, 1025)} [SYN]")
            elif scenario == "SYN flood":
                add(t, ATTACKER, SERVER, "TCP", 60, f"{rng.integers(1024, 65000)} > 80 [SYN]")
            else:
                add(t, ATTACKER, SERVER, "UDP", rng.integers(900, 1400), "5555 > 9999")
    cols = ["Time", "Source", "Destination", "Protocol", "Length", "Info"]
    return pd.DataFrame(rows, columns=cols).sort_values("Time", ignore_index=True)

def defend(packets, defence, limit=10):
    if defence == "Block attacker":
        return packets[packets.Source != ATTACKER]
    if defence == "Rate limit":  # at most `limit` packets per source per second
        rank = packets.groupby([packets.Source, packets.Time.astype(int)]).cumcount()
        return packets[rank < limit]
    return packets
