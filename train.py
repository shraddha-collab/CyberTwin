"""Builds a simulated dataset, trains both models and saves them."""
import joblib
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import classification_report
from features import FEATURES, extract
from twin import ATTACKER, SCENARIOS, simulate

def dataset(seeds):
    parts = []
    for scenario in SCENARIOS:
        for seed in seeds:
            f = extract(simulate(scenario, seed=seed))
            f["label"] = "Normal"
            f.loc[f.Source == ATTACKER, "label"] = scenario
            parts.append(f)
    return pd.concat(parts, ignore_index=True)

if __name__ == "__main__":
    train, test = dataset(range(12)), dataset(range(100, 104))  # separate runs
    rf = RandomForestClassifier(n_estimators=100, class_weight="balanced", random_state=1)
    rf.fit(train[FEATURES], train.label)
    iso = IsolationForest(contamination=0.02, random_state=1)
    iso.fit(train.loc[train.label == "Normal", FEATURES])
    print(classification_report(test.label, rf.predict(test[FEATURES])))
    odd = iso.predict(test[FEATURES]) == -1
    print(f"Isolation Forest: flags {odd[test.label != 'Normal'].mean():.0%} of attacks, "
          f"{odd[test.label == 'Normal'].mean():.0%} of normal traffic")
    joblib.dump({"rf": rf, "iso": iso}, "models.joblib")
    train.to_csv("dataset.csv", index=False)
    simulate("Port scan", seed=7).to_csv("sample_capture.csv", index=False)
