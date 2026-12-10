"""Calculează statisticile și generează graficele pentru latență și handshake TLS."""

import argparse
import json
import sys
from pathlib import Path

import matplotlib
import numpy as np
import pandas as pd

from .experiment import RESULTS

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.ticker import LogLocator, StrMethodFormatter

TRANSPORTS = {"ws": "WS", "tls12": "WSS / TLS 1.2", "tls13": "WSS / TLS 1.3"}
TLS_LABELS = {"tls12": "TLS 1.2", "tls13": "TLS 1.3"}
PALETTE = {"ws": "#355c88", "tls12": "#187765", "tls13": "#a84f27"}
FIGURE_TITLES = json.loads(Path(__file__).with_name("figure_titles.json").read_text(encoding="utf-8"))
FIGURE_SIZE = (9, 4.5)


def metrics(values: pd.Series) -> dict:
    values = values.dropna()
    if values.empty:
        return dict.fromkeys(("mean", "median", "min", "max", "std"))
    return {
        "mean": values.mean(),
        "median": values.median(),
        "min": values.min(),
        "max": values.max(),
        "std": values.std(ddof=1),
    }


def load_run(directory: Path) -> tuple[dict, pd.DataFrame, pd.DataFrame]:
    manifest = json.loads((directory / "manifest.json").read_text(encoding="utf-8"))
    experiment = manifest["experiment_id"]
    if experiment not in {"E2", "E3"} or manifest["profile"] not in {"pilot", "main"}:
        raise ValueError("Alege o rulare de latență sau handshake TLS cu profil pilot sau main.")
    if manifest["status"] not in {"completed", "completed_with_errors", "interrupted", "failed"}:
        raise ValueError("Rularea trebuie să se fi încheiat înainte de analiză.")
    if manifest["run_id"] != directory.resolve().name:
        raise ValueError("Identificatorul din manifest diferă de numele directorului rulării.")

    samples = pd.read_csv(directory / "samples.csv", dtype={"success": "boolean", "warmup": "boolean"})
    if not samples["run_id"].eq(manifest["run_id"]).all() or not samples["experiment_id"].eq(experiment).all():
        raise ValueError("Probele CSV aparțin altei rulări sau altui experiment.")
    if samples["success"].isna().any():
        raise ValueError("Câmpul success lipsește din una sau mai multe probe.")
    trials = pd.DataFrame(manifest["trial_order"]).set_index("session_id")
    columns = ["session_id", "block_id", "scenario"]
    if experiment == "E2":
        columns.append("payload_bytes")
    observed = samples[columns].drop_duplicates().set_index("session_id")
    if not trials.index.is_unique or not observed.index.is_unique:
        raise ValueError("Există identificatori de sesiune duplicați în configurații diferite.")
    expected = trials.reindex(observed.index)
    if not (observed.eq(expected[observed.columns])).to_numpy().all():
        raise ValueError("Sesiunile din CSV diferă de ordinea planificată în manifest.")
    success = samples["success"]
    valid = samples.loc[success].copy()
    time_columns = ["rtt_ms"] if experiment == "E2" else ["tcp_connect_ms", "handshake_ms"]
    times = valid[time_columns].to_numpy(dtype=float)
    if not np.all(np.isfinite(times) & (times >= 0)):
        raise ValueError("Probele marcate valide trebuie să conțină timpi finiți și nenegativi.")
    if valid["sample_id"].isna().any() or valid.duplicated(["session_id", "sample_id"]).any():
        raise ValueError("Identificatori de probă lipsă sau duplicați în aceeași sesiune.")

    counts = manifest["counts"]
    if len(observed) != counts["sessions_recorded"] or (~success).sum() != counts["errors"]:
        raise ValueError("Numărul sesiunilor sau al erorilor din CSV diferă de manifest.")
    if experiment == "E2":
        if valid["warmup"].isna().any():
            raise ValueError("Există probe RTT valide fără marcaj de încălzire.")
        warmup = valid["warmup"]
        if warmup.sum() != counts["warmup_valid"] or (~warmup).sum() != counts["rtt_valid"]:
            raise ValueError("Numărul probelor de încălzire sau RTT diferă de manifest.")
        valid = valid.loc[~warmup]
    elif len(valid) != counts["handshake_valid"] or valid["session_id"].duplicated().any():
        raise ValueError("Comparația TLS acceptă cel mult un handshake valid per sesiune.")

    failures = samples.loc[~success].groupby("session_id").size()
    trials["recorded"] = trials.index.isin(observed.index)
    trials["error_count"] = failures.reindex(trials.index, fill_value=0)
    return manifest, trials.reset_index(), valid


def compare_pairs(units: pd.DataFrame, keys: list[str], variants: dict[str, str], value: str, unit: str
                  ) -> tuple[pd.DataFrame, pd.DataFrame]:
    blocks = units.pivot(index=["block_id", *keys], columns="scenario", values=value)
    tables = []
    for candidate, reference in variants.items():
        pairs = blocks[[reference, candidate]].dropna().rename(columns={reference: "reference_ms", candidate: "candidate_ms"})
        pairs = pairs.reset_index().rename_axis(columns=None)
        pairs["reference"] = reference
        pairs["candidate"] = candidate
        pairs["delta_ms"] = pairs["candidate_ms"] - pairs["reference_ms"]
        pairs["delta_percent"] = 100 * pairs["delta_ms"] / pairs["reference_ms"].replace(0, np.nan)
        tables.append(pairs)
    comparisons = pd.concat(tables, ignore_index=True)
    # Include și configurațiile fără perechi complete, cu numărul de blocuri valide egal cu zero.
    groups = [*keys, "reference", "candidate"]
    rows = []
    combinations = blocks.reset_index()[keys].drop_duplicates().itertuples(index=False, name=None) if keys else [()]
    for combination in combinations:
        for candidate, reference in variants.items():
            labels = dict(zip(groups, (*combination, reference, candidate), strict=True))
            mask = comparisons[list(labels)].eq(pd.Series(labels)).all(axis=1)
            pairs = comparisons.loc[mask]
            rows.append({**labels, "metric": unit, "paired_blocks": len(pairs),
                         **{f"delta_{name}_ms": val for name, val in metrics(pairs["delta_ms"]).items()},
                         "delta_median_percent": pairs["delta_percent"].median() if not pairs.empty else None})
    return comparisons, pd.DataFrame(rows)


def analyze_rtt(manifest: dict, sessions: pd.DataFrame, valid: pd.DataFrame) -> dict[str, pd.DataFrame]:
    per_session = valid.groupby("session_id")["rtt_ms"].agg(valid_samples="size", median_rtt_ms="median")
    sessions = sessions.merge(per_session, on="session_id", how="left", validate="one_to_one")
    sessions["valid_samples"] = sessions["valid_samples"].fillna(0).astype(int)
    sessions["complete"] = (sessions["valid_samples"].eq(manifest["settings"]["messages"]) & sessions["error_count"].eq(0))
    sessions["eligible_median_ms"] = sessions["median_rtt_ms"].where(sessions["complete"])

    rows = []
    for (scenario, size), group in sessions.groupby(["scenario", "payload_bytes"]):
        times = valid.loc[valid["session_id"].isin(group["session_id"]), "rtt_ms"]
        rows.append({"scenario": scenario, "payload_bytes": size, "planned_sessions": len(group),
                     "recorded_sessions": group["recorded"].sum(), "complete_sessions": group["complete"].sum(),
                     "valid_samples": len(times), "error_count": group["error_count"].sum(),
                     **{f"{name}_rtt_ms": val for name, val in metrics(times).items()}})
    pairs, differences = compare_pairs(sessions, ["payload_bytes"], {"tls12": "ws", "tls13": "ws"},
                                       "eligible_median_ms", "session_median_rtt")
    return {"summary": pd.DataFrame(rows), "sessions": sessions, "paired_blocks": pairs, "differences": differences}


def analyze_handshake(sessions: pd.DataFrame, valid: pd.DataFrame) -> dict[str, pd.DataFrame]:
    sessions = sessions.merge(valid[["session_id", "tls_version", "cipher", "tcp_connect_ms", "handshake_ms"]],
                              on="session_id", how="left", validate="one_to_one")
    rows = []
    for scenario, group in sessions.groupby("scenario"):
        for metric in ("handshake_ms", "tcp_connect_ms"):
            values = group[metric]
            rows.append({"scenario": scenario, "metric": metric, "planned_connections": len(group),
                         "recorded_connections": group["recorded"].sum(), "valid_samples": values.count(),
                         "error_count": group["error_count"].sum(),
                         **{f"{name}_ms": val for name, val in metrics(values).items()}})
    pairs, differences = compare_pairs(sessions, [], {"tls13": "tls12"}, "handshake_ms", "tls_handshake")
    return {"summary": pd.DataFrame(rows), "sessions": sessions, "paired_blocks": pairs, "differences": differences}


def observation_count(count: int, singular: str, plural: str) -> str:
    number = f"{count:,}".replace(",", ".")
    if count == 1:
        return f"{number} {singular}"
    suffix = count % 100
    separator = " de " if count >= 20 and (suffix == 0 or suffix >= 20) else " "
    return f"{number}{separator}{plural}"


def save_figure(figure, path: Path, details: str) -> None:
    figure.suptitle(FIGURE_TITLES[path.name], fontsize=13, fontweight="bold")
    figure.supxlabel(details, x=0.99, ha="right", fontsize=9, color="#475569")
    figure.savefig(path, dpi=180, bbox_inches="tight")
    plt.close(figure)


def plot_rtt(tables: dict[str, pd.DataFrame], directory: Path) -> None:
    summary, sessions = tables["summary"], tables["sessions"]
    sizes = sorted(summary["payload_bytes"].unique())
    sample_count = summary["valid_samples"].sum()
    if not sample_count:
        return
    figure, axis = plt.subplots(figsize=FIGURE_SIZE, layout="constrained")
    for name, label in TRANSPORTS.items():
        group = summary.loc[summary["scenario"].eq(name)].set_index("payload_bytes").reindex(sizes)
        axis.plot(sizes, group["median_rtt_ms"], label=label, color=PALETTE[name], marker="o")
    axis.set(xscale="log", xticks=sizes, xticklabels=sizes, xlabel="Dimensiunea mesajului (octeți)",
             ylabel="RTT (ms)")
    axis.grid(axis="y", alpha=0.25)
    axis.legend(frameon=False)
    save_figure(figure, directory / "rtt_median_by_payload.png",
                observation_count(sample_count, "probă validă", "probe valide"))

    complete = sessions.loc[sessions["complete"]]
    if complete.empty:
        return
    figure, axis = plt.subplots(figsize=FIGURE_SIZE, layout="constrained")
    for offset, (name, label) in enumerate(TRANSPORTS.items(), start=-1):
        values = [complete.loc[complete["scenario"].eq(name) & complete["payload_bytes"].eq(size), "median_rtt_ms"] for size in sizes]
        axis.boxplot(values, positions=np.arange(len(sizes)) + offset * 0.23, widths=0.19,
                     manage_ticks=False, patch_artist=True, boxprops={"facecolor": PALETTE[name], "alpha": 0.72},
                     medianprops={"color": "black"}, label=label)
    axis.set(xticks=range(len(sizes)), xticklabels=sizes, xlabel="Dimensiunea mesajului (octeți)",
             ylabel="RTT (ms)")
    axis.grid(axis="y", alpha=0.25)
    axis.legend(frameon=False)
    save_figure(figure, directory / "rtt_session_medians.png",
                observation_count(len(complete), "sesiune completă", "sesiuni complete"))


def plot_handshake(tables: dict[str, pd.DataFrame], directory: Path) -> None:
    sessions = tables["sessions"]
    sample_count = sessions["handshake_ms"].count()
    if not sample_count:
        return
    figure, axes = plt.subplots(1, 2, figsize=FIGURE_SIZE, layout="constrained")
    for axis, (metric, label) in zip(axes, (("handshake_ms", "Handshake TLS"), ("tcp_connect_ms", "Conectare TCP")), strict=True):
        values = [sessions.loc[sessions["scenario"].eq(name), metric].dropna() for name in TLS_LABELS]
        labels = [f"{title}\n(n={len(data)})" for title, data in zip(TLS_LABELS.values(), values, strict=True)]
        boxes = axis.boxplot(values, tick_labels=labels, patch_artist=True, medianprops={"color": "black"})
        for box, name in zip(boxes["boxes"], TLS_LABELS, strict=True):
            box.set(facecolor=PALETTE[name], alpha=0.72)
        time_label = "Timp (ms)"
        if metric == "tcp_connect_ms" and all(data.gt(0).all() for data in values):
            axis.set_yscale("log")
            axis.yaxis.set_major_locator(LogLocator(base=10, subs=(1, 2, 5)))
            axis.yaxis.set_major_formatter(StrMethodFormatter("{x:g}"))
            time_label = "Timp (ms, scară logaritmică)"
        axis.set(title=label, ylabel=time_label)
        axis.grid(axis="y", alpha=0.25)
    save_figure(figure, directory / "handshake_and_tcp.png",
                observation_count(sample_count, "conexiune cu handshake valid", "conexiuni cu handshake valid"))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run", type=Path, help="Directorul rulării care conține manifest.json și samples.csv.")
    parser.add_argument("--results-dir", type=Path, default=RESULTS, help="Directorul rezultatelor de laborator.")
    args = parser.parse_args()
    try:
        manifest, sessions, valid = load_run(args.run)
        profile, run_id = manifest["profile"], manifest["run_id"]
        processed = args.results_dir / "processed" / profile / run_id
        figures = args.results_dir / "figures" / profile / run_id
        processed.mkdir(parents=True, exist_ok=True)
        figures.mkdir(parents=True, exist_ok=True)
        if manifest["experiment_id"] == "E2":
            tables = analyze_rtt(manifest, sessions, valid)
            plot_rtt(tables, figures)
        else:
            tables = analyze_handshake(sessions, valid)
            plot_handshake(tables, figures)
        for name, table in tables.items():
            table.to_csv(processed / f"{name}.csv", index=False)
            table.to_json(processed / f"{name}.json", orient="records", indent=2, double_precision=12)
        metadata = {"run_id": run_id, "experiment_id": manifest["experiment_id"], "profile": profile,
                    "source_status": manifest["status"], "source_counts": manifest["counts"],
                    "versions": {"pandas": pd.__version__, "numpy": np.__version__, "matplotlib": matplotlib.__version__},
                    "std_ddof": 1,
                    "paired_comparisons": "candidate minus reference within block; relative to reference"}
        (processed / "analysis.json").write_text(json.dumps(metadata, indent=2) + "\n", encoding="utf-8")
    except (OSError, KeyError, TypeError, ValueError) as error:
        parser.exit(1, f"Analiza a eșuat. {error}\n")
    print(f"Tabele: {processed}\nGrafice: {figures}")


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
    main()
