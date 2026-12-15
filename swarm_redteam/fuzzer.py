"""Swarm Red-Team Fuzzer : mesure la resistance du detecteur aux variantes adverses.

Le fuzzer ne modifie pas le moteur : il genere du trafic (simule ou issu d'un
jeu d'essai), lui applique des mutations adversales controllables, puis
mesure le taux de quarantaine T3 par population et le faux positif humain.

Mutations implementees :
- ``identity``      : aucune mutation (reference) ;
- ``jitter``        : bruit log-normal sur les intervalles inter-arrivee ;
- ``stagger``       : decalage aleatoire du debut de chaque session ;
- ``shuffle``       : reordonnancement des requetes dans la session (attaque
                      structurelle, hors hypothese temporelle).

Usage :
    python -m swarm_redteam.fuzzer --sessions 20000 --out results
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from dataclasses import dataclass
from pathlib import Path

import numpy as np

REPO_ROOT = Path(__file__).resolve().parents[1]
ENGINE_PATHS = (REPO_ROOT, Path(r"D:\Code\isp-ai-swarm-defense"))

for candidate in ENGINE_PATHS:
    if (candidate / "swarm_defense").exists() and str(candidate) not in sys.path:
        sys.path.insert(0, str(candidate))

from swarm_defense import (  # noqa: E402
    DetectionConfig,
    ResponseEngine,
    TierConfig,
    extract_features,
    generate_traffic,
    make_splits,
)
from swarm_defense.traffic import Subtype  # noqa: E402


@dataclass
class Mutation:
    name: str
    jitter_sigma: float = 0.0
    stagger_seconds: float = 0.0
    shuffle: bool = False
    shared_shuffle: bool = False


def _rebuild_time(dataset, offsets: np.ndarray) -> np.ndarray:
    """Recompute `request_time` a partir de `request_dt` (coherence temporelle)."""

    times = dataset.request_time.copy()
    for index in range(dataset.n_sessions):
        begin = offsets[index]
        end = offsets[index + 1]
        if end <= begin:
            continue
        times[begin] = times[begin]
        for position in range(begin + 1, end):
            times[position] = times[position - 1] + dataset.request_dt[position]
    return times


def mutate(dataset, mutation: Mutation, *, seed: int = 20261203, attack_mask: np.ndarray | None = None):
    """Applique une mutation a une copie du jeu de trafic."""

    rng = np.random.default_rng(seed)
    result = _clone(dataset)
    offsets = dataset.request_offsets
    if attack_mask is None:
        attack_mask = np.zeros(dataset.n_sessions, dtype=bool)
        subtypes = np.asarray(dataset.session_subtype)
        for name in ("AI_DISGUISED", "AI_HARDENED_SWARM", "AI_HARDENED_SCATTER"):
            value = getattr(Subtype, name, None)
            if value is not None:
                attack_mask |= subtypes == int(value)

    shared_keys: dict[int, np.ndarray] = {}
    for index in range(dataset.n_sessions):
        begin = offsets[index]
        end = offsets[index + 1]
        if end <= begin:
            continue
        if mutation.shuffle and attack_mask[index] and end - begin > 2:
            if mutation.shared_shuffle:
                cohort = int(dataset.session_cohort[index])
                if cohort not in shared_keys:
                    shared_keys[cohort] = rng.random(256)
                keys = shared_keys[cohort]
                if end - begin <= keys.size:
                    order = begin + np.argsort(keys[: end - begin])
                else:
                    order = rng.permutation(np.arange(begin, end))
            else:
                order = rng.permutation(np.arange(begin, end))
            result.request_dt[begin:end] = dataset.request_dt[order]
            result.request_page[begin:end] = dataset.request_page[order]
            result.request_status[begin:end] = dataset.request_status[order]
            result.request_bytes[begin:end] = dataset.request_bytes[order]
        if mutation.jitter_sigma > 0.0 and attack_mask[index]:
            factor = np.exp(rng.normal(0.0, mutation.jitter_sigma, end - begin))
            result.request_dt[begin:end] = dataset.request_dt[begin:end] * factor
        if mutation.stagger_seconds > 0.0 and attack_mask[index]:
            offset = float(rng.uniform(-mutation.stagger_seconds, mutation.stagger_seconds))
            result.request_time[begin:end] = dataset.request_time[begin:end] + offset
    result.request_time = _rebuild_time(result, offsets) if mutation.jitter_sigma > 0.0 else result.request_time
    return result


def _clone(dataset):
    import copy

    return copy.deepcopy(dataset)


def _sequences(dataset, representation: str = "bytes") -> list[np.ndarray]:
    offsets = dataset.request_offsets
    if representation == "bytes":
        values = dataset.request_bytes.astype(np.float64)
    elif representation == "asset":
        values = dataset.request_asset.astype(np.float64)
    elif representation == "status":
        values = dataset.request_status.astype(np.float64)
    else:
        raise ValueError(f"representation inconnue: {representation}")
    return [values[offsets[index] : offsets[index + 1]] for index in range(dataset.n_sessions)]


def evaluate(engine: ResponseEngine, dataset, detection: DetectionConfig, c3_cut: float | None = None) -> dict:
    table = extract_features(dataset, detection)
    scores = engine.score(table)
    decision = engine.decide(scores, table)
    tiers = np.asarray(decision.tier)
    subtypes = np.asarray(dataset.session_subtype)
    labels = np.asarray(dataset.session_label)

    humans = labels == 0
    rates: dict[str, float] = {}
    for name in ("AI_DISGUISED", "AI_HARDENED_SWARM", "AI_HARDENED_SCATTER"):
        value = getattr(Subtype, name, None)
        if value is None:
            continue
        mask = subtypes == int(value)
        rates[name] = float((tiers[mask] == 3).mean()) if mask.any() else 0.0

    c3_rates: dict[str, float] = {}
    c3_asset_rates: dict[str, float] = {}
    if c3_cut is not None:
        try:
            from swarm_defense.family_c3 import compute_family_c3_scores

            for representation, target in (("bytes", c3_rates), ("asset", c3_asset_rates)):
                c3 = compute_family_c3_scores(
                    _sequences(dataset, representation), dataset.session_cohort
                )
                target["HUMAN"] = float((c3[humans] >= c3_cut).mean()) if humans.any() else 0.0
                for name in ("AI_DISGUISED", "AI_HARDENED_SWARM", "AI_HARDENED_SCATTER"):
                    value = getattr(Subtype, name, None)
                    if value is None:
                        continue
                    mask = subtypes == int(value)
                    target[name] = float((c3[mask] >= c3_cut).mean()) if mask.any() else 0.0
        except ImportError:
            pass

    return {
        "t3_rate": rates,
        "human_t3_rate": float((tiers[humans] == 3).mean()) if humans.any() else 0.0,
        "human_t1plus_rate": float((tiers[humans] >= 1).mean()) if humans.any() else 0.0,
        "c3_rate": c3_rates,
        "c3_asset_rate": c3_asset_rates,
        "tiers": tiers.tolist(),
    }


def run(session_count: int = 20000, seed: int = 20261203, out_dir: Path | None = None) -> dict:
    detection = DetectionConfig()
    dataset = generate_traffic(_traffic_config(), session_count, seed=seed)
    splits = make_splits(dataset, detection, seed=seed)
    table = extract_features(dataset, detection)

    engine = ResponseEngine(detection, TierConfig())
    engine.fit(table, splits == 0)
    scores = engine.score(table)
    engine.calibrate(scores, splits == 1)

    mutations = [
        Mutation("identity"),
        Mutation("jitter_sigma_0.25", jitter_sigma=0.25),
        Mutation("jitter_sigma_1.0", jitter_sigma=1.0),
        Mutation("stagger_30s", stagger_seconds=30.0),
        Mutation("shuffle_order", shuffle=True),
        Mutation("shuffle_shared_order", shuffle=True, shared_shuffle=True),
    ]

    c3_cut = _c3_cut(engine, dataset, detection, splits)

    results = []
    for mutation in mutations:
        mutated = mutate(dataset, mutation, seed=seed)
        report = evaluate(engine, mutated, detection, c3_cut)
        results.append(
            {
                "mutation": mutation.name,
                "t3_rate": report["t3_rate"],
                "human_t3_rate": report["human_t3_rate"],
                "human_t1plus_rate": report["human_t1plus_rate"],
                "c3_rate": report["c3_rate"],
            }
        )

    payload = {
        "ts": time.time(),
        "seed": seed,
        "sessions": session_count,
        "results": results,
    }
    if out_dir:
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "redteam_results.json").write_text(
            json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8"
        )
        lines = [
            "# Red-team fuzzing du detecteur",
            "",
            f"seed={seed} sessions={session_count}",
            "",
            "| Mutation | AI_DISGUISED | AI_HARDENED_SWARM | AI_HARDENED_SCATTER | Humain T3 | Humain T1+ |",
            "|---|---|---|---|---|---|",
        ]
        for row in results:
            rates = row["t3_rate"]
            lines.append(
                f"| {row['mutation']} | {rates.get('AI_DISGUISED', 0):.4f} | "
                f"{rates.get('AI_HARDENED_SWARM', 0):.4f} | {rates.get('AI_HARDENED_SCATTER', 0):.4f} | "
                f"{row['human_t3_rate']:.4f} | {row['human_t1plus_rate']:.4f} |"
            )
        (out_dir / "redteam_results.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return payload


def _c3_cut(engine: ResponseEngine, dataset, detection: DetectionConfig, splits) -> float | None:
    """Seuil C3 calibre sur le split humain de validation (aucune fuite d'attaquant)."""

    try:
        from swarm_defense.family_c3 import compute_family_c3_scores
    except ImportError:
        return None
    c3 = compute_family_c3_scores(_sequences(dataset), dataset.session_cohort)
    validation_mask = splits == 1
    if not validation_mask.any():
        return None
    return float(np.percentile(c3[validation_mask], 99.5))


def _traffic_config():
    from swarm_defense.traffic import TrafficConfig

    return TrafficConfig()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Fuzzer red-team du detecteur")
    parser.add_argument("--sessions", type=int, default=20000)
    parser.add_argument("--seed", type=int, default=20261203)
    parser.add_argument("--out", default="results")
    args = parser.parse_args(argv)
    payload = run(args.sessions, args.seed, Path(args.out))
    print(json.dumps(payload["results"], indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
