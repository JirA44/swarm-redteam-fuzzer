"""Tests du fuzzer red-team : reproductibilite et bornes de mesure."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from swarm_redteam.fuzzer import Mutation, run  # noqa: E402


@pytest.mark.slow
def test_fuzzer_runs_and_reports_all_mutations(tmp_path):
    payload = run(session_count=6000, seed=20261203, out_dir=tmp_path)
    names = [row["mutation"] for row in payload["results"]]
    assert "identity" in names
    assert "jitter_sigma_1.0" in names
    for row in payload["results"]:
        assert 0.0 <= row["human_t3_rate"] <= 1.0
        for value in row["t3_rate"].values():
            assert 0.0 <= value <= 1.0
    assert (tmp_path / "redteam_results.json").exists()
    assert (tmp_path / "redteam_results.md").exists()


def test_mutation_definition_is_explicit():
    mutation = Mutation("test", jitter_sigma=0.5)
    assert mutation.jitter_sigma == 0.5
    assert mutation.shuffle is False
