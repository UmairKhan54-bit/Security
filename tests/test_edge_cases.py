import pandas as pd
import pytest
from src.alerts import AlertManager
from src.data_io import generate_synthetic_flows, load_and_validate_flows
from src.model import run_experiments, score_batch


def test_missing_columns_raises():
    with pytest.raises(ValueError, match="Missing required columns"):
        load_and_validate_flows(pd.DataFrame({"duration_sec": [1.0], "is_attack": [0]}))


def test_generator_rejects_too_few_rows():
    with pytest.raises(ValueError, match="at least 20"):
        generate_synthetic_flows(10)


def test_inf_and_unseen_category_handled():
    df = generate_synthetic_flows(240, seed=7)
    df.loc[0, "requests_per_min"] = float("inf")
    df.loc[0, "protocol"] = "sctp_unseen"
    clean = load_and_validate_flows(df)
    results = run_experiments(clean)
    scored = score_batch(results[-1].pipeline, clean.head(10))
    assert len(scored) == 10
    assert set(scored["triage_verdict"]).issubset({"NORMAL", "SUSPICIOUS"})


def test_invalid_target_label_is_removed():
    df = generate_synthetic_flows(100)
    df.loc[0, "is_attack"] = 7
    clean = load_and_validate_flows(df)
    assert 7 not in set(clean["is_attack"])


def test_alert_cooldown_and_dry_run():
    manager = AlertManager(cooldown_seconds=60, min_suspicious_rows=3)
    a, _ = manager.send_telegram("", "", "site-a", 5, 100, dry_run=True, now=100)
    b, message = manager.send_telegram("", "", "site-a", 5, 100, dry_run=True, now=120)
    c, _ = manager.send_telegram("", "", "site-a", 5, 100, dry_run=True, now=170)
    assert a is True
    assert b is False and "Cooldown" in message
    assert c is True


def test_empty_scoring_batch_rejected():
    df = generate_synthetic_flows(100)
    pipeline = run_experiments(df)[-1].pipeline
    with pytest.raises(ValueError, match="empty"):
        score_batch(pipeline, df.iloc[:0])
