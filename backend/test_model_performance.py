import pytest
from fastapi.testclient import TestClient

from main import app
from model_performance import calculate_model_performance


client = TestClient(app)


def test_model_performance_api_returns_exact_new_experiment_metrics():
    response = client.get("/api/model-performance")
    assert response.status_code == 200

    result = response.json()
    assert result["experiment"] == "New Evaluation Experiment"
    assert result["dataset"]["name"] == "cidds_internal_sample.csv"
    assert result["dataset"]["records"] == 17_000

    assert result["binary"]["accuracy"] == pytest.approx(0.9752352941176471)
    assert result["binary"]["precision"] == pytest.approx(0.8728813559322034)
    assert result["binary"]["recall"] == pytest.approx(0.9996533795493934)
    assert result["binary"]["f1_score"] == pytest.approx(0.9319760866052674)
    assert result["binary"]["roc_auc"] == pytest.approx(0.9998701431850651)
    assert result["binary"]["confusion_matrix"] == [[13695, 420], [1, 2884]]
    assert result["binary"]["confusion_matrix_labels"] == ["Normal", "Attack"]

    assert result["multiclass"]["accuracy"] == pytest.approx(0.990764705882353)
    assert result["multiclass"]["macro_precision"] == pytest.approx(0.6481536215969579)
    assert result["multiclass"]["macro_recall"] == pytest.approx(0.8430408159522644)
    assert result["multiclass"]["macro_f1"] == pytest.approx(0.6873907954757008)
    assert result["multiclass"]["confusion_matrix"] == [
        [13970, 31, 56, 2, 56],
        [0, 2508, 0, 0, 0],
        [1, 0, 358, 8, 0],
        [0, 0, 2, 6, 0],
        [1, 0, 0, 0, 1],
    ]

    assert result["methodology"]["multiclass_class_order"] == [
        "normal", "dos", "portScan", "pingScan", "bruteForce"
    ]
    assert result["limitations"]["original_holdout_available"] is False


def test_model_performance_api_cache_is_reused():
    calculate_model_performance.cache_clear()

    first = client.get("/api/model-performance")
    assert first.status_code == 200

    misses_before = calculate_model_performance.cache_info().misses
    hits_before = calculate_model_performance.cache_info().hits

    second = client.get("/api/model-performance")
    assert second.status_code == 200

    cache = calculate_model_performance.cache_info()
    assert cache.misses == misses_before
    assert cache.hits == hits_before + 1
