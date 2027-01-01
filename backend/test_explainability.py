import base64
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from main import app


client = TestClient(app)


def test_explainability_api_returns_real_cached_run():
    response = client.get("/api/explainability")
    assert response.status_code == 200

    result = response.json()
    assert result["experiment"] == "New Explainability Run – Recalculated on Available Dataset"
    assert result["model"]["binary_classifier"] == "LGBMClassifier"
    assert result["dataset"]["source_records"] == 8_624_358
    assert result["dataset"]["sampled_records"] == 89_833
    assert result["dataset"]["processed_records"] == 85_826
    assert result["dataset"]["test_records"] == 21_457
    assert result["dataset"]["permutation_and_shap_sample_records"] == 500
    assert result["methods"]["permutation_importance"]["scoring"] == "f1_macro"
    assert result["methods"]["permutation_importance"]["repeats"] == 3

    features = result["features"]
    assert len(features) == 15
    assert [feature["rank"] for feature in features] == list(range(1, 16))
    assert [feature["feature"] for feature in features[:5]] == [
        "Flags_.A....",
        "Duration",
        "Tos",
        "Dst_FlowCount",
        "BytesPerPacket",
    ]
    assert features[0]["importance_mean"] == pytest.approx(0.055671860482, abs=1e-10)
    assert features[0]["importance_std"] == pytest.approx(0.002126336034, abs=1e-10)
    assert all(
        isinstance(feature["importance_mean"], (int, float))
        and isinstance(feature["importance_std"], (int, float))
        for feature in features
    )

    image = result["shap_summary_png"].split(",", 1)[1]
    assert base64.b64decode(image).startswith(b"\x89PNG\r\n\x1a\n")

    with patch("explainability._calculate_explainability", side_effect=AssertionError("cache miss")):
        cached_response = client.get("/api/explainability")

    assert cached_response.status_code == 200
    assert cached_response.json()["features"] == features