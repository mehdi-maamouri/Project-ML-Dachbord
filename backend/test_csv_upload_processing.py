import pandas as pd

from csv_upload_processing import (
    DiskBackedRawCidds,
    RAW_REQUIRED_COLUMNS,
    detect_csv_format,
)
from feature_engineering import (
    MODEL_COLUMNS,
    engineer_flows,
    get_model_inputs,
)


def _raw_records():
    return pd.DataFrame({
        "Date first seen": [
            "2026-12-27 20:06:20",
            "2026-12-27 20:07:05",
            "2026-12-27 20:06:10",
            "2026-12-27 20:06:30",
            "2026-12-27 20:07:15",
        ],
        "Duration": ["1.2", "0.5", "2.0", "0.0", "1.5"],
        "Proto": ["TCP", "TCP", "TCP", "UDP", "TCP"],
        "Src IP Addr": ["192.168.1.10"] * 5,
        "Src Pt": ["50001", "50002", "50003", "50004", "50005"],
        "Dst IP Addr": [
            "8.8.8.8",
            "1.1.1.1",
            "9.9.9.9",
            "8.8.8.8",
            "5.5.5.5",
        ],
        "Dst Pt": ["80", "443", "8080", "80", "22"],
        "Packets": ["10", "5", "20", "1", "15"],
        "Bytes": ["1200", "600", "2400", "100", "1800"],
        "Flows": ["1"] * 5,
        "Flags": ["AP.S.", "AP...", "A....", "", "A.S.."],
        "Tos": ["0"] * 5,
        "class": ["normal", "attacker", "normal", "attacker", "normal"],
        "attackType": ["---", "dos", "---", "probe", "---"],
        "attackID": ["-"] * 5,
        "attackDescription": ["-"] * 5,
    })


def test_schema_detection_accepts_both_csv_modes():
    assert detect_csv_format(MODEL_COLUMNS) == "pre_engineered"
    assert detect_csv_format(RAW_REQUIRED_COLUMNS) == "raw_cidds"
    assert detect_csv_format(["Duration", "Proto"]) is None


def test_disk_backed_batches_match_whole_frame_engineering(tmp_path):
    source = _raw_records()
    csv_path = tmp_path / "raw.csv"
    source.to_csv(csv_path, index=False)

    reference = engineer_flows(pd.read_csv(csv_path))
    outputs = []
    labels = []
    source_rows = []

    with DiskBackedRawCidds(
        csv_path,
        tmp_path / "raw.sqlite3",
        batch_size=2,
    ) as dataset:
        dataset.stage()
        for batch in dataset.iter_engineered_batches():
            assert len(batch["features"]) <= 2
            outputs.append(batch["features"])
            labels.append(batch["labels"])
            source_rows.extend(batch["source_rows"].tolist())

        assert dataset.original_row_count == len(source)
        assert dataset.engineering_row_count == len(source)
        assert dataset.rejected_records == 0

    actual = pd.concat(outputs, ignore_index=True)
    expected = get_model_inputs(reference).reset_index(drop=True)
    for column in ("Proto", "Flags"):
        actual[column] = actual[column].astype("string").fillna("<missing>")
        expected[column] = expected[column].astype("string").fillna("<missing>")
    pd.testing.assert_frame_equal(
        actual,
        expected,
        check_dtype=False,
        check_exact=False,
        rtol=1e-10,
        atol=1e-12,
    )

    sorted_source = source.assign(
        _source_row=range(1, len(source) + 1)
    ).sort_values("Date first seen", kind="stable")
    assert source_rows == sorted_source["_source_row"].tolist()
    assert pd.concat(labels, ignore_index=True)["class"].tolist() == (
        sorted_source["class"].tolist()
    )

    behavior = reference[
        [
            "Src_FlowCount",
            "Src_UniqueDstIP",
            "Src_UniqueDstPt",
            "Dst_FlowCount",
            "Dst_UniqueSrcIP",
            "Src_PortScanRatio",
        ]
    ]
    assert behavior.iloc[2]["Src_FlowCount"] == 3
    assert behavior.iloc[2]["Src_UniqueDstIP"] == 2


def test_raw_staging_rejects_bad_timestamps_and_tracks_invalid_values(tmp_path):
    source = _raw_records().iloc[:3].copy()
    source.loc[source.index[0], "Duration"] = "not-a-number"
    source.loc[source.index[1], "Date first seen"] = "not-a-timestamp"
    csv_path = tmp_path / "invalid.csv"
    source.to_csv(csv_path, index=False)

    with DiskBackedRawCidds(
        csv_path,
        tmp_path / "invalid.sqlite3",
        batch_size=2,
    ) as dataset:
        dataset.stage()

        assert dataset.original_row_count == 3
        assert dataset.rejected_records == 1
        assert dataset.engineering_row_count == 2
        assert dataset.rejection_reasons == {
            "Invalid or missing Date first seen": 1
        }
        assert dataset.invalid_records == 1
        assert dataset.invalid_reasons["Duration"] == 1
        assert sum(len(batch["features"]) for batch in dataset.iter_engineered_batches()) == 2
