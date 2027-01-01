import sqlite3
from pathlib import Path

import numpy as np
import pandas as pd

from feature_engineering import (
    MODEL_COLUMNS,
    NUMERIC_RAW,
    clean_types,
    get_model_inputs,
    row_features,
)
from live_behavioral_state import BehavioralState


RAW_REQUIRED_COLUMNS = [
    "Date first seen",
    "Duration",
    "Proto",
    "Src IP Addr",
    "Src Pt",
    "Dst IP Addr",
    "Dst Pt",
    "Packets",
    "Bytes",
    "Flows",
    "Flags",
    "Tos",
]

LABEL_COLUMNS = [
    "class",
    "attackType",
    "attackID",
    "attackDescription",
]

RAW_TEXT_COLUMNS = [
    "Proto",
    "Flags",
    "Src IP Addr",
    "Dst IP Addr",
]

RAW_INVALID_COLUMNS = NUMERIC_RAW + RAW_TEXT_COLUMNS


def detect_csv_format(header, model_columns=MODEL_COLUMNS):
    available = set(header)
    if all(column in available for column in model_columns):
        return "pre_engineered"
    if all(column in available for column in RAW_REQUIRED_COLUMNS):
        return "raw_cidds"

    return None


def _quoted(identifier):
    return '"' + identifier.replace('"', '""') + '"'


class DiskBackedRawCidds:
    """Stage raw records in SQLite, then emit globally ordered feature batches."""

    def __init__(self, csv_path, database_path, batch_size=10_000):
        self.csv_path = Path(csv_path)
        self.database_path = Path(database_path)
        self.batch_size = batch_size
        self.connection = None
        self.header = None
        self.stored_columns = None
        self.original_row_count = 0
        self.engineering_row_count = 0
        self.rejected_records = 0
        self.invalid_records = 0
        self.rejection_reasons = {}
        self.invalid_reasons = {}

    def __enter__(self):
        self.connection = sqlite3.connect(str(self.database_path))
        self.connection.execute("PRAGMA cache_size = -32768")
        self.connection.execute("PRAGMA temp_store = FILE")
        self.connection.execute("PRAGMA journal_mode = OFF")
        self.connection.execute("PRAGMA synchronous = OFF")
        return self

    def __exit__(self, _exc_type, _exc_value, _traceback):
        if self.connection is not None:
            self.connection.close()
            self.connection = None

    def stage(self, progress=None):
        self.header = list(pd.read_csv(self.csv_path, nrows=0).columns)
        if detect_csv_format(self.header) != "raw_cidds":
            raise ValueError("CSV does not contain the required raw CIDDS-001 columns.")

        self.stored_columns = RAW_REQUIRED_COLUMNS + [
            column for column in LABEL_COLUMNS if column in self.header
        ]
        column_definitions = ", ".join(
            f"{_quoted(column)} TEXT" for column in self.stored_columns
        )
        self.connection.execute(
            "CREATE TABLE raw_records ("
            "source_row INTEGER PRIMARY KEY, "
            "event_ns INTEGER NOT NULL, "
            f"{column_definitions})"
        )

        placeholders = ", ".join(
            "?" for _ in range(2 + len(self.stored_columns))
        )
        insert_sql = (
            "INSERT INTO raw_records "
            f"VALUES ({placeholders})"
        )

        for chunk in pd.read_csv(
            self.csv_path,
            chunksize=self.batch_size,
            dtype=str,
            low_memory=False,
        ):
            start_row = self.original_row_count + 1
            self.original_row_count += len(chunk)

            cleaned = clean_types(chunk[RAW_REQUIRED_COLUMNS])
            timestamps = cleaned["Date first seen"]
            valid_timestamps = timestamps.notna().to_numpy()
            invalid_timestamp_count = int((~valid_timestamps).sum())
            if invalid_timestamp_count:
                self.rejected_records += invalid_timestamp_count
                self.rejection_reasons["Invalid or missing Date first seen"] = (
                    self.rejection_reasons.get(
                        "Invalid or missing Date first seen", 0
                    )
                    + invalid_timestamp_count
                )

            invalid_row_mask = np.zeros(len(chunk), dtype=bool)
            for column in RAW_INVALID_COLUMNS:
                values = cleaned[column]
                if column in RAW_TEXT_COLUMNS:
                    missing = (
                        values.isna()
                        | values.astype("string").str.strip().eq("").fillna(True)
                    )
                else:
                    missing = values.isna()

                missing_mask = missing.to_numpy() & valid_timestamps
                count = int(missing_mask.sum())
                if count:
                    self.invalid_reasons[column] = (
                        self.invalid_reasons.get(column, 0) + count
                    )
                    invalid_row_mask |= missing_mask

            self.invalid_records += int(invalid_row_mask.sum())

            valid_positions = np.flatnonzero(valid_timestamps)
            if len(valid_positions):
                source_rows = start_row + valid_positions
                timestamp_ns = timestamps.astype("int64").to_numpy()[
                    valid_positions
                ]
                raw_values = (
                    chunk.iloc[valid_positions][self.stored_columns]
                    .astype(object)
                    .where(pd.notna(chunk.iloc[valid_positions][self.stored_columns]), None)
                )
                records = (
                    (
                        int(source_row),
                        int(event_ns),
                        *(
                            None if pd.isna(value) else str(value)
                            for value in values
                        ),
                    )
                    for source_row, event_ns, values in zip(
                        source_rows,
                        timestamp_ns,
                        raw_values.itertuples(index=False, name=None),
                    )
                )
                self.connection.executemany(insert_sql, records)

            if progress is not None:
                progress({
                    "phase": "ordering",
                    "original_row_count": self.original_row_count,
                    "rejected_records": self.rejected_records,
                    "invalid_records": self.invalid_records,
                    "rejection_reasons": dict(self.rejection_reasons),
                    "invalid_reasons": dict(self.invalid_reasons),
                })

        self.connection.execute(
            "CREATE INDEX raw_event_order "
            "ON raw_records (event_ns, source_row)"
        )
        self.connection.commit()
        self.engineering_row_count = (
            self.original_row_count - self.rejected_records
        )

        if progress is not None:
            progress({
                "phase": "feature_engineering",
                "original_row_count": self.original_row_count,
                "engineering_total": self.engineering_row_count,
                "rejected_records": self.rejected_records,
                "invalid_records": self.invalid_records,
                "rejection_reasons": dict(self.rejection_reasons),
                "invalid_reasons": dict(self.invalid_reasons),
            })

    def iter_engineered_batches(self):
        if self.connection is None or self.stored_columns is None:
            raise RuntimeError("Raw CIDDS data must be staged before processing.")

        selected_columns = [
            "source_row",
            "event_ns",
            *self.stored_columns,
        ]
        query = (
            "SELECT "
            + ", ".join(_quoted(column) for column in selected_columns)
            + " FROM raw_records ORDER BY event_ns, source_row"
        )
        cursor = self.connection.execute(query)
        behavior = BehavioralState(allowed_lateness_seconds=0)

        while True:
            rows = cursor.fetchmany(self.batch_size)
            if not rows:
                break

            source_rows = np.fromiter(
                (row[0] for row in rows),
                dtype=np.int64,
                count=len(rows),
            )
            timestamps = pd.to_datetime(
                np.fromiter(
                    (row[1] for row in rows),
                    dtype=np.int64,
                    count=len(rows),
                ),
                unit="ns",
            )
            frame = pd.DataFrame(
                [row[2:] for row in rows],
                columns=self.stored_columns,
            )
            labels = frame[
                [column for column in LABEL_COLUMNS if column in frame.columns]
            ].copy()

            frame = clean_types(frame[RAW_REQUIRED_COLUMNS])
            frame["Date first seen"] = timestamps
            behavioral = behavior.process_batch(frame)
            if len(behavioral) != len(rows):
                raise RuntimeError(
                    "Behavioral processing did not emit every chronologically "
                    "ordered record."
                )

            engineered = row_features(behavioral.copy())
            model_inputs = get_model_inputs(engineered)
            if list(model_inputs.columns) != MODEL_COLUMNS:
                raise RuntimeError("Feature engineering returned an unexpected model schema.")

            metadata = engineered[
                [
                    "Date first seen",
                    "Src IP Addr",
                    "Dst IP Addr",
                    "Src Pt",
                    "Dst Pt",
                    "Proto",
                ]
            ].copy()

            yield {
                "source_rows": source_rows,
                "features": model_inputs,
                "metadata": metadata,
                "labels": labels,
                "engineered_count": len(model_inputs),
            }
