
import pandas as pd
from collections import defaultdict

from feature_engineering import WINDOW


class BehavioralState:
    """
    Stateful behavioral feature calculation.

    Buffers incoming flows to handle limited out-of-order
    arrivals, then processes them chronologically.

    Uses the same six behavioral features as the notebook.
    """

    def __init__(self, allowed_lateness_seconds=2):

        if allowed_lateness_seconds < 0:
            raise ValueError(
                "allowed_lateness_seconds cannot be negative"
            )

        self.allowed_lateness = pd.Timedelta(
            seconds=allowed_lateness_seconds
        )

        self.pending = pd.DataFrame()

        self.max_event_time = None
        self.last_emitted_time = None

        self.current_window = None

        self.src_flow_count = defaultdict(int)
        self.src_dst_ips = defaultdict(set)
        self.src_dst_ports = defaultdict(set)

        self.dst_flow_count = defaultdict(int)
        self.dst_src_ips = defaultdict(set)

    @property
    def history(self):
        """Compatibility property: rows still waiting for processing."""
        return self.pending

    def _reset_window(self):

        self.src_flow_count.clear()
        self.src_dst_ips.clear()
        self.src_dst_ports.clear()

        self.dst_flow_count.clear()
        self.dst_src_ips.clear()

    def _emit(self, ready):

        if ready.empty:
            return ready.copy()

        ready = ready.sort_values(
            "Date first seen",
            kind="stable"
        )

        results = []

        for _, row in ready.iterrows():

            timestamp = row["Date first seen"]

            if (
                self.last_emitted_time is not None
                and timestamp < self.last_emitted_time
            ):
                raise ValueError(
                    "Late flow arrived before or at the "
                    "last emitted event timestamp."
                )

            window = timestamp.floor(WINDOW)

            if self.current_window != window:

                self._reset_window()
                self.current_window = window

            src = row["Src IP Addr"]
            dst = row["Dst IP Addr"]
            port = row["Dst Pt"]

            if pd.isna(src):
                src = "?"

            if pd.isna(dst):
                dst = "?"

            if pd.isna(port):
                port = -1

            # Source behavioral features.
            self.src_flow_count[src] += 1

            self.src_dst_ips[src].add(dst)
            self.src_dst_ports[src].add(port)

            # Destination behavioral features.
            self.dst_flow_count[dst] += 1
            self.dst_src_ips[dst].add(src)

            src_count = self.src_flow_count[src]
            unique_dst_ips = len(self.src_dst_ips[src])
            unique_dst_ports = len(self.src_dst_ports[src])

            dst_count = self.dst_flow_count[dst]
            unique_src_ips = len(self.dst_src_ips[dst])

            result = row.to_dict()

            result.update({
                "Src_FlowCount": src_count,
                "Src_UniqueDstIP": unique_dst_ips,
                "Src_UniqueDstPt": unique_dst_ports,
                "Dst_FlowCount": dst_count,
                "Dst_UniqueSrcIP": unique_src_ips,
                "Src_PortScanRatio": (
                    unique_dst_ports / src_count
                )
            })

            results.append(result)

            self.last_emitted_time = timestamp

        return pd.DataFrame(results)

    def process_batch(self, batch):

        if batch.empty:
            return batch.copy()

        required = [
            "Date first seen",
            "Src IP Addr",
            "Dst IP Addr",
            "Dst Pt"
        ]

        missing = [
            col for col in required
            if col not in batch.columns
        ]

        if missing:
            raise ValueError(
                f"Missing required columns: {missing}"
            )

        batch = batch.copy()

        batch["Date first seen"] = pd.to_datetime(
            batch["Date first seen"],
            errors="coerce"
        )

        if batch["Date first seen"].isna().any():
            raise ValueError(
                "Batch contains invalid timestamps"
            )

        # Reject flows that would change already-emitted results.
        if self.last_emitted_time is not None:

            too_late = (
                batch["Date first seen"]
                < self.last_emitted_time
            )

            if too_late.any():
                raise ValueError(
                    f"Rejected {int(too_late.sum())} late flow(s): "
                    "their timestamps are not newer than "
                    "the last emitted flow."
                )

        batch_max = batch["Date first seen"].max()

        if self.max_event_time is None:
            self.max_event_time = batch_max
        else:
            self.max_event_time = max(
                self.max_event_time,
                batch_max
            )

        # Buffer incoming flows.
        self.pending = pd.concat(
            [self.pending, batch],
            ignore_index=True
        )

        self.pending = self.pending.sort_values(
            "Date first seen",
            kind="stable"
        ).reset_index(drop=True)

        # Event-time watermark.
        watermark = (
            self.max_event_time - self.allowed_lateness
        )

        ready = self.pending[
            self.pending["Date first seen"] <= watermark
        ].copy()

        self.pending = self.pending[
            self.pending["Date first seen"] > watermark
        ].copy()

        return self._emit(ready)

    def flush(self):
        """
        Process remaining buffered flows.
        Call when the capture/session ends.
        """

        if self.pending.empty:
            return self.pending.copy()

        ready = self.pending.copy()
        self.pending = pd.DataFrame()

        return self._emit(ready)
