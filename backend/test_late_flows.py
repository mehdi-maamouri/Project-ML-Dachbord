
import pandas as pd

from live_behavioral_state import BehavioralState


def make_flow(timestamp, src, dst, port):
    return {
        "Date first seen": pd.Timestamp(timestamp),
        "Src IP Addr": src,
        "Dst IP Addr": dst,
        "Dst Pt": port
    }


state = BehavioralState(allowed_lateness_seconds=2)

print("=" * 60)
print("LATE FLOW VALIDATION")
print("=" * 60)

# --------------------------------------------------
# TEST 1: Initial batch
# --------------------------------------------------

batch1 = pd.DataFrame([
    make_flow("2026-12-27 20:06:10", "192.168.1.10", "8.8.8.8", 80),
    make_flow("2026-12-27 20:06:20", "192.168.1.10", "1.1.1.1", 443),
])

result1 = state.process_batch(batch1)

print("\nTEST 1 - Initial batch")
print("Emitted:", len(result1))
print("Pending:", len(state.pending))

# --------------------------------------------------
# TEST 2: Out-of-order flow still inside buffer
# --------------------------------------------------

batch2 = pd.DataFrame([
    make_flow("2026-12-27 20:06:19", "192.168.1.10", "9.9.9.9", 8080),
    make_flow("2026-12-27 20:06:30", "192.168.1.10", "4.4.4.4", 22),
])

result2 = state.process_batch(batch2)

print("\nTEST 2 - Late flow inside buffer")
print("Emitted:", len(result2))
print("Pending:", len(state.pending))

assert len(result2) == 2

assert result2["Src_FlowCount"].tolist() == [2, 3]

print("PASS: Buffered late flow processed chronologically.")

# --------------------------------------------------
# TEST 3: Reject a flow older than emitted timestamp
# --------------------------------------------------

late_batch = pd.DataFrame([
    make_flow("2026-12-27 20:06:19", "192.168.1.10", "7.7.7.7", 53)
])

try:
    state.process_batch(late_batch)
    raise AssertionError("Late flow was not rejected!")

except ValueError as error:
    print("\nTEST 3 - Already-emitted timestamp")
    print("Correctly rejected:", error)

# --------------------------------------------------
# TEST 4: Flush remaining buffered flows
# --------------------------------------------------

remaining = state.flush()

print("\nTEST 4 - Final flush")
print("Remaining records emitted:", len(remaining))
print("Pending after flush:", len(state.pending))

print("\n" + "=" * 60)
print("ALL LATE FLOW TESTS PASSED!")
print("=" * 60)
