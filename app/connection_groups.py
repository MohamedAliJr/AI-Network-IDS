"""Group recent flow records by bidirectional TCP endpoints and capture time."""
from datetime import timedelta

import pandas as pd

CONNECTION_GAP = timedelta(seconds=60)


def parse_flow_times(values):
    """Parse Java capture timestamps and the older SQLite-style timestamps."""
    times = pd.to_datetime(values, format="%d/%m/%Y %I:%M:%S %p", errors="coerce")
    for pattern in ("%d/%m/%Y %H:%M:%S", "%Y-%m-%d %H:%M:%S"):
        missing = times.isna()
        times.loc[missing] = pd.to_datetime(values.loc[missing], format=pattern, errors="coerce")
    return times


def group_connections(flows):
    """Return display groups. Rows without usable TCP endpoints stay separate."""
    times = parse_flow_times(flows.timestamp)
    ordered = flows.assign(capture_time=times).sort_values(["capture_time", "id"])
    groups = {}
    last_seen = {}
    for row in ordered.itertuples():
        fields = (row.src_ip, row.src_port, row.dst_ip, row.dst_port)
        group = row.id
        if all(pd.notna(value) for value in (*fields, row.protocol, row.capture_time)) and row.protocol == 6:
            endpoints = tuple(sorted(((row.src_ip, int(row.src_port)), (row.dst_ip, int(row.dst_port)))))
            if endpoints in last_seen:
                previous_time, previous_group = last_seen[endpoints]
                if row.capture_time - previous_time <= CONNECTION_GAP:
                    group = previous_group
            last_seen[endpoints] = (row.capture_time, group)
        groups.setdefault(group, []).append(row.id)
    return groups
