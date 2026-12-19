
import sqlite3
from contextlib import closing
from pathlib import Path

import pandas as pd
import streamlit as st

import altair as alt

import json

from datetime import datetime, timedelta, timezone

from app.capture_files import capture_time
from app.connection_groups import group_connections, parse_flow_times
from app.settings import SETTINGS, project_path

BASE_DIR = Path(__file__).resolve().parent.parent
DB_PATH = project_path(SETTINGS["database"]["path"])

st.set_page_config(
    page_title="AI Network Monitor",
    page_icon="🛡️",
    layout="wide",
)

st.html("""
<style>
    [data-testid="stSelectbox"] input {
        caret-color: transparent;
        cursor: pointer;
    }

    [data-testid="stTab"] .react-aria-SelectionIndicator {
        width: calc(100% + 4px);
    }
</style>
""")

st.title("🛡️ AI Network Monitor")
st.caption(
    "Live network flow monitoring and analysis"
)



def connect_filtered_flows():
    """Scope dashboard flow queries without altering the database or health checks."""
    db = sqlite3.connect(DB_PATH.as_uri() + "?mode=ro", uri=True, timeout=10)
    try:
        now = datetime.now()
        cutoff = now - timedelta(minutes=st.session_state.get("flow_time_range", 60))
        source = st.session_state["traffic_source"]
        def visible(path):
            captured = capture_time(path)
            return captured is not None and cutoff <= captured <= now

        db.create_function("dashboard_flow_visible", 1, visible, deterministic=True)
        scope = "" if source == "All traffic" else "AND dashboard_flow_visible(source_file)"
        db.execute(f"""
            CREATE TEMP VIEW flows AS
            SELECT * FROM main.flows
            WHERE NOT (protocol IS 0 AND dst_port IS 0
                AND COALESCE(json_extract(features_json, '$.extractor_revision'), '') = 'java-cicflowmeter')
            {scope}
        """)
        return db
    except Exception:
        db.close()
        raise


def show_traffic_filters():
    source_column, detail_column = st.columns(2)
    with source_column:
        source = st.selectbox(
            "Traffic source", ["Live traffic", "All traffic"], index=1, key="traffic_source"
        )
    with detail_column:
        if source == "Live traffic":
            labels = {5: "Last 5 minutes", 60: "Last hour", 360: "Last 6 hours", 1440: "Last 24 hours"}
            st.selectbox("Time range", [5, 60, 360, 1440], index=1, format_func=labels.__getitem__, key="flow_time_range")


def compact_bar_chart(data, category, x_title):
    if data.empty:
        st.info("No data available.")
        return

    chart = (
        alt.Chart(data)
        .mark_bar()
        .encode(
            x=alt.X(
                f"{category}:N",
                title=x_title,
                axis=alt.Axis(labelAngle=-30),
                scale=alt.Scale(
                    paddingInner=0.8,
                    paddingOuter=0.8,
                    align=0,
                ),
            ),
            y=alt.Y(
                "flow_count:Q",
                title="Number of Flows",
                scale=alt.Scale(
                    zero=True,
                    domainMin=0,
                ),
                axis=alt.Axis(tickMinStep=1),
            ),
            tooltip=[
                alt.Tooltip(
                    f"{category}:N",
                    title=x_title,
                ),
                alt.Tooltip(
                    "flow_count:Q",
                    title="Flows",
                ),
            ],
        )
    )

    st.altair_chart(
        chart,
        width="stretch",
        height="content",
    )


def show_ai_detection():
    st.subheader("AI Detection")
    try:
        with closing(connect_filtered_flows()) as db:
            exists = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='flow_predictions'").fetchone()
            if not exists:
                st.info("No predictions table yet. Start python -m app.inference without --dry-run.")
                return
            counts = db.execute("""SELECT COUNT(*),
                COALESCE(SUM(p.status='predicted' AND p.predicted_label='BENIGN'), 0),
                COALESCE(SUM(p.status='predicted' AND p.predicted_label<>'BENIGN'), 0),
                COALESCE(SUM(p.status='error'), 0),
                COALESCE(SUM(p.flow_id IS NULL), 0)
                FROM flows f LEFT JOIN flow_predictions p ON p.flow_id=f.id""").fetchone()
            categories = pd.read_sql_query("""SELECT p.predicted_label AS category, COUNT(*) AS flow_count
                FROM flows f JOIN flow_predictions p ON p.flow_id=f.id
                WHERE p.status='predicted' GROUP BY p.predicted_label ORDER BY flow_count DESC""", db)
            columns = {row[1] for row in db.execute("PRAGMA table_info(flow_predictions)")}
            forest_score = "p.random_forest_score" if "random_forest_score" in columns else "NULL"
            recent = pd.read_sql_query(f"""SELECT f.id, f.timestamp, f.src_ip, f.src_port, f.dst_ip, f.dst_port, f.protocol,
                p.status, p.predicted_label, p.model_score AS autoencoder_score,
                {forest_score} AS random_forest_score, p.error_message, p.predicted_at
                FROM flows f JOIN flow_predictions p ON p.flow_id=f.id
                ORDER BY p.predicted_at DESC, f.id DESC LIMIT 100""", db)
    except sqlite3.Error as error:
        st.error(f"Prediction database error: {error}")
        return
    total, benign, attack, errors, pending = counts
    cols = st.columns(5)
    for col, name, value in zip(cols, ["Total flows", "Predicted BENIGN", "Predicted attack", "Input errors", "Pending"], counts):
        col.metric(name, value)
    st.subheader("Predicted categories")
    compact_bar_chart(categories, "category", "Predicted category")
    st.subheader("Latest prediction results")
    show = st.selectbox("Prediction filter", ["All", "Predicted attacks", "BENIGN", "Errors"], key="prediction_filter")
    matching = recent
    if show == "Predicted attacks":
        matching = recent[(recent.status == "predicted") & (recent.predicted_label != "BENIGN")]
    elif show == "BENIGN":
        matching = recent[(recent.status == "predicted") & (recent.predicted_label == "BENIGN")]
    elif show == "Errors":
        matching = recent[recent.status == "error"]

    groups = group_connections(recent)
    connection_ids = {
        flow_id: group_id for group_id, flow_ids in groups.items() for flow_id in flow_ids
    }
    table = matching.copy()
    table.insert(1, "Connection", table.id.map(connection_ids))
    # Keep the most recent groups first and preserve row order within each group.
    group_order = {group: rank for rank, group in enumerate(table.Connection.unique())}
    table = table.sort_values(
        "Connection",
        key=lambda values: values.map(group_order),
        kind="stable",
    )
    st.caption(
        "Related TCP records share a Connection ID when their endpoints match in either direction "
        "and their recorded starts are at most 60 seconds apart. The filter applies to individual "
        "rows within the latest 100 processed flows."
    )
    if not table.status.eq("error").any():
        table = table.drop(columns="error_message")
    st.dataframe(
        table, hide_index=True, width="stretch",
        column_config={
            "autoencoder_score": st.column_config.NumberColumn("Autoencoder score", format="%.4f"),
            "random_forest_score": st.column_config.NumberColumn(
                "Random Forest score", format="%.4f",
                help="Score for the named attack, or the strongest known attack candidate for UNKNOWN_ATTACK. Blank if the forest did not run or the row has not been reprocessed.",
            ),
        },
    )


@st.fragment(run_every=SETTINGS["dashboard"]["refresh_seconds"])
def show_live_flows():

    if not DB_PATH.exists():
        st.warning("SQLite database not found.")
        return

    try:
        with closing(connect_filtered_flows()) as db:
            stats = db.execute("""
                SELECT
                    COUNT(*),
                    COUNT(DISTINCT src_ip),
                    COUNT(DISTINCT dst_ip)
                FROM flows
            """).fetchone()

            last_received = db.execute("""
                SELECT received_at
                FROM flows
                ORDER BY id DESC
                LIMIT 1
            """).fetchone()

            receiver_heartbeat = db.execute("""
                SELECT last_successful_poll
                FROM receiver_status
                WHERE id = 1
            """).fetchone()

            monitor_health = db.execute("""
                SELECT service_state, checked_at
                FROM monitor_health
                WHERE id = 1
            """).fetchone()

            protocol_stats = pd.read_sql_query("""
                SELECT
                    CASE protocol
                        WHEN 6 THEN 'TCP'
                        WHEN 17 THEN 'UDP'
                        WHEN 1 THEN 'ICMP'
                        ELSE CAST(protocol AS TEXT)
                    END AS protocol,
                    COUNT(*) AS flow_count
                FROM flows
                GROUP BY protocol
                ORDER BY flow_count DESC
            """, db)

            port_stats = pd.read_sql_query("""
                SELECT
                    CAST(dst_port AS TEXT) AS port,
                    COUNT(*) AS flow_count
                FROM flows
                GROUP BY dst_port
                ORDER BY flow_count DESC
                LIMIT 10
            """, db)

            activity_stats = pd.read_sql_query("""
                SELECT
                    timestamp,
                    COUNT(*) AS flow_count
                FROM (
                    SELECT timestamp
                    FROM flows
                    WHERE timestamp IS NOT NULL
                    ORDER BY id DESC
                    LIMIT 1000
                )
                GROUP BY timestamp
            """, db)

            source_stats = pd.read_sql_query("""
                SELECT
                    src_ip,
                    COUNT(*) AS flow_count
                FROM flows
                WHERE src_ip IS NOT NULL
                GROUP BY src_ip
                ORDER BY flow_count DESC
                LIMIT 10
            """, db)

            destination_stats = pd.read_sql_query("""
                SELECT
                    dst_ip,
                    COUNT(*) AS flow_count
                FROM flows
                WHERE dst_ip IS NOT NULL
                GROUP BY dst_ip
                ORDER BY flow_count DESC
                LIMIT 10
            """, db)

    except sqlite3.Error as error:
        st.error(f"Database error: {error}")
        return

    total, source_ips, destination_ips = stats
    if total == 0:
        st.info("No flows match the selected traffic source and time range.")

    overview_tab, traffic_tab, explorer_tab, detection_tab = st.tabs(
        [
            "📊 Overview",
            "📈 Traffic Analysis",
            "🔍 Flow Explorer",
            "🛡️ AI Detection",
        ]
    )

    # Dashboard sections share the selected traffic scope.
    with overview_tab:
        col1, col2, col3 = st.columns(3)

        col1.metric("Total Flows", total)
        col2.metric("Unique Source IPs", source_ips)
        col3.metric("Unique Destination IPs", destination_ips)

        st.subheader("Monitoring Activity")

        if last_received and last_received[0]:
            last_time = datetime.strptime(
                last_received[0],
                "%Y-%m-%d %H:%M:%S",
            ).replace(tzinfo=timezone.utc)

            now = datetime.now(timezone.utc)

            elapsed = max(
                0,
                int((now - last_time).total_seconds()),
            )

            if elapsed < 60:
                elapsed_text = f"{elapsed} seconds ago"
            elif elapsed < 3600:
                elapsed_text = f"{elapsed // 60} minutes ago"
            else:
                hours = elapsed // 3600
                elapsed_text = (
                    f"{hours} hour{'s' if hours != 1 else ''} ago"
                )


            activity_col1, activity_col2 = st.columns(
                [2, 1],
                vertical_alignment="center",
            )

            with activity_col1:
                st.caption("Last Flow Imported")
                st.markdown(
                    f"<div style='font-size: 1.5rem; font-weight: 500;'>"
                    f"{elapsed_text}</div>",
                    unsafe_allow_html=True,
                )

            with activity_col2:
                st.caption(
                    "Last import: "
                    + last_time.astimezone().strftime(
                        "%Y-%m-%d %H:%M:%S"
                    )
                )

        else:
            st.info("No flow records have been imported yet.")


        st.subheader("System Health")

        # Check Windows receiver heartbeat.
        receiver_recent = False
        poll_age = None

        if receiver_heartbeat and receiver_heartbeat[0]:
            last_poll = datetime.strptime(
                receiver_heartbeat[0],
                "%Y-%m-%d %H:%M:%S",
            ).replace(tzinfo=timezone.utc)

            poll_age = max(
                0,
                int(
                    (datetime.now(timezone.utc) - last_poll)
                    .total_seconds()
                ),
            )

            receiver_recent = poll_age <= SETTINGS["dashboard"]["health_stale_seconds"]

        # Check LAB-MONITOR health freshness.
        monitor_recent = False
        monitor_age = None
        service_state = "unknown"

        if monitor_health:
            service_state, checked_at = monitor_health

            checked_time = datetime.strptime(
                checked_at,
                "%Y-%m-%d %H:%M:%S",
            ).replace(tzinfo=timezone.utc)

            monitor_age = max(
                0,
                int(
                    (datetime.now(timezone.utc) - checked_time)
                    .total_seconds()
                ),
            )

            monitor_recent = monitor_age <= SETTINGS["dashboard"]["health_stale_seconds"]

        # Display three components side by side.
        col1, col2, col3 = st.columns(3)

        with col1:
            st.markdown("**Windows Receiver**")

            if receiver_recent:
                st.success("CONNECTED")
            else:
                st.warning("NO RECENT POLL")

            if poll_age is not None:
                st.caption(f"Last successful poll: {poll_age}s ago")
            else:
                st.caption("No heartbeat available")

        with col2:
            st.markdown("**LAB-MONITOR**")

            if monitor_recent:
                st.success("REACHABLE")
            else:
                st.warning("NO RECENT HEALTH CHECK")

            if monitor_age is not None:
                st.caption(f"Last health check: {monitor_age}s ago")
            else:
                st.caption("No health data available")

        with col3:
            st.markdown("**CICFlowMeter**")

            if not monitor_recent:
                st.warning("STATUS UNKNOWN")

            elif service_state == "active":
                st.success("RUNNING")

            elif service_state == "inactive":
                st.warning("STOPPED")

            elif service_state == "failed":
                st.error("FAILED")

            else:
                st.warning(service_state.upper())

            if monitor_recent:
                st.caption("Service status verified")
            else:
                st.caption(
                    f"Last known state: {service_state.upper()} (stale)"
                )

    with traffic_tab:
        st.subheader("Network Activity Over Time")


        time_col, _ = st.columns([1, 4])

        with time_col:
            time_range = st.selectbox(
                "Time range",
                ["Last hour", "Last 6 hours", "Last 24 hours"],
                index=1,
                filter_mode=None,
            )

        hours = {
            "Last hour": 1,
            "Last 6 hours": 6,
            "Last 24 hours": 24,
        }[time_range]

        activity_stats["minute"] = parse_flow_times(activity_stats["timestamp"]).dt.floor("min")
        activity_stats = activity_stats.groupby("minute", as_index=False)["flow_count"].sum()

        if not activity_stats.empty:
            # Anchor the range to the latest recorded flow.
            end_time = activity_stats["minute"].max()
            start_time = end_time - pd.Timedelta(hours=hours)

            activity_stats = activity_stats[
                activity_stats["minute"] >= start_time
            ]

            # Add minutes with zero recorded flows.
            full_minutes = pd.date_range(
                start=start_time,
                end=end_time,
                freq="min",
            )

            activity_stats = (
                activity_stats
                .set_index("minute")["flow_count"]
                .reindex(full_minutes, fill_value=0)
                .rename_axis("minute")
                .reset_index()
            )


            activity_chart = (
                alt.Chart(activity_stats)
                .mark_line(interpolate="linear")
                .encode(
                    x=alt.X(
                        "minute:T",
                        title="Time",
                        axis=alt.Axis(
                            format="%H:%M",
                            tickCount=8,
                        ),
                    ),
                    y=alt.Y(
                        "flow_count:Q",
                        title="Flows per Minute",
                        scale=alt.Scale(
                            zero=True,
                            domainMin=0,
                        ),
                        axis=alt.Axis(tickMinStep=1),
                    ),
                    tooltip=[
                        alt.Tooltip(
                            "minute:T",
                            title="Minute",
                            format="%Y-%m-%d %H:%M",
                        ),
                        alt.Tooltip(
                            "flow_count:Q",
                            title="Number of Flows",
                        ),
                    ],
                )
            )

            # Detect the nearest minute when hovering
            nearest = alt.selection_point(
                nearest=True,
                on="pointerover",
                fields=["minute"],
                empty=False,
            )

            # Invisible points that make hovering easier
            hover_points = (
                alt.Chart(activity_stats)
                .mark_point(opacity=0)
                .encode(
                    x="minute:T",
                    tooltip=[
                        alt.Tooltip(
                            "minute:T",
                            title="Minute",
                            format="%Y-%m-%d %H:%M",
                        ),
                        alt.Tooltip(
                            "flow_count:Q",
                            title="Number of Flows",
                        ),
                    ],
                )
                .add_params(nearest)
            )

            # Vertical guide at the selected minute
            hover_rule = (
                alt.Chart(activity_stats)
                .mark_rule(color="gray")
                .encode(
                    x="minute:T",
                    opacity=alt.when(nearest)
                    .then(alt.value(0.5))
                    .otherwise(alt.value(0)),
                    tooltip=[
                        alt.Tooltip(
                            "minute:T",
                            title="Minute",
                            format="%Y-%m-%d %H:%M",
                        ),
                        alt.Tooltip(
                            "flow_count:Q",
                            title="Number of Flows",
                        ),
                    ],
                )
            )

            # Combine the existing line with the hover layers
            activity_chart = (
                activity_chart + hover_points + hover_rule
            )

            # Enable zooming and panning along the time axis.
            time_zoom = alt.selection_interval(
                bind="scales",
                encodings=["x"],
            )

            activity_chart = activity_chart.add_params(
                time_zoom
            )


            st.altair_chart(
                activity_chart,
                width="stretch",
                height="content",
            )

        else:
            st.info("No network activity available yet.")

        st.caption(
            "Time range is relative to the latest recorded flow. "
            "Chart uses the latest 1,000 stored flows."
        )

        st.divider()

        st.subheader("Network Traffic Statistics")

        chart1, chart2 = st.columns(2)

        with chart1:
            st.markdown("**Flows by Protocol**")
            compact_bar_chart(
                protocol_stats,
                "protocol",
                "Protocol",
            )

        with chart2:
            st.markdown("**Top Destination Ports**")
            compact_bar_chart(
                port_stats,
                "port",
                "Destination Port",
            )

        st.divider()

        st.subheader("IP Address Statistics")

        ip_col1, ip_col2 = st.columns(2)

        with ip_col1:
            st.markdown("**Top Source IPs**")
            compact_bar_chart(
                source_stats,
                "src_ip",
                "Source IP",
            )

        with ip_col2:
            st.markdown("**Top Destination IPs**")
            compact_bar_chart(
                destination_stats,
                "dst_ip",
                "Destination IP",
            )

    with explorer_tab:
        st.subheader("Flow Explorer")

        # Interactive filters
        col1, col2, col3, col4 = st.columns(4)

        with col1:
            src_filter = st.text_input(
                "Source IP",
                placeholder="e.g. 10.10.50.10"
            ).strip()

        with col2:
            dst_filter = st.text_input(
                "Destination IP",
                placeholder="e.g. 10.10.50.20"
            ).strip()

        with col3:
            protocol_filter = st.selectbox(
                "Protocol",
                ["All", "TCP", "UDP", "ICMP"]
            )

        with col4:
            port_filter = st.text_input(
                "Destination Port",
                placeholder="All ports"
            ).strip()

        # Build a parameterized SQLite query
        conditions = []
        params = []

        if src_filter:
            conditions.append("instr(src_ip, ?) > 0")
            params.append(src_filter)

        if dst_filter:
            conditions.append("instr(dst_ip, ?) > 0")
            params.append(dst_filter)

        protocol_map = {
            "TCP": 6,
            "UDP": 17,
            "ICMP": 1,
        }

        if protocol_filter != "All":
            conditions.append("protocol = ?")
            params.append(protocol_map[protocol_filter])

        if port_filter:
            try:
                port = int(port_filter)
                if not 0 <= port <= 65535:
                    raise ValueError
            except ValueError:
                st.warning(
                    "Destination port must be between 0 and 65535."
                )
                return

            conditions.append("dst_port = ?")
            params.append(port)

        where_clause = (
            " WHERE " + " AND ".join(conditions)
            if conditions else ""
        )

        # Retrieve matching flows from SQLite
        with closing(connect_filtered_flows()) as db:
            matching_count = db.execute(
                f"SELECT COUNT(*) FROM flows{where_clause}",
                params
            ).fetchone()[0]

            filtered_flows = pd.read_sql_query(
                f"""
                SELECT
                    id,
                    timestamp,
                    src_ip,
                    dst_ip,
                    src_port,
                    dst_port,
                    protocol,
                    received_at
                FROM flows
                {where_clause}
                ORDER BY id DESC
                LIMIT 100
                """,
                db,
                params=params
            )

        st.caption(
            f"Showing {len(filtered_flows)} "
            f"of {matching_count} matching flows"
        )


        st.dataframe(
            filtered_flows,
            width="stretch",
            hide_index=True,
        )

        if not filtered_flows.empty:
            st.download_button(
                label="Download Displayed Flows (CSV)",
                data=filtered_flows.to_csv(
                    index=False
                ).encode("utf-8"),
                file_name="network_flows.csv",
                mime="text/csv",
            )


        st.divider()

        with st.expander("🔍 Inspect Flow Details", expanded=False):

            if filtered_flows.empty:
                st.info("No flows available for inspection.")

            else:
                flow_ids = filtered_flows["id"].tolist()

                selected_id = st.selectbox(
                    "Select a flow to inspect",
                    options=flow_ids,
                    index=None,
                    placeholder="Choose a flow ID",
                    format_func=lambda flow_id: f"Flow #{flow_id}",
                )

                if selected_id is not None:
                    with closing(connect_filtered_flows()) as db:
                        result = db.execute(
                            """
                            SELECT features_json
                            FROM flows
                            WHERE id = ?
                            """,
                            (int(selected_id),),
                        ).fetchone()

                    if result is None:
                        st.warning("Selected flow no longer exists.")

                    else:
                        features = json.loads(result[0])

                        info1, info2 = st.columns(2)

                        with info1:
                            st.metric("Flow ID", selected_id)

                        with info2:
                            st.metric(
                                "Extracted Features",
                                len(features),
                            )

                        st.json(features, expanded=False)


    with detection_tab:
        show_ai_detection()


show_traffic_filters()
show_live_flows()
