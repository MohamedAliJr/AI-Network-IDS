import threading
from scapy.packet import Packet
from scapy.sessions import DefaultSession
from functools import wraps

from cicflowmeter.writer import output_writer_factory

from .constants import EXPIRED_UPDATE, PACKETS_PER_GC
from .features.context import PacketDirection, get_packet_flow_key
from .flow import Flow
from .utils import get_logger


def synchronized_flow(method):
    @wraps(method)
    def wrapper(self, *args, **kwargs):
        with self._lock:
            return method(self, *args, **kwargs)

    return wrapper


class FlowSession(DefaultSession):
    """Creates a list of network flows."""

    def __init__(
        self, output_mode=None, output=None, fields=None, verbose=False, *args, **kwargs
    ):
        self.flows: dict[tuple, Flow] = {}
        self.verbose = verbose
        self.fields = fields
        self.output_mode = output_mode
        self.output = output
        self.logger = get_logger(self.verbose)
        self.packets_count = 0
        self.output_writer = output_writer_factory(self.output_mode, self.output)

        # NEW: lock protecting self.flows
        self._lock = threading.RLock()

        super(FlowSession, self).__init__(*args, **kwargs)

    @synchronized_flow
    def toPacketList(self):
        # Sniffer finished all the packets it needed to sniff.
        # It is not a good place for this, we need to somehow define a finish signal for AsyncSniffer
        # Use the lock to avoid races with background GC (if any)
        with self._lock:
            self.garbage_collect(None)
            # Finalize the writer before removing it
            close = getattr(self.output_writer, "close", None)

            if callable(close):
                close()

            del self.output_writer
        return super(FlowSession, self).toPacketList()

    @synchronized_flow
    def process(self, pkt: Packet):
        """
        Needed for use in scapy versions above 2.5 because of a breaking change in scapy.
        Functionality is same as on_packet_received, but returnvalues are added.
        """
        self.logger.debug(f"Packet {self.packets_count}: {pkt}")
        count = 0
        direction = PacketDirection.FORWARD

        if "TCP" not in pkt and "UDP" not in pkt:
            return None  # Do not return the packet, prevents Scapy from printing

        try:
            packet_flow_key = get_packet_flow_key(pkt, direction)
            # Acquire lock only while accessing self.flows
            with self._lock:
                flow = self.flows.get((packet_flow_key, count))
        except Exception:
            return None

        self.packets_count += 1
        new_flow = False

        # If there is no forward flow with a count of 0
        if flow is None:
            # There might be one of it in reverse
            direction = PacketDirection.REVERSE
            packet_flow_key = get_packet_flow_key(pkt, direction)
            flow = self.flows.get((packet_flow_key, count))


        # Detect a new TCP connection reusing a closed flow's endpoints.
        if flow is not None and "TCP" in pkt:
            flags = pkt["TCP"].flags
            both_fin_seen = (
                len(getattr(flow, "fin_directions", set())) == 2
            )

            if "S" in flags and "A" not in flags and both_fin_seen:
                old_key = (packet_flow_key, count)

                with self._lock:
                    should_export = self.flows.get(old_key) is flow
                    if should_export:
                        del self.flows[old_key]

                if should_export:
                    self.output_writer.write(
                        flow.get_data(self.fields)
                    )

                flow = None

        if flow is None:
            # Create a new flow (we need to insert into dict under lock)
            direction = PacketDirection.FORWARD
            flow = Flow(pkt, direction)
            new_flow = True
            packet_flow_key = get_packet_flow_key(pkt, direction)
            with self._lock:
                self.flows[(packet_flow_key, count)] = flow

        elif (pkt.time - flow.latest_timestamp) > EXPIRED_UPDATE:
            expired = EXPIRED_UPDATE
            while (pkt.time - flow.latest_timestamp) > expired:
                count += 1
                expired += EXPIRED_UPDATE
                with self._lock:
                    flow = self.flows.get((packet_flow_key, count))

                if flow is None:
                    flow = Flow(pkt, direction)
                    new_flow = True
                    with self._lock:
                        self.flows[(packet_flow_key, count)] = flow
                    break

        if not new_flow:
            flow.add_packet(pkt, direction)
        
        # Track TCP connection termination
        if "TCP" in pkt:
            flags = pkt["TCP"].flags

            if not hasattr(flow, "fin_directions"):
                flow.fin_directions = set()

            if "F" in flags:
                flow.fin_directions.add(direction)

            if "R" in flags:
                flow.rst_seen = True
                self.garbage_collect(pkt.time)
                return None        

        # call garbage_collect only occasionally; the background GC thread will cover periodic execution
        if self.packets_count % PACKETS_PER_GC == 0 or flow.duration > 120:
            self.garbage_collect(pkt.time)

        return None

    def get_flows(self):
        return self.flows.values()

    @synchronized_flow
    def garbage_collect(self, latest_time) -> None:
        # TODO: Garbage Collection / Feature Extraction should have a separate thread
        # Acquire lock while we iterate and delete flows
        with self._lock:
            keys = list(self.flows.keys())
        for k in keys:
            # get flow without holding lock to minimize lock hold time
            with self._lock:
                flow = self.flows.get(k)
            if not flow:
                continue

            if latest_time is None:
                should_export = True
            else:
                idle_time = float(latest_time - flow.latest_timestamp)

                reset_seen = getattr(flow, "rst_seen", False)

                both_fin_seen = (
                    len(getattr(flow, "fin_directions", set())) == 2
                )

                should_export = (
                    reset_seen
                    or (both_fin_seen and idle_time >= 1.0)
                    or idle_time >= EXPIRED_UPDATE
                    or flow.duration >= 90
                )

            if not should_export:
                continue

            # Write the flow out - writer may perform IO (do it outside the lock)
            data = flow.get_data(self.fields)

            # Now safely delete the entry under lock
            with self._lock:
                # re-check existence
                if k in self.flows:
                    del self.flows[k]

            # Finally write to output (IO outside the lock)
            self.output_writer.write(data)
            self.logger.debug(f"Flow Collected! Remain Flows = {len(self.flows)}")

    @synchronized_flow
    def flush_flows(self):
        # Write all remaining flows to output (for end of sniffing)
        with self._lock:
            items = list(self.flows.values())
            self.flows.clear()
        for flow in items:
            self.output_writer.write(flow.get_data(self.fields))
        
        close = getattr(self.output_writer, "close", None)

        if callable(close):
            close()

        del self.output_writer
