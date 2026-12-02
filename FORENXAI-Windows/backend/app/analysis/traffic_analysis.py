from collections import Counter
from app.services.analysis_cancellation_service import raise_if_analysis_cancelled


def build_traffic_summary(
    packets: list[dict],
    cancellation_event=None,
) -> dict:

    total_packets = len(packets)
    total_bytes = 0
    protocol_counter = Counter()
    source_counter = Counter()
    destination_counter = Counter()

    for index, packet in enumerate(packets):
        if index % 256 == 0:
            raise_if_analysis_cancelled(cancellation_event)
        total_bytes += packet["packet_length"]
        protocol_counter[packet["protocol"]] += 1
        if packet["source_ip"]:
            source_counter[packet["source_ip"]] += 1
        if packet["destination_ip"]:
            destination_counter[packet["destination_ip"]] += 1

    raise_if_analysis_cancelled(cancellation_event)

    return {

        "total_packets":
            total_packets,

        "total_bytes":
            total_bytes,

        "protocols":
            dict(protocol_counter),

        "top_source_ips":
            source_counter.most_common(5),

        "top_destination_ips":
            destination_counter.most_common(5)
    }
