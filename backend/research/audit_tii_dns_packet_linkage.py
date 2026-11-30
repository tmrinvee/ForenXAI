"""Independently compare unambiguous TII UDP flows with their original packet records.

This intentionally does not assign labels or establish attack ground truth. A
unique 5-tuple is used only after requiring one output row for that tuple; every
packet for it in the capture is then checked against counts, lengths and time.
The selected subset excludes fragments, truncated frames and reused tuples.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from pathlib import Path

from scapy.all import Ether, IP, UDP, RawPcapReader


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


def key(src, sport, dst, dport):
    return tuple(sorted(((str(src), int(sport)), (str(dst), int(dport)))))


def audit(capture, flows, ledger, utc_offset_minutes, matches=None):
    capture_digest, flow_digest, ledger_digest = sha256(capture), sha256(flows), sha256(ledger)
    counts = Counter()
    rows = defaultdict(list)
    with open(flows, newline='') as f:
        for line, row in enumerate(csv.DictReader(f), start=2):
            if row['Protocol'] != '17':
                counts['non_udp_output_rows'] += 1
                continue
            rows[key(row['Src IP'], row['Src Port'], row['Dst IP'], row['Dst Port'])].append((line, row))
    candidate = {}
    with open(ledger, newline='') as f:
        for row in csv.DictReader(f):
            if row['capture_id'] == 'bruteforce_dns':
                if row['capture_sha256'] != capture_digest or row['flow_csv_sha256'] != flow_digest:
                    raise ValueError('Ledger provenance does not match the capture and flow CSV')
                row_number = int(row['flow_csv_row'])
                if row_number in candidate:
                    raise ValueError('Duplicate flow row in the candidate ledger')
                candidate[row_number] = row
    groups = defaultdict(list)
    invalid_keys = set()
    reader = RawPcapReader(str(capture))
    try:
        if reader.linktype != 1 or reader.nano:
            raise ValueError('This audit requires Ethernet PCAP with microsecond timestamps')
        for raw, metadata in reader:
            counts['packet_records'] += 1
            try:
                ether = Ether(raw)
                if ether.type != 0x0800 or not ether.haslayer(IP):
                    counts['non_ipv4_packets'] += 1
                    continue
                ip = ether[IP]
                if ip.proto != 17:
                    counts['non_udp_packets'] += 1
                    continue
                if ip.frag != 0 or ip.flags.MF or not ip.haslayer(UDP):
                    counts['fragment_or_malformed_udp_packets'] += 1
                    # A noninitial fragment has no ports; because its identity
                    # is unknown, the whole capture must be considered before
                    # concluding any UDP tuple is complete.
                    continue
                udp = ip[UDP]
                flow_key = key(ip.src, udp.sport, ip.dst, udp.dport)
                if metadata.caplen != metadata.wirelen or ip.len is None or udp.len is None or udp.len < 8 or len(bytes(ip)) < ip.len:
                    invalid_keys.add(flow_key)
                    counts['truncated_or_invalid_udp_packets'] += 1
                    continue
                micros = int(metadata.sec) * 1_000_000 + int(metadata.usec)
                groups[flow_key].append((micros, str(ip.src), int(udp.sport), str(ip.dst), int(udp.dport), int(udp.len) - 8))
                counts['parsed_udp_packets'] += 1
            except (ValueError, IndexError, TypeError) as exc:
                counts['parse_errors'] += 1
                if counts['parse_errors'] > 10:
                    raise ValueError('Too many packet parse failures') from exc
    finally:
        reader.close()
    tz = timezone(timedelta(minutes=utc_offset_minutes))
    mismatches, source_labels = Counter(), Counter()
    details = []
    for flow_key, flow_rows in rows.items():
        if len(flow_rows) != 1:
            counts['output_tuple_reused_rows'] += len(flow_rows)
            continue
        line, row = flow_rows[0]
        if line not in candidate:
            counts['no_unique_publisher_candidate'] += 1
            continue
        packets = groups.get(flow_key, [])
        if not packets or flow_key in invalid_keys:
            counts['missing_or_invalid_packet_group'] += 1
            continue
        if counts['fragment_or_malformed_udp_packets'] or counts['parse_errors']:
            # Fragment packets cannot be confidently assigned to tuples here.
            counts['capture_has_unassignable_packets'] += 1
            continue
        packets.sort(key=lambda p: p[0])
        expected_start = (row['Src IP'], int(row['Src Port']), row['Dst IP'], int(row['Dst Port']))
        if packets[0][1:5] != expected_start:
            counts['first_packet_direction_disagrees'] += 1
            continue
        fwd = [p for p in packets if p[1:5] == expected_start]
        bwd = [p for p in packets if p[1:5] != expected_start]
        src_time = datetime.strptime(row['Timestamp'], '%d/%m/%Y %I:%M:%S %p').replace(tzinfo=tz)
        expected = {
            'Total Fwd Packet': len(fwd), 'Total Bwd packets': len(bwd),
            'Total Length of Fwd Packet': sum(p[5] for p in fwd),
            'Total Length of Bwd Packet': sum(p[5] for p in bwd),
            'Fwd Header Length': 8 * len(fwd), 'Bwd Header Length': 8 * len(bwd),
            'Flow Duration': packets[-1][0] - packets[0][0],
        }
        bad = [name for name, value in expected.items() if Decimal(row[name]) != value]
        if int(src_time.timestamp()) != packets[0][0] // 1_000_000:
            bad.append('Timestamp seconds')
        counts['candidate_rows_checked'] += 1
        if bad:
            mismatches.update(bad)
            counts['rows_with_mismatch'] += 1
            if len(details) < 12:
                details.append({'flow_csv_row': line, 'mismatched_fields': bad})
        else:
            counts['packet_fields_agree'] += 1
            c = candidate[line]
            source_labels[(c['source_label'], c['source_traffic_type'], c['source_traffic_subtype'])] += 1
            if matches is not None:
                matches.append({
                    'flow_csv_row': line, 'published_csv_row': c['published_csv_row'],
                    'source_label': c['source_label'], 'source_traffic_type': c['source_traffic_type'],
                    'source_traffic_subtype': c['source_traffic_subtype'],
                    'review_status': 'PACKET_FIELDS_AGREE_LABEL_UNVERIFIED',
                    'session_id': '', 'split': '',
                })
    return {
        'scope': 'Unique candidate linkage only; does not prove labels, flow segmentation for reused tuples, other features, or train readiness.',
        'pcap_sha256': capture_digest, 'flow_csv_sha256': flow_digest, 'ledger_sha256': ledger_digest,
        'timestamp_utc_offset_minutes_assumed': utc_offset_minutes,
        'counts': dict(counts), 'field_mismatches': dict(mismatches),
        'publisher_source_labels_for_agreeing_rows': [{'label': a, 'type': b, 'subtype': c, 'rows': n} for (a,b,c),n in source_labels.items()],
        'first_mismatch_examples': details,
    }


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--capture', required=True)
    p.add_argument('--flows', required=True)
    p.add_argument('--ledger', required=True)
    p.add_argument('--utc-offset-minutes', type=int, required=True)
    p.add_argument('--output', required=True)
    p.add_argument('--matching-rows-output', help='Optional new CSV of matching row references (not training labels)')
    a = p.parse_args()
    if not -720 <= a.utc_offset_minutes <= 840:
        p.error('Offset must be between -720 and 840 minutes')
    if Path(a.output).exists() or (a.matching_rows_output and Path(a.matching_rows_output).exists()):
        p.error('Output files must not already exist')
    matches = [] if a.matching_rows_output else None
    result = audit(a.capture, a.flows, a.ledger, a.utc_offset_minutes, matches)
    if a.matching_rows_output:
        fields = ['flow_csv_row', 'published_csv_row', 'source_label', 'source_traffic_type',
                  'source_traffic_subtype', 'review_status', 'session_id', 'split']
        with open(a.matching_rows_output, 'x', newline='') as f:
            writer = csv.DictWriter(f, fieldnames=fields)
            writer.writeheader()
            writer.writerows(matches)
        result['matching_rows_sha256'] = sha256(a.matching_rows_output)
    with open(a.output, 'x') as f:
        json.dump(result, f, indent=2, allow_nan=False)
        f.write('\n')
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
