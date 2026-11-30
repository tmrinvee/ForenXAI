"""Independently check TII TCP flow candidates against original packet records.

One output row per bidirectional tuple is necessary but not sufficient for a
match. Fragments exclude every tuple sharing their IP pair; truncated, malformed or
tagged IP frames cause a conservative capture-wide refusal. This checks linkage, not the correctness of attack labels.
"""
from __future__ import annotations
import argparse, csv, hashlib, json, socket, struct
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation
from pathlib import Path
from scapy.utils import RawPcapReader


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


def key(src, sport, dst, dport):
    return tuple(sorted(((str(src), int(sport)), (str(dst), int(dport)))))


def audit(capture, flows, ledger, capture_id, utc_offset_minutes, matches=None):
    capture_hash, flows_hash, ledger_hash = map(sha256, (capture, flows, ledger))
    counts = Counter()
    rows = defaultdict(list)
    with open(flows, newline='') as f:
        for line, row in enumerate(csv.DictReader(f), start=2):
            if row['Protocol'] != '6':
                counts['non_tcp_output_rows'] += 1
                continue
            rows[key(row['Src IP'], row['Src Port'], row['Dst IP'], row['Dst Port'])].append((line, row))
    candidate = {}
    with open(ledger, newline='') as f:
        for row in csv.DictReader(f):
            if row['capture_id'] != capture_id:
                continue
            if row['capture_sha256'] != capture_hash or row['flow_csv_sha256'] != flows_hash:
                raise ValueError('Ledger provenance does not match capture and flow CSV')
            line = int(row['flow_csv_row'])
            if line in candidate:
                raise ValueError('Duplicate flow row in candidate ledger')
            candidate[line] = row
    if not candidate:
        raise ValueError('No candidate ledger rows for capture')
    # Store packet summaries only for candidate output tuples. Duplicate output
    # tuples are retained in rows but are never confirmed as a single flow.
    groups = defaultdict(list)
    fragmented_pairs = set()
    reader = RawPcapReader(str(capture))
    try:
        if reader.linktype != 1 or reader.nano:
            raise ValueError('This audit requires Ethernet PCAP with microsecond timestamps')
        for raw, metadata in reader:
            counts['packet_records'] += 1
            # Even a truncated or malformed unassignable packet could belong to
            # an otherwise complete TCP tuple; conservatively disable matches.
            if metadata.caplen != metadata.wirelen or len(raw) != metadata.caplen or len(raw) < 14:
                counts['unassignable_packets'] += 1
                continue
            eth_type = struct.unpack_from('!H', raw, 12)[0]
            if eth_type in (0x8100, 0x88a8, 0x9100):
                counts['unassignable_packets'] += 1
                counts['tagged_ethernet_packets'] += 1
                continue
            if eth_type != 0x0800:
                counts['non_ipv4_packets'] += 1
                continue
            if len(raw) < 34 or raw[14] >> 4 != 4:
                counts['unassignable_packets'] += 1
                continue
            ihl = (raw[14] & 15) * 4
            total = struct.unpack_from('!H', raw, 16)[0]
            proto = raw[23]
            if ihl < 20 or total < ihl or len(raw) < 14 + total:
                counts['unassignable_packets'] += 1
                continue
            if proto != 6:
                counts['non_tcp_packets'] += 1
                continue
            frag = struct.unpack_from('!H', raw, 20)[0]
            if frag & 0x3fff:
                counts['fragmented_tcp_packets'] += 1
                fragmented_pairs.add(tuple(sorted((socket.inet_ntoa(raw[26:30]), socket.inet_ntoa(raw[30:34])))))
                continue
            off = 14 + ihl
            if total < ihl + 20:
                counts['unassignable_packets'] += 1
                continue
            tcp_header = (raw[off + 12] >> 4) * 4
            if tcp_header < 20 or total < ihl + tcp_header:
                counts['unassignable_packets'] += 1
                continue
            src, dst = socket.inet_ntoa(raw[26:30]), socket.inet_ntoa(raw[30:34])
            sport, dport = struct.unpack_from('!HH', raw, off)
            flow_key = key(src, sport, dst, dport)
            counts['parsed_tcp_packets'] += 1
            if flow_key in rows:
                micros = int(metadata.sec) * 1_000_000 + int(metadata.usec)
                groups[flow_key].append((micros, src, sport, dst, dport, total - ihl - tcp_header, tcp_header))
    finally:
        reader.close()
    tz = timezone(timedelta(minutes=utc_offset_minutes))
    mismatch, source_labels = Counter(), Counter()
    first = []
    for flow_key, flow_rows in rows.items():
        if len(flow_rows) != 1:
            counts['output_tuple_reused_rows'] += len(flow_rows)
            continue
        line, row = flow_rows[0]
        if line not in candidate:
            counts['no_unique_publisher_candidate'] += 1
            continue
        if counts['unassignable_packets']:
            counts['capture_has_unassignable_packets'] += 1
            continue
        if tuple(sorted((flow_key[0][0], flow_key[1][0]))) in fragmented_pairs:
            counts['ip_pair_has_fragmented_tcp_packets'] += 1
            continue
        packets = groups.get(flow_key, [])
        if not packets:
            counts['missing_packet_group'] += 1
            continue
        packets.sort(key=lambda p: p[0])
        direction = (row['Src IP'], int(row['Src Port']), row['Dst IP'], int(row['Dst Port']))
        if packets[0][1:5] != direction:
            counts['first_packet_direction_disagrees'] += 1
            continue
        fwd = [p for p in packets if p[1:5] == direction]
        bwd = [p for p in packets if p[1:5] != direction]
        expected = {'Total Fwd Packet': len(fwd), 'Total Bwd packets': len(bwd),
                    'Total Length of Fwd Packet': sum(p[5] for p in fwd),
                    'Total Length of Bwd Packet': sum(p[5] for p in bwd),
                    'Fwd Header Length': sum(p[6] for p in fwd),
                    'Bwd Header Length': sum(p[6] for p in bwd),
                    'Flow Duration': packets[-1][0] - packets[0][0]}
        try:
            bad = [name for name, value in expected.items() if Decimal(row[name]) != value]
            start = datetime.strptime(row['Timestamp'], '%d/%m/%Y %I:%M:%S %p').replace(tzinfo=tz)
        except (InvalidOperation, ValueError) as exc:
            raise ValueError(f'Invalid flow field at CSV row {line}') from exc
        if int(start.timestamp()) != packets[0][0] // 1_000_000:
            bad.append('Timestamp seconds')
        counts['candidate_rows_checked'] += 1
        if bad:
            counts['rows_with_mismatch'] += 1
            mismatch.update(bad)
            if len(first) < 12:
                first.append({'flow_csv_row': line, 'mismatched_fields': bad})
            continue
        counts['packet_fields_agree'] += 1
        c = candidate[line]
        source_labels[(c['source_label'], c['source_traffic_type'], c['source_traffic_subtype'])] += 1
        if matches is not None:
            matches.append({'flow_csv_row': line, 'published_csv_row': c['published_csv_row'],
                'source_label': c['source_label'], 'source_traffic_type': c['source_traffic_type'],
                'source_traffic_subtype': c['source_traffic_subtype'],
                'review_status': 'PACKET_FIELDS_AGREE_LABEL_UNVERIFIED', 'session_id': '', 'split': ''})
    return {'scope': 'TCP packet-field linkage only; attack labels, reused tuples, other features and independent sessions remain unverified.',
        'capture_id': capture_id, 'pcap_sha256': capture_hash, 'flow_csv_sha256': flows_hash,
        'ledger_sha256': ledger_hash, 'timestamp_utc_offset_minutes_assumed': utc_offset_minutes,
        'counts': dict(counts), 'field_mismatches': dict(mismatch),
        'publisher_source_labels_for_agreeing_rows': [{'label': a, 'type': b, 'subtype': c, 'rows': n} for (a,b,c), n in source_labels.items()],
        'first_mismatch_examples': first}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('capture', 'flows', 'ledger', 'capture-id', 'output'):
        p.add_argument('--' + name, required=True)
    p.add_argument('--utc-offset-minutes', type=int, required=True)
    p.add_argument('--matching-rows-output')
    a = p.parse_args()
    if not -720 <= a.utc_offset_minutes <= 840:
        p.error('Offset must be between -720 and 840 minutes')
    if Path(a.output).exists() or (a.matching_rows_output and Path(a.matching_rows_output).exists()):
        p.error('Output files must not already exist')
    matches = [] if a.matching_rows_output else None
    result = audit(a.capture, a.flows, a.ledger, a.capture_id, a.utc_offset_minutes, matches)
    if matches is not None:
        fields = ['flow_csv_row', 'published_csv_row', 'source_label', 'source_traffic_type', 'source_traffic_subtype', 'review_status', 'session_id', 'split']
        with open(a.matching_rows_output, 'x', newline='') as f:
            w = csv.DictWriter(f, fieldnames=fields)
            w.writeheader()
            w.writerows(matches)
        result['matching_rows_sha256'] = sha256(a.matching_rows_output)
    with open(a.output, 'x') as f:
        json.dump(result, f, indent=2, allow_nan=False)
        f.write('\n')
    print(json.dumps(result, indent=2))

if __name__ == '__main__':
    main()
