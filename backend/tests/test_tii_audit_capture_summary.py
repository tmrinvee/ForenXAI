import zipfile

import pandas as pd

from research.tii_audit_capture_summary import summarize
from research.tii_combine_extractions import combine
from research.tii_feature_match_audit import audit


def test_reports_unique_and_unmatched_by_capture(tmp_path):
    entries = []
    fields = 'Flow ID,Src IP,Src Port,Dst IP,Dst Port,Protocol,Timestamp,Feature'
    for name in ('a', 'b'):
        pcap = tmp_path / f'{name}.pcap'
        pcap.write_bytes(name.encode())
        table = tmp_path / f'{name}.csv'
        table.write_text(f'{fields}\n{name},192.0.2.1,80,198.51.100.2,1000,6,t,10\n')
        entries.append((name, pcap, table))
    batch, result, output = (tmp_path / n for n in ('batch', 'audit', 'summary'))
    combine(entries, batch)
    author = tmp_path / 'author.zip'
    with zipfile.ZipFile(author, 'w') as archive:
        archive.writestr('data.csv', fields + ',Label,Traffic Type,Traffic Subtype\na,192.0.2.1,80,198.51.100.2,1000,6,t,10,Benign,Benign,Benign\n')
    audit(batch / 'local_flows.csv', author, result)
    counts = summarize(batch, result, output)
    assert counts.loc['a', 'unique_candidate'] == 1
    assert counts.loc['b', 'unmatched'] == 1
    assert pd.read_csv(output / 'candidate_source_labels.csv')['unique_candidate_flows'].tolist() == [1]
