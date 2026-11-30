import pandas as pd
import pytest
from research.tii_combine_extractions import combine


def test_combines_and_preserves_capture_and_original_csv_row(tmp_path):
    paths = []
    for i in range(2):
        pcap = tmp_path / f'{i}.pcap'
        pcap.write_bytes(f'fake-{i}'.encode())
        table = tmp_path / f'{i}.csv'
        table.write_text('Flow ID,Feature\nf1,1\nf2,2\n')
        paths.append((f'cap{i}', pcap, table))
    result = combine(paths, tmp_path / 'out')
    rows = pd.read_csv(tmp_path / 'out' / 'local_flows.csv')
    assert rows['audit_capture_id'].tolist() == ['cap0', 'cap0', 'cap1', 'cap1']
    assert rows['audit_original_row'].tolist() == [2, 3, 2, 3]
    assert [x['flow_rows'] for x in result['captures']] == [2, 2]
    with pytest.raises(FileExistsError):
        combine(paths, tmp_path / 'out')


def test_rejects_duplicate_capture_and_inconsistent_headers(tmp_path):
    pcap1, pcap2 = tmp_path / 'a.pcap', tmp_path / 'b.pcap'
    pcap1.write_bytes(b'a')
    pcap2.write_bytes(b'b')
    csv1, csv2 = tmp_path / 'a.csv', tmp_path / 'b.csv'
    csv1.write_text('Flow ID,Feature\nf,1\n')
    csv2.write_text('Flow ID,Other\nf,2\n')
    with pytest.raises(ValueError, match='same PCAP'):
        combine([('a', pcap1, csv1), ('b', pcap1, csv2)], tmp_path / 'out1')
    with pytest.raises(ValueError, match='headers'):
        combine([('a', pcap1, csv1), ('b', pcap2, csv2)], tmp_path / 'out2')
