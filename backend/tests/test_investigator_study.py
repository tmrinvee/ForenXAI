import pytest
from research.investigator_study import materials, summarize


def test_matched_views_escape_untrusted_text_and_cover_same_items():
    e={'flow_index':2,'timestamp':'time','source_ip':'<script>x</script>','destination_ip':'b','predicted_class':'test','candidate_packet_numbers':[7]}
    analysis={'incident_analysis':{'incidents':[{'incident_id':'I-1','timeline':[e]}]}}
    flat,grouped,ids=materials(analysis)
    assert ids==[2]
    assert '&lt;script&gt;x&lt;/script&gt;' in flat and '&lt;script&gt;x&lt;/script&gt;' in grouped
    assert '<script>x</script>' not in flat
    assert '<td>7</td>' in flat and '<td>7</td>' in grouped


def test_summarize_requires_real_paired_observations():
    key={'tasks':[{'case_id':'A','task_id':'1','expected':'A'},{'case_id':'B','task_id':'1','expected':'B'}]}
    rows=[{'participant_id':'p1','case_id':'A','condition':'flow','task_id':'1','response':'a','elapsed_seconds':'10'},
          {'participant_id':'p1','case_id':'B','condition':'grouped','task_id':'1','response':'wrong','elapsed_seconds':'20'}]
    result=summarize(key,rows)
    assert result['participants_with_both_conditions']==1
    assert result['paired_descriptive_summary']['flow']['mean_participant_accuracy']==1
    assert result['paired_descriptive_summary']['grouped']['mean_participant_accuracy']==0
    with pytest.raises(ValueError):summarize(key,rows+[rows[0]])


def test_fixture_materials_preserve_same_event_set():
    import json
    from pathlib import Path
    path=Path(__file__).resolve().parents[1]/'research/study/synthetic_pilot/A/analysis.json'
    analysis=json.loads(path.read_text())
    flat,grouped,ids=materials(analysis)
    assert sorted(ids)==[0,1,2]
    for number in ids:
        marker=f'<td>{number}</td>'
        assert flat.count(marker)>=1 and grouped.count(marker)>=1
    assert '198.51.100.20:22' in flat and '198.51.100.20:22' in grouped
