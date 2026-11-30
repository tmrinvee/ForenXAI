"""Generate matched investigation views and summarize actual, anonymous study responses."""
import argparse
from collections import defaultdict
import csv
import html
import json
from pathlib import Path
import statistics
from app.services.incident_service import build_incidents


def item_row(event):
    values=[event.get('flow_index'),event.get('timestamp',''),f"{event.get('source_ip','')}:{event.get('source_port','')}",
            f"{event.get('destination_ip','')}:{event.get('destination_port','')}",event.get('predicted_class',''),
            ', '.join(str(x) for x in event.get('candidate_packet_numbers',[]))]
    return '<tr>'+''.join('<td>'+html.escape(str(x))+'</td>' for x in values)+'</tr>'


def materials(analysis):
    incident=analysis.get('incident_analysis')
    if not incident:
        incident=build_incidents(analysis.get('ml_analysis',{}).get('findings',[]),analysis.get('packets',[]),analysis.get('sha256',''))
    groups=incident['incidents'];events=[e for g in groups for e in g['timeline']]
    ids=[e['flow_index'] for e in events]
    if len(ids)!=len(set(ids)):raise ValueError('Flow IDs must be unique in study views')
    header='''<!doctype html><html><head><meta charset="utf-8"><style>
body{font:15px system-ui,sans-serif;max-width:1100px;margin:2rem auto;padding:0 1rem;color:#18263b}
table{border-collapse:collapse;width:100%;margin-bottom:1.5rem}td,th{border:1px solid #bcc8d5;padding:.5rem;text-align:left}
th{background:#eaf1f8}.note{padding:.75rem;background:#fff5de}</style></head><body>
<h1>Investigation findings</h1><p class="note">Packet numbers are candidate tuple matches, not confirmed flow membership. Investigate using the supplied evidence and tasks.</p>'''
    table_header='<table><tr><th>Flow</th><th>Time</th><th>Source</th><th>Destination</th><th>Model label</th><th>Candidate packets (up to 50)</th></tr>'
    flow=header+'<h2>Flow list</h2>'+table_header+''.join(item_row(e) for e in sorted(events,key=lambda e:e['flow_index']))+'</table></body></html>'
    grouped=header+''.join('<h2>'+html.escape(str(group.get('incident_id','Candidate')))+'</h2>'+table_header+
        ''.join(item_row(e) for e in group['timeline'])+'</table>' for group in groups)+'</body></html>'
    return flow,grouped,ids


def summarize(key, rows):
    """Descriptive paired statistics only; user-provided key and responses."""
    answers={}
    for entry in key['tasks']:
        ident=(str(entry['case_id']),str(entry['task_id']))
        if ident in answers:raise ValueError('Duplicate case/task in answer key')
        answers[ident]=str(entry['expected']).strip().casefold()
    seen=set();observations=[]
    for row in rows:
        participant=row['participant_id'].strip();case=row['case_id'].strip();task=row['task_id'].strip();condition=row['condition'].strip()
        if not participant or condition not in ('flow','grouped'):raise ValueError('Invalid participant or condition')
        ident=(case,task); trial=(participant,case,task)
        if ident not in answers or trial in seen:raise ValueError('Unknown task or duplicate participant/case/task')
        seen.add(trial)
        seconds=float(row['elapsed_seconds'])
        if not 0<seconds<86400:raise ValueError('Elapsed seconds must be positive and below one day')
        observations.append({'participant_id':participant,'condition':condition,'seconds':seconds,
                             'correct':str(row['response']).strip().casefold()==answers[ident]})
    per_participant=defaultdict(lambda:defaultdict(list))
    for obs in observations:per_participant[obs['participant_id']][obs['condition']].append(obs)
    paired=[v for v in per_participant.values() if 'flow' in v and 'grouped' in v]
    summaries={}
    for condition in ('flow','grouped'):
        # Equal participant weight avoids treating multiple trials as independent people.
        people=[v[condition] for v in paired]
        summaries[condition]={'mean_participant_task_seconds':statistics.mean(statistics.mean(x['seconds'] for x in person) for person in people) if people else None,
            'mean_participant_accuracy':statistics.mean(statistics.mean(x['correct'] for x in person) for person in people) if people else None}
    return {'participants_total':len(per_participant),'participants_with_both_conditions':len(paired),
            'trial_count':len(observations),'paired_descriptive_summary':summaries,
            'note':'Descriptive results only; no statistical significance or expert-benefit conclusion. Check task balance, order and expertise separately.'}


def main():
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest='command',required=True)
    m=sub.add_parser('materials');m.add_argument('analysis_json');m.add_argument('output_directory')
    a=sub.add_parser('summarize');a.add_argument('answer_key_json');a.add_argument('responses_csv');a.add_argument('output_json')
    args=p.parse_args()
    if args.command=='materials':
        out=Path(args.output_directory)
        if out.exists() and any(out.iterdir()):raise FileExistsError('Output directory must be empty')
        out.mkdir(parents=True,exist_ok=True)
        analysis=json.loads(Path(args.analysis_json).read_text())
        flow,grouped,ids=materials(analysis)
        (out/'flow.html').write_text(flow,encoding='utf-8');(out/'grouped.html').write_text(grouped,encoding='utf-8')
        (out/'manifest.json').write_text(json.dumps({'flow_indices':ids,'warning':'Candidate packet matches are not verified flow membership.'},indent=2))
        print('Generated matched views:',out)
    else:
        out=Path(args.output_json)
        if out.exists():raise FileExistsError('Output already exists')
        key=json.loads(Path(args.answer_key_json).read_text())
        with open(args.responses_csv,newline='',encoding='utf-8') as f:result=summarize(key,list(csv.DictReader(f)))
        out.write_text(json.dumps(result,indent=2));print('Saved descriptive results:',out)
if __name__=='__main__':main()
