"""Build synthetic packet-identity fixtures and pilot study views, not real attacks."""
import argparse
from datetime import datetime,timezone
from hashlib import sha256
import json
from pathlib import Path
from scapy.all import Ether,IP,TCP,Raw,wrpcap
from app.services.pcap_service import extract_packets
from app.services.incident_service import build_incidents
from research.investigator_study import materials


def create_case(out, name, source, distractor, destination, epoch):
    # Manually assigned predictions for validating the UI/study machinery.
    rows=[(source,destination,12001,22,epoch),(distractor,destination,12002,80,epoch+2),
          (source,destination,12003,443,epoch+4)]
    packets=[];findings=[]
    for i,(src,dst,sport,dport,timestamp) in enumerate(rows):
        pkt=Ether(src='02:00:00:00:00:01',dst='02:00:00:00:00:02')/IP(src=src,dst=dst)/TCP(sport=sport,dport=dport,flags='S')/Raw(bytes([i]))
        pkt.time=timestamp;packets.append(pkt)
        findings.append({'flow_index':i,'predicted_class':'Synthetic finding','confidence':.8,'is_threat':True,
            'probabilities':{'synthetic':.8,'other':.2},'metadata':{'Timestamp':datetime.fromtimestamp(timestamp,timezone.utc).isoformat(),
              'Src IP':src,'Dst IP':dst,'Src Port':sport,'Dst Port':dport,'Protocol':6}})
    case=out/name;case.mkdir(parents=True)
    path=case/'evidence.pcap';wrpcap(str(path),packets)
    digest=sha256(path.read_bytes()).hexdigest();extracted=extract_packets(path)
    analysis={'case_id':name,'file_name':path.name,'sha256':digest,'ml_analysis':{'findings':findings},'packets':extracted}
    analysis['incident_analysis']=build_incidents(findings,extracted,digest)
    (case/'analysis.json').write_text(json.dumps(analysis,indent=2))
    flat,grouped,_=materials(analysis)
    (case/'flow.html').write_text(flat,encoding='utf-8');(case/'grouped.html').write_text(grouped,encoding='utf-8')
    return [{'case_id':name,'task_id':'host','expected':source}, {'case_id':name,'task_id':'packet','expected':'1'}]


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('output_directory');a=p.parse_args();out=Path(a.output_directory)
    if out.exists() and any(out.iterdir()):raise FileExistsError('Output must be empty')
    out.mkdir(parents=True,exist_ok=True)
    keys=create_case(out,'A','192.0.2.10','192.0.2.60','198.51.100.20',1700000000)
    keys+=create_case(out,'B','192.0.2.11','192.0.2.61','198.51.100.21',1700001000)
    (out/'answer_key.json').write_text(json.dumps({'tasks':keys},indent=2))
    (out/'TASKS.txt').write_text('Synthetic training cases only; no real attack or model inference.\n\n1. Which source IP appears in flows to destination ports 22 and 443?\n2. What is the candidate packet number for that source and destination port 22? Verify the record using the supplied evidence and hash. A tuple candidate alone does not prove ML-flow membership.\n')
    print('Synthetic pilot fixtures created:',out)
if __name__=='__main__':main()
