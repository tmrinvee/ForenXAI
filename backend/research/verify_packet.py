"""Verify a saved packet record against a supplied original case capture."""
import argparse
import json
from pathlib import Path
from app.services.packet_verification import verify_packet_reference


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('analysis_json');p.add_argument('evidence_capture');p.add_argument('packet_number',type=int)
    a=p.parse_args();data=json.loads(Path(a.analysis_json).read_text())
    packet=next((item for item in data.get('packets',[]) if item.get('packet_number')==a.packet_number),None)
    if packet is None:p.error('Packet number is not recorded in the analysis')
    result=verify_packet_reference(a.evidence_capture,data.get('sha256'),packet)
    print(json.dumps(result,indent=2))
if __name__=='__main__':main()
