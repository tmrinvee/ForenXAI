# TON-IoT source check for the missing model classes

Checked on 28 November 2026 while looking for packet captures and labels for
the nine-class study. This check did not produce a training set.

The [UNSW dataset page](https://research.unsw.edu.au/projects/toniot-datasets)
states that network PCAP files and timestamped security-event ground truth
exist. Its published download link redirected to Microsoft sign-in when tested;
no raw TON-IoT capture or ground-truth event file was retrieved. This does not
establish that the files are unavailable through other authorized access.

The [University of Queensland dataset description](https://staff.itee.uq.edu.au/marius/NIDS_datasets/)
describes a CICFlowMeter-derived version of TON-IoT, including 1,348 rows
published as MITM and 19,126 as Backdoor. Backdoor is not automatically the
study's Exploit class: its mapping needs a documented definition. The dataset
description is evidence of source labels, not independent packet-level
verification. Its linked download returned an HTML application page rather than
a dataset file in this check; the full data were not acquired.

A [third-party mirror](https://www.kaggle.com/datasets/dhoogla/cictoniot)
describes the University of Queensland derived dataset. Its public metadata
lists a parquet and a feature-description CSV for the current version, but no
raw PCAP or security-event file. The mirror lists CC BY-NC-SA 4.0. Its
provenance and license should be checked against the original publisher before
any use. The published table is not a substitute for regenerating features from
the corresponding raw PCAP with the fixed study extractor; it also does not
demonstrate independent capture/session-level splits.

To use TON-IoT for the proposed protocol, obtain the relevant original PCAPs,
security-event ground-truth tables, and collection documentation through the
publisher's authorized access. Then audit timestamps, labels, capture grouping
and feature compatibility. No class count above represents a validated
nine-class training sample, and no claim about model performance follows.
