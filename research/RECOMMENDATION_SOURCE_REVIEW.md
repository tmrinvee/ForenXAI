# Recommendation reference coverage

Reviewed 29 November 2026. The application uses a small, locally stored,
manually curated set of paraphrases. It does not fetch NIST or MITRE pages at
analysis time. References are background for human investigation: a model
prediction does not establish that an attack, vulnerability, or ATT&CK
technique occurred, nor does a reference automatically support every suggested
action. Packet numbers are candidate tuple matches, not verified flow links.

The current model's 15 non-benign labels now all have at least one relevant
class-related source in addition to the general forensic and incident-response
references. The proposed five-class labels have coverage as well. This means
there is a starting reference, **not** that the corpus is complete or adequate
for every case. In particular, some sources are examples covering only part of
a broad category:

| Prediction | Source and scope |
| --- | --- |
| DoS, DDoS | [MITRE T1498](https://attack.mitre.org/techniques/T1498/) describes network denial of service; not all denial of service is network exhaustion. |
| Brute Force, Bruteforce | [MITRE T1110](https://attack.mitre.org/techniques/T1110/) describes brute-force credential techniques. |
| Reconnaissance, PortScan | [MITRE T1046](https://attack.mitre.org/techniques/T1046/) describes service discovery, one possible form of reconnaissance. |
| Slowloris | [MITRE T1499](https://attack.mitre.org/techniques/T1499/) discusses endpoint resource exhaustion. |
| C2Beaconing | [MITRE T1071](https://attack.mitre.org/techniques/T1071/) describes one communication technique; it does not confirm command and control. |
| Exfiltration | [MITRE T1041](https://attack.mitre.org/techniques/T1041/) describes just one possible exfiltration channel. |
| MITM | [MITRE T1557](https://attack.mitre.org/techniques/T1557/) provides adversary-in-the-middle background. |
| Exploit, Exploitation, Web Attack, WebBased | [MITRE T1190](https://attack.mitre.org/techniques/T1190/) concerns public-facing applications; not all exploitation or web activity fits it. |
| API | [NIST SP 800-204](https://csrc.nist.gov/pubs/sp/800/204/final) discusses API security specifically in microservices; it is not proof of API abuse. |
| BufferOverflow | [MITRE CWE-120](https://cwe.mitre.org/data/definitions/120.html) describes unchecked buffer copying, one specific weakness, not all buffer errors. |
| DNS | [NIST SP 800-81r3](https://csrc.nist.gov/pubs/sp/800/81/r3/final) provides DNS security and logging background; NIST notes possible errata. |
| TLSSSL | [NIST SP 800-52r2](https://csrc.nist.gov/pubs/sp/800/52/r2/final) discusses TLS implementations. [NIST has decided to revise it](https://csrc.nist.gov/projects/crypto-publication-review-project/completed-reviews); it should not be treated as evidence of malicious activity. |
| Evasion | [NIST SP 800-94](https://csrc.nist.gov/pubs/sp/800/94/final) is broad intrusion-detection background published in 2007. It does not establish evasion. |

Every supported class also receives general context from [NIST SP
800-86](https://csrc.nist.gov/pubs/sp/800/86/final) and [NIST SP
800-61r3](https://csrc.nist.gov/pubs/sp/800/61/r3/final). Benign is not
presented as a threat recommendation. Unknown labels receive general guidance
only and cannot use generated class-specific RAG.

The default output is deterministic suggestions and source lookup, not generated
RAG. Optional local RAG is enabled with `FORENXAI_RAG_ENABLED=1`, requires the
separately provided local Qwen GGUF and `llama-cpp-python`, and runs without
external model calls. It receives the predicted class, count, and reviewed
source excerpts, not packet payloads or investigator comments. JSON shape and
source IDs are checked; a cited ID does **not** establish that the generated
sentence follows from that source. Generation failure, invalid output, and
unknown classes retain the deterministic suggestions. No local GGUF was
present during this review, so generation was tested with a stub and the
unavailable-model fallback was tested; real model output and usefulness still
need expert evaluation on both operating systems.
