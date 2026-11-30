# Research diagnostic: reverse FIN before forward FIN

This isolated test and patch are **not a validated extractor** and are not
connected to the application or training runner. The original CICFlowMeter
source file at commit `98a5ebad0df579cc8b43eedd3421b3ae87699901` (source SHA-256
`c66cb2d4fd97b8f3d0dac74e116e0cf12fe7de99508350222b474d876237e05e`) checks
`getBwdFINFlags() + getBwdFINFlags() == 2` in both directional FIN branches.
The proposed `tcp_fin_diagnostic.patch` (SHA-256
`d948c0006bc160eabba3c110c3e98e4a061dc86f3f68ceea34cf5640dc925053`)
replaces the first term with the forward FIN count in each branch. It is a
candidate implementation of a policy that waits for FINs in both directions,
not a claim that all TCP termination, retransmission or connection-reuse cases
are handled correctly.

`tcp_half_close.pcap` has six TCP packets on one tuple. The server's FIN is
followed by a client ACK and then the client FIN. Packets occur 0.1 seconds
apart. `create_tcp_half_close.py` regenerates the fixture at a new path; its
SHA-256 is `6c848c0462a9e30560888c9e2e2a1608f9d4df26defd2933d9bc26876abb70fb`.
The expected result under the two-direction FIN policy is one six-packet flow
lasting 0.5 seconds.

The original retained CSV emitted two rows (4 packets / 0.3 seconds, then 2
packets / 0.1 seconds). The diagnostic candidate emitted one row with all six
packets / 0.5 seconds and two FIN flags. Both account for six packets, so simple
packet-count equality alone would not detect this wrong boundary. The ordinary
known-flow fixture still passed 18 selected checks with the candidate; its
retained output is `tcp_fin_candidate_known.csv`.

The candidate was compiled and run separately with the same experimental macOS
Java 8 / locally patched jNetPcap environment described in
`SINGLE_PACKET_DIAGNOSTIC.md`. It applies the FIN patch only, not the separate
single-packet patch. Input and output CSVs are retained here; the compiled
class was temporary. To repeat, independently build the documented source,
apply `tcp_fin_diagnostic.patch` in a separate copy, compile against the same
pinned dependencies, put the candidate class first on the Java classpath, and
run `cic.cs.unb.ca.ifm.Cmd` on the retained PCAP into a new directory.

The retained outcomes can be checked without Java using:

```sh
backend/.venv/bin/python -m pytest -q backend/tests/test_tcp_fin_diagnostic.py
```

This test covers one close sequence. More fixtures are required for FIN in the
opposite order, retransmitted FINs, RST, one-sided and incomplete closes,
timeouts, reused tuples, fragments, other protocols, and cross-platform/native
parity before the change can be frozen or used in a model.

## Follow-up: retransmitted FIN

A seven-packet version of the same exchange repeats the server FIN with the
same TCP sequence number before the client's ACK and FIN. With the first FIN
candidate, only six packets appear in the output: the repeated FIN is silently
dropped. This demonstrates that the first patch does **not** solve general TCP
flow handling.

A second, isolated research candidate (`tcp_fin_retransmit_diagnostic.patch`,
SHA-256 `1d9eca969b6e14af7e5964b8b45b48c7941f1a9f116bfe0461e7a6d25d248a96`)
records repeated FIN packets and tests whether each direction has seen at least
one FIN. It produced one seven-packet flow with three observed FIN packets for
this fixture. On the earlier six-packet fixture its output matched the first
candidate except for a six-hour timestamp-format difference: the earlier run
used the host timezone while the new run explicitly used UTC. The new
candidate also passed the 18 selected ordinary TCP/UDP checks. The seven-packet
PCAP and both candidate outputs are retained as `tcp_fin_retransmit*` files;
`create_tcp_fin_retransmit.py` recreates the PCAP at a new path. Test these
retained outcomes with `backend/tests/test_tcp_fin_diagnostic.py`.

This candidate has not been combined with the singleton patch. It remains
experimental, and the tests cannot establish general retransmission handling,
network identity, model feature correctness, or platform parity. In particular,
ACKs after FIN, RST, reordered packets, connection reuse, zero-duration features,
and FINs after closure still need explicit handling and tests. Timezone is part
of the extraction configuration and must be pinned for any row-level linkage.
