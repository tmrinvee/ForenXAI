"""Verify that a different Windows installation can configure the extractor."""

import json
import os
from pathlib import Path
import subprocess
import sys

import pytest


def test_configured_paths_are_used_by_extractor(tmp_path):
    root = tmp_path / "CICFlowMeter installation"
    root.mkdir()
    (root / "pom.xml").write_text("<project/>")
    native = root / "jnetpcap" / "win" / "jnetpcap-1.4.r1425"
    native.mkdir(parents=True)
    (native / "jnetpcap.dll").write_bytes(b"fixture")
    maven = tmp_path / "mvn.cmd"
    maven.write_text("fixture")
    editcap = tmp_path / "editcap.exe"
    editcap.write_text("fixture")

    environment = os.environ.copy()
    environment.update({
        "FORENXAI_CICFLOWMETER_ROOT": str(root),
        "FORENXAI_MAVEN_EXECUTABLE": str(maven),
        "FORENXAI_EDITCAP_EXECUTABLE": str(editcap),
    })
    # Do not let machine-specific overrides affect this isolated configuration.
    for key in ("FORENXAI_JNETPCAP_NATIVE_DIR", "FORENXAI_INSTALLED_NATIVE_DIR", "FORENXAI_NPCAP_NATIVE_DIR"):
        environment.pop(key, None)

    command = (
        "import json; from app.services import cicflowmeter_service as s; "
        "s._validate_configuration(); env=s._build_environment(); "
        "print(json.dumps({'root':str(s.CICFLOWMETER_ROOT),"
        "'maven':str(s.MAVEN_EXECUTABLE),'editcap':str(s.EDITCAP_EXECUTABLE),"
        "'native':str(s.JNETPCAP_NATIVE_DIR),'path':env['PATH']}))"
    )
    result = subprocess.run(
        [sys.executable, "-c", command],
        cwd=Path(__file__).resolve().parents[1],
        env=environment,
        capture_output=True,
        text=True,
        check=True,
    )
    configured = json.loads(result.stdout.splitlines()[-1])
    assert configured["root"] == str(root)
    assert configured["maven"] == str(maven)
    assert configured["editcap"] == str(editcap)
    assert configured["native"] == str(native)
    assert configured["path"].split(os.pathsep)[0] == str(native)


def test_failed_extraction_does_not_accept_partial_csv(monkeypatch, tmp_path):
    from app.services import cicflowmeter_service as service

    capture = tmp_path / "capture.pcap"
    output = tmp_path / "out"
    output.mkdir()
    (output / "capture.pcap_Flow.csv").write_text("header\npartial\n")
    monkeypatch.setattr(service, "_build_environment", lambda: {})
    monkeypatch.setattr(
        service.subprocess,
        "run",
        lambda *args, **kwargs: subprocess.CompletedProcess(
            args[0], 1, stdout="", stderr="extractor failed"
        ),
    )

    with pytest.raises(RuntimeError, match="may be incomplete"):
        service._run_cicflowmeter(capture, output)


def test_reanalysis_does_not_overwrite_previous_flow_csv(monkeypatch, tmp_path):
    from app.services import cicflowmeter_service as service
    monkeypatch.setattr(service, "_use_mac_extractor", lambda: False)

    case_id = "FX-20261119-120000"
    case = tmp_path / "cases" / case_id
    case.mkdir(parents=True)
    evidence = case / "capture.pcap"
    evidence.write_bytes(b"capture fixture")
    root = tmp_path / "extractor"
    root.mkdir()
    monkeypatch.setattr(service, "CICFLOWMETER_ROOT", root)
    monkeypatch.setattr(service, "_case_directory", lambda _: case)
    monkeypatch.setattr(service, "_validate_configuration", lambda: None)
    output_number = iter(("first", "second"))

    def fake_run(capture, output_directory):
        output = output_directory / "capture.pcap_Flow.csv"
        output.write_text(next(output_number))
        return output, subprocess.CompletedProcess([], 0)

    monkeypatch.setattr(service, "_run_cicflowmeter", fake_run)
    first = service.generate_flow_csv(evidence, case_id)
    second = service.generate_flow_csv(evidence, case_id)
    assert first != second
    assert first.read_text() == "first"
    assert second.read_text() == "second"
