"""Suricata signature alerts and protocol metadata for case review.

The engine uses a configured rules file and an isolated generated configuration.
Windows startup enables the feature; the engine and rules file remain external
prerequisites and are reported as not configured when either is unavailable.
"""
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
from app.services.analysis_cancellation_service import AnalysisCancelled, raise_if_analysis_cancelled

CONFIG = '''%YAML 1.1
---
vars:
  address-groups:
    HOME_NET: "[192.168.0.0/16,10.0.0.0/8,172.16.0.0/12]"
    EXTERNAL_NET: "!$HOME_NET"
    HTTP_SERVERS: "$HOME_NET"
    SMTP_SERVERS: "$HOME_NET"
    SQL_SERVERS: "$HOME_NET"
    DNS_SERVERS: "$HOME_NET"
    TELNET_SERVERS: "$HOME_NET"
    AIM_SERVERS: "$EXTERNAL_NET"
    DC_SERVERS: "$HOME_NET"
    DNP3_SERVER: "$HOME_NET"
    DNP3_CLIENT: "$HOME_NET"
    MODBUS_CLIENT: "$HOME_NET"
    MODBUS_SERVER: "$HOME_NET"
    ENIP_CLIENT: "$HOME_NET"
    ENIP_SERVER: "$HOME_NET"
  port-groups:
    HTTP_PORTS: "80"
    SHELLCODE_PORTS: "!80"
    ORACLE_PORTS: "1521"
    SSH_PORTS: "22"
    DNP3_PORTS: "20000"
    MODBUS_PORTS: "502"
    FILE_DATA_PORTS: "[80,110,143]"
    FTP_PORTS: "21"
rule-files:
  - forenxai.rules
default-rule-path: {rule_path}
outputs:
  - eve-log:
      enabled: yes
      filetype: regular
      filename: eve.json
      types:
        - alert
        - flow
        - http
        - dns
        - tls
        - ssh
logging:
  default-log-level: error
  outputs:
    - console:
        enabled: yes
'''
ALLOWED_EVENTS = frozenset(('alert', 'flow', 'http', 'dns', 'tls', 'ssh'))
MAX_ALERTS = 1000
MAX_EVE_BYTES = 8 * 1024 * 1024
TIMEOUT_SECONDS = 60
MODE = 'signature-detection-v1'


def _digest(path):
    result = hashlib.sha256()
    with Path(path).open('rb') as source:
        for block in iter(lambda: source.read(1024 * 1024), b''):
            result.update(block)
    return result.hexdigest()


def public_result(value):
    """Expose bounded, validated case results; reject unknown or legacy schemas."""
    if not isinstance(value, dict):
        return {'status': 'not_configured', 'reason': 'Suricata signature analysis was not run for this case.'}
    if value.get('status') in ('not_configured', 'not_run'):
        reason = value.get('reason')
        return {
            'status': 'not_configured',
            'reason': reason if isinstance(reason, str) and reason else 'Suricata signature analysis was not run for this case.',
        }
    if value.get('mode') != MODE:
        return {'status': 'not_configured', 'reason': 'Suricata signature analysis was not run for this case.'}
    if value.get('status') != 'completed':
        return {'status': 'failed', 'mode': MODE, 'reason': value.get('reason', 'Suricata signature analysis did not complete.')}
    counts, alerts = value.get('event_counts'), value.get('alerts')
    if (not isinstance(counts, dict) or any(k not in ALLOWED_EVENTS or type(v) is not int or v < 0 for k, v in counts.items())
            or not isinstance(alerts, list) or len(alerts) > MAX_ALERTS or not all(isinstance(x, dict) for x in alerts)):
        return {'status': 'failed', 'mode': MODE, 'reason': 'Invalid Suricata results.'}
    warnings = value.get('rules_warnings', [])
    if not isinstance(warnings, list) or any(not isinstance(item, str) for item in warnings):
        return {'status': 'failed', 'mode': MODE, 'reason': 'Invalid Suricata rule compatibility metadata.'}
    digest, rules_digest = value.get('capture_sha256', ''), value.get('rules_sha256', '')
    if any(not isinstance(d, str) or len(d) != 64 or any(c not in '0123456789abcdef' for c in d) for d in (digest, rules_digest)):
        return {'status': 'failed', 'mode': MODE, 'reason': 'Invalid evidence or rules checksum.'}
    fields = ('timestamp', 'src_ip', 'src_port', 'dest_ip', 'dest_port', 'proto', 'signature_id', 'signature', 'category', 'severity')
    safe = [{k: v for k, v in x.items() if k in fields and (isinstance(v, (str, int)) and not isinstance(v, bool))} for x in alerts]
    return {'status': 'completed', 'mode': MODE, 'capture_sha256': digest, 'rules_sha256': rules_digest,
            'engine_version': value.get('engine_version', ''),
            'rules_version': value.get('rules_version', ''),
            'rules_updated_at_utc': value.get('rules_updated_at_utc', ''),
            'rules_validated_with_engine': value.get('rules_validated_with_engine', ''),
            'event_counts': dict(counts), 'alerts': safe,
            'rules_warnings': warnings,
            'alert_count': counts.get('alert', 0), 'alerts_truncated': counts.get('alert', 0) > len(safe),
            'reason': 'Signature alerts require investigator verification; absence of alerts does not establish a clean capture.'}


def analyze_capture(evidence_file, cancellation_event=None, **_ignored):
    raise_if_analysis_cancelled(cancellation_event)
    mac_binary = Path('/opt/homebrew/bin/suricata')
    mac_rules = Path('/opt/homebrew/var/lib/suricata/rules/suricata.rules')
    auto_mac = sys.platform == 'darwin' and mac_binary.is_file() and mac_rules.is_file()
    program_files = Path(os.environ.get('ProgramFiles', r'C:\Program Files'))
    windows_binary = program_files / 'Suricata' / 'suricata.exe'
    windows_rules = Path(__file__).resolve().parents[2] / 'suricata' / 'rules' / 'suricata.rules'
    auto_windows = sys.platform == 'win32'
    default_enabled = '1' if auto_mac or auto_windows else '0'
    enabled = os.environ.get('FORENXAI_SURICATA_ENABLED', default_enabled)
    if enabled != '1':
        return {'status': 'not_configured', 'reason': 'Suricata signature analysis is disabled in windows-settings.cmd.'}
    executable = os.environ.get(
        'FORENXAI_SURICATA_EXECUTABLE',
        str(mac_binary if auto_mac else windows_binary if auto_windows else ''),
    )
    if not executable or not Path(executable).is_absolute() or not Path(executable).is_file():
        return {
            'status': 'not_configured',
            'reason': f'Suricata was not found at {executable or "the configured path"}. Install Suricata 7.0.x or 8.0.x, then set FORENXAI_SURICATA_EXECUTABLE in windows-settings.cmd.',
        }
    default_rules = mac_rules if auto_mac else windows_rules if auto_windows else Path()
    rules = Path(os.environ.get('FORENXAI_SURICATA_RULES', str(default_rules)))
    if not rules.is_absolute() or not rules.is_file():
        return {
            'status': 'not_configured',
            'reason': f'Suricata rules were not found at {rules}. Run 4-SETUP-SURICATA-RULES.cmd or set FORENXAI_SURICATA_RULES in windows-settings.cmd.',
        }
    process = None
    try:
        version = subprocess.run([executable, '-V'], capture_output=True, text=True, timeout=5, check=True)
        raise_if_analysis_cancelled(cancellation_event)
        version_output = f'{version.stdout}\n{version.stderr}'
        version_match = re.search(
            r'This is Suricata version (\d+)\.(\d+)\.(\d+) RELEASE',
            version_output,
            re.IGNORECASE,
        )
        if version_match is None or (int(version_match.group(1)), int(version_match.group(2))) not in {(7, 0), (8, 0)}:
            return {
                'status': 'failed',
                'mode': MODE,
                'reason': 'FORENXAI supports Suricata 7.0.x and 8.0.x. Update the configured engine and try again.',
            }
        engine_version = '.'.join(version_match.groups())
        with tempfile.TemporaryDirectory(prefix='forenxai-suricata-') as temp:
            work = Path(temp)
            source = Path(evidence_file)
            before = _digest(source)
            capture = work / 'evidence.pcap'
            shutil.copyfile(source, capture)
            if _digest(capture) != before or _digest(source) != before:
                raise ValueError('Evidence changed during copy')
            rules_hash = _digest(rules)
            rules_warnings = []
            rule_metadata = {}
            metadata_path = rules.with_name(rules.name + '.metadata.json')
            if metadata_path.is_file():
                try:
                    rule_metadata = json.loads(metadata_path.read_text(encoding='utf-8'))
                    if not isinstance(rule_metadata, dict):
                        rule_metadata = {}
                        rules_warnings.append('Suricata rule compatibility metadata is invalid.')
                    omitted = rule_metadata.get('omitted_file_magic_rules', 0)
                    if type(omitted) is int and omitted > 0:
                        rules_warnings.append(
                            f'{omitted} rules using file.magic were excluded because this Suricata build does not support that keyword.'
                        )
                    metadata_hash = rule_metadata.get('rules_sha256')
                    if not isinstance(metadata_hash, str) or metadata_hash != rules_hash:
                        rules_warnings.append('Rule update and validation metadata is missing or does not match the active rules file; refresh rules with 4-SETUP-SURICATA-RULES.cmd.')
                        rule_metadata = {}
                    elif rule_metadata.get('validated_with_engine') != engine_version:
                        validated_version = rule_metadata.get('validated_with_engine') or 'an unknown version'
                        rules_warnings.append(f'The active engine is Suricata {engine_version}, but the rules were syntax validated with Suricata {validated_version}.')
                except (OSError, json.JSONDecodeError, TypeError):
                    rules_warnings.append('Suricata rule compatibility metadata could not be read.')
            else:
                rules_warnings.append('Rule update and validation metadata is missing; refresh rules with 4-SETUP-SURICATA-RULES.cmd.')
            copied_rules = work / 'forenxai.rules'
            shutil.copyfile(rules, copied_rules)
            if _digest(copied_rules) != rules_hash or _digest(rules) != rules_hash:
                raise ValueError('Rules changed during copy')
            config = work / 'suricata.yaml'
            config.write_text(CONFIG.replace('{rule_path}', json.dumps(str(work))), encoding='utf-8')
            stdout_log = work / 'suricata.stdout.log'
            stderr_log = work / 'suricata.stderr.log'
            eve = work / 'eve.json'
            deadline = time.monotonic() + TIMEOUT_SECONDS
            with stdout_log.open('w', encoding='utf-8') as stdout_stream, stderr_log.open('w', encoding='utf-8') as stderr_stream:
                process = subprocess.Popen([executable, '-c', str(config),
                                            '-r', str(capture), '-l', str(work)],
                                           stdout=stdout_stream, stderr=stderr_stream)
                while process.poll() is None:
                    raise_if_analysis_cancelled(cancellation_event)
                    if time.monotonic() > deadline or (eve.exists() and eve.stat().st_size > MAX_EVE_BYTES):
                        process.kill()
                        process.wait()
                        raise ValueError('Suricata exceeded its 60-second or 8 MiB output limit.')
                    time.sleep(0.1)
                return_code = process.returncode

            if return_code != 0:
                diagnostic = (stderr_log.read_text(encoding='utf-8', errors='replace')
                              or stdout_log.read_text(encoding='utf-8', errors='replace')).strip()
                details = diagnostic[-1200:] if diagnostic else 'No engine diagnostic was recorded.'
                raise ValueError(f'Suricata exited with code {return_code}: {details}')
            if not eve.is_file() or eve.stat().st_size > MAX_EVE_BYTES:
                diagnostic = (stderr_log.read_text(encoding='utf-8', errors='replace')
                              or stdout_log.read_text(encoding='utf-8', errors='replace')).strip()
                details = diagnostic[-1200:] if diagnostic else 'No engine diagnostic was recorded.'
                raise ValueError(f'Suricata did not produce bounded eve.json output: {details}')
            counts = Counter()
            alerts = []
            with eve.open('r', encoding='utf-8') as stream:
                for line in stream:
                    raise_if_analysis_cancelled(cancellation_event)
                    event = json.loads(line)
                    kind = event.get('event_type')
                    if kind not in ALLOWED_EVENTS:
                        raise ValueError('Unexpected event type')
                    counts[kind] += 1
                    if kind == 'alert' and len(alerts) < MAX_ALERTS:
                        detail = event.get('alert', {})
                        if not isinstance(detail, dict):
                            raise ValueError('Invalid alert')
                        alerts.append({**{k: event[k] for k in ('timestamp', 'src_ip', 'src_port', 'dest_ip', 'dest_port', 'proto') if k in event},
                                       **{k: detail[k] for k in ('signature_id', 'signature', 'category', 'severity') if k in detail}})
            if _digest(capture) != before or _digest(source) != before:
                raise ValueError('Evidence changed during analysis')
            return public_result({'status': 'completed', 'mode': MODE, 'engine_version': engine_version, 'capture_sha256': before,
                                  'rules_sha256': rules_hash,
                                  'rules_version': rule_metadata.get('engine_rules_version', ''),
                                  'rules_updated_at_utc': rule_metadata.get('downloaded_at_utc', ''),
                                  'rules_validated_with_engine': rule_metadata.get('validated_with_engine', ''),
                                  'rules_warnings': rules_warnings,
                                  'event_counts': dict(counts), 'alerts': alerts})
    except AnalysisCancelled:
        if process is not None and process.poll() is None:
            process.kill()
            process.wait()
        raise
    except (OSError, ValueError, subprocess.SubprocessError, json.JSONDecodeError) as exc:
        if process is not None and process.poll() is None:
            process.kill()
            process.wait()
        reason = str(exc).strip() or 'Suricata signature analysis failed.'
        return {'status': 'failed', 'mode': MODE, 'reason': f'Suricata signature analysis failed: {reason[:1600]}'}
