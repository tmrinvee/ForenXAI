@echo off
rem Optional: uncomment and edit these paths if your tools differ from the defaults.
rem set "FORENXAI_CICFLOWMETER_ROOT=C:\Tools\CICFlowMeter\CICFlowMeter-master"
rem set "FORENXAI_MAVEN_EXECUTABLE=C:\Tools\apache-maven-3.9.16-bin\apache-maven-3.9.16\bin\mvn.cmd"
rem set "FORENXAI_JNETPCAP_NATIVE_DIR=C:\Tools\CICFlowMeter\CICFlowMeter-master\jnetpcap\win\jnetpcap-1.4.r1425"
rem set "FORENXAI_EDITCAP_EXECUTABLE=C:\Program Files\Wireshark\editcap.exe"

rem Suricata offline PCAP signature analysis is enabled by default.
rem Install Suricata 7.0.x or 8.0.x, then run 4-SETUP-SURICATA-RULES.cmd.
set "FORENXAI_SURICATA_ENABLED=1"
set "FORENXAI_SURICATA_EXECUTABLE=%ProgramFiles%\Suricata\suricata.exe"
set "FORENXAI_SURICATA_RULES=%~dp0backend\suricata\rules\suricata.rules"
