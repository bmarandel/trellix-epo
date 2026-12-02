"""
Audit Log, events and purges (trellix_epo.events, trellix_epo.epoevents),
without a server.

Fixtures of the ePO 5.10 Update 7 lab: events_threat.json (10 latest threat
events with every column and the event description), events_audit.json (10
Audit Log entries of the admin user), events_client.json (10 client events
with their description), events_compliance.json (5 Compliance History
records), events_compliance_summary.json (rows of the saved query "Trellix
Agent Compliance History": aggregated columns).
"""

import doctest
import json
import urllib.parse
from pathlib import Path

import pytest

from trellix_epo import events as module
from trellix_epo import epoevents as operations
from trellix_epo import (EPOClient, AuditEntry, ThreatEvent, ClientEvent, events_from_rows,
                         audit_to_markdown, threat_events_to_markdown, client_events_to_markdown)
from trellix_epo.epoevents import check_age

FIXTURES = Path(__file__).parent / 'fixtures'


def fixture(name):
    """
    Returns the rows of a fixture.
    """
    return json.loads((FIXTURES / name).read_text(encoding='utf-8'))


def ok(value):
    """
    Returns the answer of the server for a value (JSON encoded).
    """
    return 'OK:\r\n' + (value if isinstance(value, str) else json.dumps(value))


def counts(*numbers):
    """
    Returns the answer of a grouped count query: one group per number.
    """
    return ok([{'X.group': index, 'count': number} for index, number in enumerate(numbers)])


class FakeServer(EPOClient):
    """
    EPOClient whose server is a list of answers; the requests are kept in
    self.requests as (command, form fields).
    """

    def __init__(self, *answers):
        """
        :param: answers: The raw answers of the server, in order.
        """
        super(FakeServer, self).__init__('https://epo.example.com:8443', 'admin', 'secret')
        self.answers = list(answers)
        self.requests = []

    def _send(self, request):
        """
        Records the request and returns the next answer.
        """
        command = urllib.parse.urlsplit(request.full_url).path.split('/remote/')[1]
        self.requests.append((command, dict(urllib.parse.parse_qsl(request.data.decode('utf-8')))))
        return self.answers.pop(0)


def test_docstring_examples():
    assert doctest.testmod(module).attempted >= 18 and doctest.testmod(module).failed == 0
    assert doctest.testmod(operations).failed == 0


def test_threat_events():
    events = events_from_rows(fixture('events_threat.json'))
    assert len(events) == 10 and all(isinstance(event, ThreatEvent) for event in events)
    event = events[0]
    assert event.description and event.event_id and event.target_host
    assert event.severity_label in module.THREAT_SEVERITIES.values()
    assert event.received.tzinfo is not None and event.generated <= event.received
    assert event.category_label == module.EVENT_CATEGORIES.get(event.category, event.category)
    text = threat_events_to_markdown(events)
    assert text.splitlines()[2] == ('| Event Generated Time | Threat Target Host Name | '
                                    'Detecting Product Name | Event ID | Event Description | '
                                    'Threat Severity | Action Taken | Threat Name |')
    assert text.count('\n') == 3 + 10


def test_audit_entries():
    entries = events_from_rows(fixture('events_audit.json'))
    assert all(isinstance(entry, AuditEntry) and entry.user == 'admin' for entry in entries)
    entry = entries[0]
    assert entry.priority_label in ('High', 'Medium', 'Low') and entry.success_label
    assert repr(entry).startswith('<AuditEntry 20')
    text = audit_to_markdown(entries)
    assert text.splitlines()[2] == ('| Start Time | User Name | Priority | Action | Status | '
                                    'Details |')


def test_client_events():
    events = events_from_rows(fixture('events_client.json'))
    assert all(isinstance(event, ClientEvent) for event in events)
    assert {event.severity_label for event in events} <= set(module.CLIENT_SEVERITIES.values())
    assert events[0].description
    assert '| Event Generated Time | Host Name | Event ID | Event Description | Severity |' in \
        client_events_to_markdown(events)


def test_compliance_and_summaries():
    records = events_from_rows(fixture('events_compliance.json'))
    assert records[0].items == records[0].compliant + records[0].noncompliant
    # A saved summary query gives aggregated columns: not events.
    with pytest.raises(ValueError, match='summary query'):
        events_from_rows(fixture('events_compliance_summary.json'))
    with pytest.raises(ValueError, match='summary query'):
        events_from_rows([{'EPOEvents.ThreatSeverity': 3, 'count': 12}])
    with pytest.raises(ValueError, match='Not the rows of one of the tables'):
        events_from_rows([{'EPOLeafNode.NodeName': 'PC01'}])
    assert events_from_rows([]) == []


def test_labels():
    assert ThreatEvent(severity=0).severity_label == 'Emergency'
    assert ThreatEvent(severity=9).severity_label == '9'
    assert ThreatEvent(action='jticlient.would.blocked').action_label == \
        'Adaptive Threat Protection Would Block'
    assert ThreatEvent(action='unknown.action').action_label == 'unknown.action'
    assert AuditEntry(priority=0).priority_label == '0'
    with pytest.raises(ValueError, match='Unknown attributes: color'):
        ThreatEvent(color='red')


def test_read_adds_the_descriptions():
    rows = [{key: value for key, value in row.items() if key != 'EPOEventFilterDesc.Name'}
            for row in fixture('events_threat.json')]
    descriptions = [{'EPOEventFilterDesc.EventId': row['EPOEvents.ThreatEventID'],
                     'EPOEventFilterDesc.Name': row['EPOEventFilterDesc.Name'],
                     'EPOEventFilterDesc.Language': language}
                    for row in fixture('events_threat.json') for language in ('0409', '040c')]
    epo = FakeServer(ok(rows), ok(descriptions))
    from trellix_epo import Query
    events = epo.events.read(Query('EPOEvents'))
    assert [event.description for event in events] == [
        row['EPOEventFilterDesc.Name'] for row in fixture('events_threat.json')]
    assert epo.requests[1][1]['target'] == 'EPOEventFilterDesc'


def test_check_age():
    assert check_age(6, 'Months') == (6, 'months')
    for age in (0, -1, 1.5, '6', None, True):
        with pytest.raises(ValueError, match='whole number of 1 or more'):
            check_age(age, 'days')
    with pytest.raises(ValueError, match='unit must be one of'):
        check_age(1, 'hours')


def test_dry_run_counts_only():
    epo = FakeServer(counts(30000, 10116))
    assert epo.events.purge_audit_log(6, 'months', dry_run=True) == 40116
    command, fields = epo.requests[0]
    assert command == 'core.executeQuery' and fields['target'] == 'OrionAuditLog'
    assert fields['where'] == '(olderThan OrionAuditLog.StartTime 15552000000)'
    assert fields['group'] == '(group OrionAuditLog.Success)'
    assert len(epo.requests) == 1


def test_purge_returns_the_rows_deleted():
    # Rows older than the age, the purge (answers of the lab), the rows older
    # than the age again: not the totals, which the Audit Log entries of the
    # calls themselves change.
    epo = FakeServer(counts(9788), ok('9788'), counts(0))
    assert epo.events.purge_threat_events(6, 'months') == 9788
    assert epo.requests[1] == ('commonevent.purgeEvents', {
        'age': '6', 'unit': 'Months', 'purgeType': '1'})
    epo = FakeServer(counts(4542), ok('true'), counts(0))
    assert epo.events.purge_task_log(6, 'months') == 4542
    assert epo.requests[1] == ('tasklog.purge', {'age': '6', 'unit': 'months'})
    epo = FakeServer(counts(0), ok('false'), counts(0))
    assert epo.events.purge_audit_log(50, 'years') == 0
    epo = FakeServer(counts(50), ok('true'), counts(0))
    epo.events.purge_compliance_history(6, 'months')
    assert epo.requests[1] == ('epo.purgeComplianceHistory', {'age': '6', 'unit': 'Months'})


def test_purge_by_query():
    saved = [{'id': 300, 'name': 'Old detections', 'target': 'EPOEvents', 'groupName': 'Mine'},
             {'id': 41, 'name': 'Inactive Agents', 'target': 'EPOLeafNode', 'groupName': 'Agents'}]
    rows = fixture('events_threat.json')[:3]
    epo = FakeServer(ok(saved), ok(rows), ok('true'))
    assert epo.events.purge_threat_events(query='Old detections') == 3
    assert epo.requests[-1] == ('commonevent.purgeEvents', {'queryId': '300', 'purgeType': '2'})
    epo = FakeServer(ok(saved))
    with pytest.raises(ValueError, match='Query Inactive Agents is on EPOLeafNode, not EPOEvents'):
        epo.events.purge_threat_events(query='Inactive Agents')
    with pytest.raises(ValueError, match='Give an age'):
        epo.events.purge_client_events()
    with pytest.raises(ValueError, match='Give an age'):
        epo.events.purge_client_events(1, 'days', query='Old detections')


# ------------------------------ Product details (2026-10-24) ------------------------------
def test_client_event_error_labels():
    # The Error Code labels of the Query Builder (agent, ENS, licenses).
    from trellix_epo.events import CLIENT_ERRORS
    assert len(CLIENT_ERRORS) == 101 and CLIENT_ERRORS[0] == 'Deployment/Update Successful'
    event = ClientEvent.from_row({'EPOProductEvents.Error': 59, 'EPOProductEvents.HostName': 'SRV01'})
    assert event.error_label == 'Product may not be functioning as expected'
    assert event.value('error') == 'Product may not be functioning as expected'
    assert ClientEvent(error=-1).error_label.startswith('Deployment/Update process encountered')
    assert ClientEvent().error_label is None


def test_threat_event_details():
    # ENS details on a query of EPOEvents, ATP details on a query of
    # JTIClientEventInfoView with EPOEvents columns (rows of the lab).
    from trellix_epo.events import ENSEventDetails, ATPEventDetails
    ens_rows = [{'EPOEvents.ThreatEventID': 1095, 'EPOEvents.TargetHostName': 'PC01',
                 'EPExtendedEvent.BladeName': 'IDS_BLADE_NAME_SPB',
                 'EPExtendedEvent.AttackVectorType': 4,
                 'EPExtendedEvent.AnalyzerRuleName': 'IDS_AP_RULE_PREVENT_LAUNCHING_PROGRAMFILES',
                 'EPExtendedEvent.SourceProcessSigned': True,
                 'EPExtendedEvent.TargetModifyTime': '2025-02-16T16:34:53+01:00'}]
    event = events_from_rows(ens_rows)[0]
    assert isinstance(event, ThreatEvent) and event.atp is None
    assert isinstance(event.ens, ENSEventDetails) and event.ens.module_label == 'Threat Prevention'
    assert event.ens.attack_vector_type_label == 'Local System'
    assert event.ens.target_modify_time.year == 2025 and event.ens.source_process_signed is True
    assert repr(event.ens) == \
        '<ENSEventDetails Threat Prevention: Internet Explorer launching files from the ' \
        'Downloaded Program Files folder>'
    atp_rows = [{'JTIClientEventInfoView.Reputation': '15', 'JTIClientEventInfoView.RuleID': 154,
                 'JTIClientEventInfoView.SecurityPosture': 'High',
                 'JTIClientEventInfoView.RPSensitivityLevel': '1',
                 'JTIClientEventInfoView.ObjectType': 'Executable',
                 'EPOEvents.ThreatEventID': 35102, 'EPOEvents.TargetHostName': 'PC02',
                 'EPOEvents.ThreatActionTaken': 'jticlient.would.blocked'}]
    event = events_from_rows(atp_rows)[0]
    assert event.ens is None and isinstance(event.atp, ATPEventDetails)
    atp = event.atp
    assert (atp.reputation_label, atp.security_posture_label, atp.sensitivity_level_label) == \
        ('Most Likely Malicious', 'Security', 'Medium')
    assert atp.rule_label == 'Identify files that DAAS reports as suspicious'
    assert event.action_label == 'Adaptive Threat Protection Would Block'
    assert ATPEventDetails(reputation='100').reputation_label == 'Known Trusted Installer'
    assert ATPEventDetails().reputation_label is None
    assert ENSEventDetails(direction=1).direction_label == 'Outgoing'
    assert set(ENSEventDetails.LABELS) == set(ENSEventDetails.COLUMNS) and \
        len(ENSEventDetails.COLUMNS) == 70 and len(ATPEventDetails.COLUMNS) == 15
    # Detection Message (ENS 26.11): the console shows the text of its default key.
    assert ENSEventDetails(detection_message='IDS_OAS_DEFAULT_THREAT_MESSAGE').value(
        'detection_message') == 'Trellix Endpoint Security detected a threat.'
    assert ENSEventDetails(detection_message='Custom').detection_message_label == 'Custom'
    assert ENSEventDetails.from_row({'EPExtendedEvent.BladeName': 'x'}).detection_message is None


def test_solidcore_events():
    from trellix_epo.events import SolidcoreEvent, solidcore_events_to_markdown, DENY_REASONS
    rows = [{'SCOR_EVENTS.DETECTEDUTC': '2026-09-29T15:58:02+02:00', 'SCOR_EVENTS.HOST_NAME': 'SRV01',
             'SCOR_EVENTS.EVT_DISPLAY_KEY': 'execution_denied', 'SCOR_EVENTS.EVT_OBJECT': '/usr/bin/x',
             'SCOR_EVENTS.EVT_PROG_NAME': 'bash', 'SCOR_EVENTS.EVT_ORIG_USER_NAME': 'root',
             'SCOR_EVENTS.EVT_DENY_REASON_ID': '2', 'SCOR_EVENTS.EVT_REPUTATION_SCORE': '0',
             'SCOR_EVENTS.THREATSEVERITY': 3, 'SCOR_EVENTS.RECON_FLAG': 0,
             'SCOR_EVENTS.IS_UPDATER': 'N'},
            {'SCOR_EVENTS.HOST_NAME': 'SRV01', 'SCOR_EVENTS.EVT_DISPLAY_KEY': 'file_modified',
             'SCOR_EVENTS.EVT_DENY_REASON_ID': None, 'SCOR_EVENTS.EVT_REPUTATION_SCORE': None}]
    events = events_from_rows(rows)
    assert all(isinstance(event, SolidcoreEvent) for event in events)
    first, second = events
    assert (first.event_label, first.severity_label, first.reconciliation_label,
            first.updater_label, first.reputation_label) == \
        ('Execution Denied', 'Error', 'Not yet Reconciled', 'No', 'Not Set')
    assert first.deny_reason_label == 'Local allow list: File not present in allow list'
    assert first.generated.hour == 15
    assert second.deny_reason_label is None and second.reputation_label == 'Not Available'
    assert DENY_REASONS[32] == 'Application Control Policy - File banned by name'
    assert DENY_REASONS[786432] == DENY_REASONS[131072]
    assert SolidcoreEvent(deny_reason='12345').deny_reason_label == '12345'
    text = solidcore_events_to_markdown(events)
    assert '| System Name | Event Display Name | Event File Name | Process Name | User Name |' in text
    assert '| Execution Denied | /usr/bin/x | bash | root | Local allow list' in text


def test_ens_descriptions():
    # Descriptions of the lab (EPExtendedEvent.NaturalLangDescription), as the
    # console formatter of ENS 26.8 (unchanged in 26.11) shows them.
    from trellix_epo.events import ens_description, ENSEventDetails
    from trellix_epo.es import eventtexts
    assert eventtexts.ENS_VERSION == '26.11.0.21491'
    assert len(eventtexts.TEMPLATES) == 196 and len(eventtexts.TEXTS) == 297
    stored = ('IDS_NATURAL_LANG_DESC_DETECTION_APSP_5|TargetPath=C:\\Users\\Demo\\Downloads|'
              'TargetName=WinSCP-6.3.6-Setup.exe|AnalyzerRuleName=IDS_AP_RULE_PREVENT_LAUNCHING_'
              'PROGRAMFILES|SourceFilePath=C:\\Program Files (x86)\\Microsoft\\Edge\\Application|'
              'SourceProcessName=msedge.exe|SourceUserName=PC01\\Demo')
    text = ens_description(stored)
    assert text.startswith('T1562.001 PC01\\Demo ran C:\\Program Files (x86)\\Microsoft\\Edge\\'
                           'Application\\msedge.exe, which accessed the file C:\\Users\\Demo\\'
                           'Downloads\\WinSCP-6.3.6-Setup.exe, violating the rule "Internet '
                           'Explorer launching files from the Downloaded Program Files folder".')
    assert '%' not in text
    # %%ThreatType%%, %%TaskName%% (the task name, then the name itself as
    # the console resources return a key they don't have), %TargetReputation%.
    assert ens_description('IDS_NATURAL_LANG_ODS_DETECTION_DELETED|TargetUserName=PC01\\Demo|'
                           'TaskName=IDS_ODS_TASK_NAME_RIGHT_CLICK|ThreatType=trojan|'
                           'ThreatName=Exploit-X|TargetPath=Z:\\T|TargetName=a.tif') == (
        'T1204.002 PC01\\Demo ran the "Right-click Scan" on-demand scan, which detected the '
        'Trojan named Exploit-X while scanning Z:\\T\\a.tif. The file was deleted.')
    assert '(Known Malicious)' in ens_description(
        'IDS_NATURAL_LANG_DESC_ATP_ALERT_REPAIR|TargetPath=C:\\W|TargetName=reg.exe|'
        'TargetType=IDS_FILE|TargetReputation=IDS_KNOWN_MAL')
    # The alias of the formatter, a template shown without its values.
    assert ens_description('IDS_NATURAL_LANG_PROC_SCAN_ODS_DETECTION_NRP_KP|ThreatName=X') == \
        ens_description('IDS_NATURAL_LANG_PROC_SCAN_ODS_DETECTION_NRP|ThreatName=X')
    assert ens_description('IDS_NATURAL_LANG_DESC_DETECTION_BOP_5|SourceProcessName=x') == \
        eventtexts.TEMPLATES['IDS_NATURAL_LANG_DESC_DETECTION_BOP_5']
    # Plain texts (Linux clients) and unknown templates: as stored.
    linux = 'User [root] ran [/usr/bin/dpkg], which accessed [/usr/lib/x], violating the rule [T1]'
    assert ens_description(linux) == linux and ens_description('IDS_UNKNOWN_X|A=b') == \
        'IDS_UNKNOWN_X|A=b'
    details = ENSEventDetails(natural_description=stored,
                              analyzer_rule_name='IDS_AP_RULE_PROTECT_ENS_LOG_FOLDER')
    assert details.value('natural_description') == text
    assert details.analyzer_rule_name_label == 'Protect Endpoint Security logs folder'
    assert ENSEventDetails(analyzer_rule_name='My rule').analyzer_rule_name_label == 'My rule'
    assert ThreatEvent(threat_type='trojan').threat_type_label == 'Trojan'
