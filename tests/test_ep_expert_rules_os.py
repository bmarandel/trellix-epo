"""
Linux and macOS Expert Rules (Threat Prevention 26.11): the policy section of
each operating system, the console ID ranges (BufferOverflowConstants of the
26.11 extension) and rule types, Trellix-defined macOS signatures (EXPMacRule)
and Mac exclusions. The macOS block below has the settings the 26.11 console
wrote for a macOS rule (lab, 2026-12-01); the rule content is a test rule.
"""

import base64
import xml.etree.ElementTree as et
from pathlib import Path

import pytest

from trellix_epo import ESTPPolicyExploitPrevention, EPExclusion, EPExecutable, SearchFilter, \
    State as st, Severity as sev
from trellix_epo.es.tp.exploitprevention import EXPERT_RULE_OS, signature_os, signature_origin

FIXTURE = Path(__file__).parent / 'fixtures' / 'ep_policy.xml'

MAC_RULE = ('Rule {\r\n    Process {\r\n        Include OBJECT_NAME { -v "**" }\r\n    }\r\n'
            '    Target {\r\n        Match FILE {\r\n'
            '            Include OBJECT_NAME { -v "/Library/LaunchAgents/*.plist" }\r\n'
            '            Include -access "CREATE WRITE"\r\n        }\r\n    }\r\n}')
LINUX_RULE = ('Rule {\r\n    Process {\r\n        Include OBJECT_NAME { -v "**" }\r\n    }\r\n'
              '    Target {\r\n        Match FILE {\r\n'
              '            Include OBJECT_NAME { -v "/etc/cron.d/**" }\r\n'
              '            Include -access "CREATE WRITE"\r\n        }\r\n    }\r\n}')

ALL_TYPES = ['Files', 'Services', 'Registry', 'Processes', 'Buffer Overflow', 'Illegal API Use',
             'Network IPS']


def console_mac_block(policy_name):
    """A macOS Expert Rule settings block as the 26.11 console saves it."""
    key = '{}::Settings (6540254E-CB1A-4CE1-BCD9-5B2E2B508584)'.format(policy_name)
    block = et.Element('EPOPolicySettings', {
        'name': key, 'featureid': 'ENDP_AM_1000', 'categoryid': 'EAM_BufferOverflow_Policies',
        'typeid': 'EAM_BufferOverflow_Policies', 'param_int': '', 'param_str': ''})
    section = et.SubElement(block, 'Section', {'name': 'EXPMacExpertRule'})
    for name, value in [('Block', '1'), ('Report', '1'), ('SignatureClass', 'ENS_Process'),
                        ('SignatureContent#0001', base64.b64encode(MAC_RULE.encode()).decode()),
                        ('SignatureDateModified', 'déc. 01,2026 16:17:02 GMT+0000 '),
                        ('SignatureID', '90000'), ('SignatureName', 'Test'),
                        ('SignatureNodeCount', '1'),
                        ('SignatureNotes', 'Test de notes pour une règle custom pour macOS'),
                        ('SignatureSeverity', '4')]:
        et.SubElement(section, 'Setting', {'name': name, 'value': value})
    return key, block


@pytest.fixture
def ep_policy():
    policy = ESTPPolicyExploitPrevention()
    policy.load_from_file(str(FIXTURE))
    return policy


@pytest.fixture
def ep_with_console_mac_rule(ep_policy, tmp_path):
    key, block = console_mac_block(ep_policy.get_name())
    ep_policy.root.append(block)
    ref = et.SubElement(ep_policy.root.find('EPOPolicyObject'), 'PolicySettings')
    ref.text = key
    path = tmp_path / 'ep_mac.xml'
    ep_policy.save_to_file(str(path))
    policy = ESTPPolicyExploitPrevention()
    policy.load_from_file(str(path))
    return policy


def test_signature_os_and_origin_by_id():
    ids = ('3841', '20000', '35000', '50001', '60000', '69999', '80000', '89999', '90000')
    assert [signature_os(i) for i in ids] == \
        ['Windows', 'Windows', 'Windows', 'Linux', 'Linux', 'Linux', 'macOS', 'macOS', 'macOS']
    # A Windows Expert Rule created before 26.11 may be above 29999.
    assert [signature_origin(i) for i in ids] == \
        ['Trellix-defined', 'User-defined', 'User-defined', 'Trellix-defined', 'User-defined',
         'User-defined', 'Trellix-defined', 'Trellix-defined', 'User-defined']
    assert {os_name: props['ids'] for os_name, props in EXPERT_RULE_OS.items()} == {
        'Windows': (20000, 29999), 'Linux': (60000, 69999), 'macOS': (90000, 99999)}


def test_console_mac_rule_is_loaded(ep_with_console_mac_rule):
    policy = ep_with_console_mac_rule
    rule = policy.signatures_get('90000')
    assert rule['os'] == 'macOS'
    assert rule['rule_type'] == 'Processes'
    assert rule['rule'] == MAC_RULE
    assert rule['notes'] == 'Test de notes pour une règle custom pour macOS'
    assert policy.get_signatures_block('90000') == '1'
    assert policy.set_signatures_report('90000', st.DISABLED)
    assert policy.get_signatures_report('90000') == '0'
    lines = policy.signatures_list(SearchFilter(ALL_TYPES, ['High'], ['Enabled', 'Disabled'],
                                                ['User-defined'], ['macOS'])).split('\r\n')
    assert lines[0].split('\t') == ['90000', 'Test', 'High', '[X]', '[ ]', 'Enabled',
                                    'Processes', 'User-defined', 'macOS']
    assert lines[1:] == ['']
    assert '| 90000 | Test |' in policy.to_markdown()


@pytest.mark.parametrize('os_name, rule, first_id, section', [
    ('Linux', LINUX_RULE, '60000', 'EXPLinuxExpertRule'),
    ('macOS', MAC_RULE, '90000', 'EXPMacExpertRule'),
])
def test_signatures_add_per_os(ep_policy, tmp_path, os_name, rule, first_id, section):
    ep_policy.signatures_add('Claude - {} Files'.format(os_name), sev.HIGH, st.DISABLED,
                             st.ENABLED, 'Files', rule, os=os_name)
    ep_policy.signatures_add('Claude - {} Process'.format(os_name), sev.HIGH, st.DISABLED,
                             st.ENABLED, 'Processes', rule, os=os_name)
    second_id = str(int(first_id) + 1)
    for sig_id, rule_type in [(first_id, 'Files'), (second_id, 'Processes')]:
        added = ep_policy.signatures_get(sig_id)
        assert (added['os'], added['rule_type'], added['rule']) == (os_name, rule_type, rule)
    blocks = [block for block in ep_policy.root.findall('EPOPolicySettings')
              if block.find('Section').get('name') == section]
    assert len(blocks) == 2
    assert all(block.get('param_int') == '' for block in blocks)
    # Saved and read again: same section, same rules.
    path = tmp_path / 'ep_os.xml'
    ep_policy.save_to_file(str(path))
    reloaded = ESTPPolicyExploitPrevention()
    reloaded.load_from_file(str(path))
    assert sorted(sig['SignatureID'] for key, sig in reloaded.eprules.items()
                  if reloaded.eprule_sections[key] == section) == [first_id, second_id]
    assert reloaded.signatures_delete(first_id)
    assert not reloaded.signatures_contains_id(first_id)


def test_windows_rule_is_unchanged(ep_policy):
    ep_policy.signatures_add('Claude - Windows', sev.HIGH, st.DISABLED, st.ENABLED, 'Registry',
                             'Rule {}')
    key = next(key for key, sig in ep_policy.eprules.items()
               if sig['SignatureName'] == 'Claude - Windows')
    block = ep_policy.root.find('EPOPolicySettings[@name="{}"]'.format(key))
    assert block.get('param_int') == '0'
    assert block.find('Section').get('name') == 'EXPExpertRule'
    assert 20000 <= int(ep_policy.eprules[key]['SignatureID']) <= 29999


@pytest.mark.parametrize('os_name, rule_type', [
    ('Linux', 'Registry'), ('Linux', 'Services'), ('macOS', 'Buffer Overflow'),
    ('macOS', 'Illegal API Use'),
])
def test_signatures_add_rejects_windows_types(ep_policy, os_name, rule_type):
    with pytest.raises(ValueError):
        ep_policy.signatures_add('Claude - bad', sev.HIGH, st.DISABLED, st.ENABLED, rule_type,
                                 'Rule {}', os=os_name)


@pytest.mark.parametrize('os_name, sig_id', [
    ('Linux', '59999'), ('Linux', '70000'), ('Linux', '90000'), ('Linux', '20001'),
    ('macOS', '89999'), ('macOS', '100000'), ('Windows', '30000'), ('Windows', '60000'),
])
def test_signatures_add_rejects_ids_of_another_os(ep_policy, os_name, sig_id):
    with pytest.raises(ValueError):
        ep_policy.signatures_add('Claude - bad id', sev.HIGH, st.DISABLED, st.ENABLED, 'Files',
                                 'Rule {}', sig_id=sig_id, os=os_name)


def test_signatures_add_rejects_unknown_os(ep_policy):
    with pytest.raises(ValueError):
        ep_policy.signatures_add('Claude - bad os', sev.HIGH, st.DISABLED, st.ENABLED, 'Files',
                                 'Rule {}', os='Solaris')


def test_name_unique_across_os(ep_policy):
    ep_policy.signatures_add('Claude - same', sev.HIGH, st.DISABLED, st.ENABLED, 'Files',
                             MAC_RULE, os='macOS')
    with pytest.raises(ValueError):
        ep_policy.signatures_add('claude - SAME', sev.HIGH, st.DISABLED, st.ENABLED, 'Files',
                                 LINUX_RULE, os='Linux')


def test_search_filter_by_os(ep_policy):
    ep_policy.signatures_add('Claude - L', sev.HIGH, st.DISABLED, st.ENABLED, 'Files',
                             LINUX_RULE, os='Linux')
    ep_policy.signatures_add('Claude - M', sev.HIGH, st.DISABLED, st.ENABLED, 'Files',
                             MAC_RULE, os='macOS')

    def names(os_list):
        text = ep_policy.signatures_list(SearchFilter(ALL_TYPES, ['High'],
                                                      ['Enabled', 'Disabled'],
                                                      ['User-defined'], os_list))
        return {line.split('\t')[1] for line in text.split('\r\n') if line}

    assert {'Claude - L', 'Claude - M'} <= names(['Windows', 'Linux', 'macOS'])
    assert 'Claude - M' not in names(['Windows', 'Linux'])
    assert names(['macOS']) == {'Claude - M'}
    assert names(['Linux']) == {'Claude - L'}
    assert set(EXPERT_RULE_OS) == {'Windows', 'Linux', 'macOS'}


def test_trellix_defined_mac_signature_is_loaded(ep_policy, tmp_path):
    """No 26.11 content has macOS signatures yet: a block as the console code
    names it (section EXPMacRule, IDs 80000-89999) must load, not raise."""
    key = '{}::Mac (6540254E-CB1A-4CE1-BCD9-5B2E2B508584)'.format(ep_policy.get_name())
    block = et.Element('EPOPolicySettings', {
        'name': key, 'featureid': 'ENDP_AM_1000', 'categoryid': 'EAM_BufferOverflow_Policies',
        'typeid': 'EAM_BufferOverflow_Policies', 'param_int': '0', 'param_str': ''})
    section = et.SubElement(block, 'Section', {'name': 'EXPMacRule'})
    for name, value in [('Block', '0'), ('Report', '1'), ('SignatureClass', 'ENS_Files'),
                        ('SignatureID', '80001'), ('SignatureName', 'Mac test signature'),
                        ('SignatureSeverity', '3')]:
        et.SubElement(section, 'Setting', {'name': name, 'value': value})
    ep_policy.root.append(block)
    et.SubElement(ep_policy.root.find('EPOPolicyObject'), 'PolicySettings').text = key
    path = tmp_path / 'ep_mac_sig.xml'
    ep_policy.save_to_file(str(path))
    policy = ESTPPolicyExploitPrevention()
    policy.load_from_file(str(path))
    lines = policy.signatures_list(SearchFilter(ALL_TYPES, ['Medium'], ['Enabled', 'Disabled'],
                                                ['Trellix-defined'], ['macOS'])).split('\r\n')
    assert lines[0].split('\t')[:2] == ['80001', 'Mac test signature']
    assert lines[1:] == ['']
    assert '| 80001 | Mac test signature | Medium |' in policy.to_markdown()
    assert '| Trellix-defined | Mac |' in policy.to_markdown()


def test_mac_exclusion_round_trip(ep_policy, tmp_path):
    exclusion = EPExclusion.mac('Claude Mac Excl', '/Applications/Claude.app/Contents/MacOS/x',
                                notes='Claude test')
    assert (exclusion.type, exclusion.type_name) == ('6', 'Mac File - Process')
    ep_policy.add_exclusion(exclusion)
    values = exclusion.to_values(0)
    assert values['Exclusion#0_TypeId'] == '6'
    assert values['Exclusion#0_Executable#0_Type'] == 'MacProcess'
    path = tmp_path / 'ep_mac_excl.xml'
    ep_policy.save_to_file(str(path))
    policy = ESTPPolicyExploitPrevention()
    policy.load_from_file(str(path))
    mac = [excl for excl in policy.get_exclusions() if excl.type == EPExclusion.MAC]
    assert [(excl.name, excl.processes) for excl in mac] == [
        ('Claude Mac Excl', [EPExecutable('/Applications/Claude.app/Contents/MacOS/x')])]
    assert '| Mac File - Process | Claude Mac Excl |' in policy.to_markdown()
    with pytest.raises(ValueError):
        EPExclusion.mac('', '/usr/bin/x')


def console_mac_exclusion_values():
    """The "Mac File - Process" exclusion as the 26.11 console saved it in
    bopExclusions10713 (lab, 2026-12-02; row 1 of the policy)."""
    exe = 'Exclusion#1_Executable#0_'
    values = {'Exclusion#1_APIName': '', 'Exclusion#1_ExecutableCount': '1',
              'Exclusion#1_ID': '1646b77c-4b4c-482e-98c7-b93527df22a2',
              'Exclusion#1_NipsIPList': '', 'Exclusion#1_Notes': 'Test de notes.',
              'Exclusion#1_ServiceNameList': '', 'Exclusion#1_SignatureList': '',
              'Exclusion#1_TypeId': '6'}
    values.update({exe + field: '' for field in ('GroupName', 'GroupSID', 'HostName', 'ID',
                                                 'Notes', 'UserName', 'UserSID')})
    values.update({exe + 'IncludeStatus': 'include', exe + 'Name': 'Test',
                   exe + 'ParameterCount': '11', exe + 'Type': 'MacProcess'})
    for index, param in enumerate(EPExclusion.PARAMS):
        values['{}Parameter#{}_Name'.format(exe, index)] = param
        values['{}Parameter#{}_Value'.format(exe, index)] = \
            '/Applications/Test' if param in ('OBJECT_NAME', 'OBJECT_PATH') else ''
    return values


def test_console_mac_exclusion_is_written_back_identical():
    values = console_mac_exclusion_values()
    exclusion = EPExclusion.from_values(values, 1)
    assert (exclusion.type_name, exclusion.name, exclusion.processes, exclusion.notes) == (
        'Mac File - Process', 'Test', [EPExecutable('/Applications/Test')], 'Test de notes.')
    assert exclusion.to_values(1) == values


def test_mac_exclusion_not_in_down_level_sections(ep_policy):
    """The console keeps Linux exclusions in bopExclusions153 for the older
    clients, not Mac exclusions."""
    ep_policy.set_exclusions([EPExclusion.linux('L', '/usr/bin/l'),
                              EPExclusion.mac('M', '/usr/bin/m')])
    settings = ep_policy.root.find('./EPOPolicySettings[@name="{}"]'.format(ep_policy.main))

    def type_ids(section):
        values = {s.get('name'): s.get('value')
                  for s in settings.findall('Section[@name="{}"]/Setting'.format(section))}
        return sorted(v for k, v in values.items() if k.endswith('_TypeId'))

    assert type_ids('bopExclusions10713') == ['5', '6']
    assert type_ids('bopExclusions153') == ['5']
