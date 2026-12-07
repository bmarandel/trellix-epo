"""
Every simple accessor of the policy classes on a lab export: each get_x()
without argument answers, and when set_x() takes one value, setting the
value read back leaves it and the whole policy XML unchanged (the setter
writes the setting the getter reads, nothing else).
"""

import inspect
from pathlib import Path

import pytest

from trellix_epo import (ESTPPolicyOnAccessScan, ESTPPolicyOnDemandScan, TAPolicyGeneral,
                         TAPolicyRepository)

FIXTURES = Path(__file__).parent / 'fixtures'

# Setters that don't give back the policy unchanged, on purpose.
CHANGES_XML = {
    # Creates bUnregisterWithWSC when missing, as the console does on save.
    'ESTPPolicyOnAccessScan.get_on_access_scan',
    # Writes both sections (RelayService differs in the export): the console
    # value wins, as when the console saves the policy.
    'TAPolicyGeneral.get_relay_client',
    # The export has an empty Windows SuperAgent repository path (a policy
    # never saved by the console): the setter writes DEFAULT, as the console.
    'TAPolicyGeneral.get_sa_repo_path_windows',
}
# Value read back when it differs from the value set.
READ_BACK = {'TAPolicyGeneral.get_sa_repo_path_windows': 'DEFAULT'}
REFUSED = {
    # The password is encrypted with an algorithm that isn't public.
    'ESTPPolicyOnDemandScan.get_fs_user_password': False,
    'ESTPPolicyOnDemandScan.get_qs_user_password': False,
    # The console resets the defer settings while "User can defer scans" is off.
    'ESTPPolicyOnDemandScan.get_qs_user_defer_max': ValueError,
    'ESTPPolicyOnDemandScan.get_qs_user_defer_msg': ValueError,
    'ESTPPolicyOnDemandScan.get_qs_user_defer_msg_duration': ValueError,
}

POLICIES = [(ESTPPolicyOnAccessScan, 'oas_policy.xml'),
            (ESTPPolicyOnDemandScan, 'ods_policy.xml'),
            (TAPolicyGeneral, 'ma_general.xml'),
            (TAPolicyRepository, 'ma_repository.xml')]


def load(policy_class, file_name):
    policy = policy_class()
    policy.load_from_file(str(FIXTURES / file_name))
    return policy


def required_parameters(method):
    """The number of parameters without default value of a bound method."""
    return sum(1 for parameter in inspect.signature(method).parameters.values()
               if parameter.default is parameter.empty
               and parameter.kind in (parameter.POSITIONAL_ONLY, parameter.POSITIONAL_OR_KEYWORD))


def accessors(policy_class, file_name):
    """(name, setter or None) of each getter without required parameter."""
    policy = load(policy_class, file_name)
    result = []
    for name, _ in inspect.getmembers(policy_class, inspect.isfunction):
        if not name.startswith('get_') or required_parameters(getattr(policy, name)):
            continue
        setter = getattr(policy, 'set_' + name[4:], None)
        result.append((name, 'set_' + name[4:] if setter is not None
                       and required_parameters(setter) == 1 else None))
    return result


CASES = [pytest.param(policy_class, file_name, getter, setter, id='{}.{}'.format(
    policy_class.__name__, getter)) for policy_class, file_name in POLICIES
    for getter, setter in accessors(policy_class, file_name)]


@pytest.mark.parametrize('policy_class, file_name, getter, setter', CASES)
def test_accessor_round_trip(policy_class, file_name, getter, setter):
    policy = load(policy_class, file_name)
    value = getattr(policy, getter)()
    if setter is None or value is None or isinstance(value, (list, dict, tuple)):
        return
    before = policy.get_xml_content()
    key = '{}.{}'.format(policy_class.__name__, getter)
    refused = REFUSED.get(key)
    if refused is ValueError:
        with pytest.raises(ValueError):
            getattr(policy, setter)(value)
        assert policy.get_xml_content() == before
        return
    answer = getattr(policy, setter)(value)
    if refused is False:
        assert answer is False and policy.get_xml_content() == before
        return
    assert answer is not False
    assert getattr(policy, getter)() == READ_BACK.get(key, value)
    assert (policy.get_xml_content() == before) is (key not in CHANGES_XML)


def test_there_are_accessors():
    # The discovery finds the accessors (a renamed prefix would empty the test).
    assert len(CASES) > 150
    assert sum(1 for case in CASES if case.values[3]) > 100


def test_empty_repository_paths_as_the_console():
    # "Demo (SuperAgent)" (Agent 5.8.7, 2026-12-06): SuperAgent repository on,
    # both paths left empty and saved: Windows DEFAULT in both sections, Unix
    # empty in AgentListenServer and DEFAULT in HttpServerService.
    policy = load(TAPolicyGeneral, 'ma_general.xml')
    policy.set_super_agent('1')
    policy.set_sa_repository('1')
    assert policy.set_sa_repo_path_windows('') is True
    policy.set_setting_value('AgentListenServer', 'VirtualDirectoryUnix', '/x/y', force=True)
    assert policy.set_sa_repo_path_unix('') is True
    assert [policy.get_setting_value(section, name)
            for section in ('AgentListenServer', 'HttpServerService')
            for name in ('VirtualDirectory', 'VirtualDirectoryUnix')] == \
        ['DEFAULT', '', 'DEFAULT', 'DEFAULT']
    assert policy.get_sa_repo_path_windows() == 'DEFAULT'
    assert policy.get_sa_repo_path_unix() == ''
