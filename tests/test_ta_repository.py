"""
Tests for TAPolicyRepository, using a real ePO export
(ma_repository.xml) provided by the user.
"""

import xml.etree.ElementTree as et
from pathlib import Path

import pytest

from trellix_epo import TAPolicyRepository, RepositoryList

FIXTURE = Path(__file__).parent / 'fixtures' / 'ma_repository.xml'


@pytest.fixture
def repository_policy():
    root = et.parse(str(FIXTURE)).getroot()
    return TAPolicyRepository(root)


def test_epo_metadata(repository_policy):
    assert repository_policy.get_epo_server() == 'W2022EPO510'
    assert repository_policy.get_epo_version() == '5.10.0.0'
    assert repository_policy.get_name() == 'My Default'


def test_site_list(repository_policy):
    site_list = repository_policy.get_site_list()
    assert site_list == [['ePO_W2022EPO510', 'Enabled'], ['Trellix HTTPS', 'Enabled']]


def test_repository_list_workflow(repository_policy):
    repo_list = RepositoryList(repository_policy.get_site_list())

    assert repo_list.contain('ePO_W2022EPO510')
    assert repo_list.state('ePO_W2022EPO510') == 'Enabled'

    repo_list.disable('Trellix HTTPS')
    assert repo_list.state('Trellix HTTPS') == 'Disabled'

    repo_list.move_top('Trellix HTTPS')
    assert repo_list.index('Trellix HTTPS') == 0

    assert repository_policy.set_site_list(repo_list.get_repo_list())
    assert repository_policy.get_site_list() == [
        ['Trellix HTTPS', 'Disabled'], ['ePO_W2022EPO510', 'Enabled'],
    ]


def test_repository_list_moves():
    sites = RepositoryList()
    assert sites.is_empty() and repr(sites) == '<RepositoryList which contains 0 site(s)>'
    for name in ('A', 'B', 'C', 'D'):
        sites.add(name)
    assert not sites.is_empty() and sites.state('A') == 'Disabled'
    sites.enable('C')
    assert sites.state('C') == 'Enabled'
    sites.move_up('A')                      # already first: no change
    sites.move_down('D')                    # already last: no change
    assert [row[0] for row in sites.get_repo_list()] == ['A', 'B', 'C', 'D']
    sites.move_up('C')
    sites.move_down('A')
    assert [row[0] for row in sites.get_repo_list()] == ['C', 'A', 'B', 'D']
    sites.move_bottom('B')
    sites.move_at('D', 0)
    assert [row[0] for row in sites.get_repo_list()] == ['D', 'C', 'A', 'B']
    sites.remove('A')
    assert sites.index('A') == -1 and not sites.contain('A') and sites.index('C') == 1
    sites.set_repo_list([['X', 'Enabled']])
    assert sites.get_repo_list() == [['X', 'Enabled']] and sites.index('X') == 0


def test_wrong_policy_type():
    general = et.parse(str(FIXTURE.parent / 'ma_general.xml')).getroot()
    with pytest.raises(ValueError, match='Repository'):
        TAPolicyRepository(general)


def test_markdown_select_by(repository_policy):
    for method, label in (('0', 'Ping timeout (seconds)'), ('1', 'Maximum number of hops')):
        repository_policy.set_setting_value('Advanced', 'uiFindNearestMethod', method)
        assert '| {} |'.format(label) in repository_policy.to_markdown()
