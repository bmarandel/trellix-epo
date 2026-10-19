"""
Product deployments (trellix_epo.deployments, trellix_epo.epodeployments),
without a server.

The answers are those of the ePO 5.10 Update 7 lab (2026-10-19, dummy
systems without agent): a created deployment (JSON), the list, the text
answers of the refusals, the actions and the deletions. systems.json and
repository_packages.json are system.find and repository.findPackages of the
lab.
"""

import datetime
import doctest
import json
import urllib.parse
from pathlib import Path

import pytest

from trellix_epo import deployments as module
from trellix_epo import epodeployments as operations
from trellix_epo import (EPOClient, DeploymentPackage, NewDeployment, ProductDeployment,
                         deployments_to_markdown)
from trellix_epo.epo import EPOError

FIXTURES = Path(__file__).parent / 'fixtures'
SYSTEMS = (FIXTURES / 'systems.json').read_text(encoding='utf-8')
PACKAGES = (FIXTURES / 'repository_packages.json').read_text(encoding='utf-8')
EMPTY = 'No deployment task exists.'

# createProductDeploymentTask of the lab (D2: two packages, command lines).
CREATED = json.dumps({
    'deploymentID': 2, 'name': 'Claude - PD Full', 'type': 'Fixed', 'packages': [
        {'installCommandLine': '/l', 'actionChosen': 'Install', 'autoID': 2, 'deploymentID': 2,
         'packageID': 'ENDP_AM_1070_Current_Install_0000_26.8.0_WVSTS:6:1:0|WNT7W|WIN8W|WIN8S|'
                      'WINXW|WINXS_18496',
         'packageName': 'Endpoint Security Threat Prevention 26.8.0'},
        {'installCommandLine': '/qn', 'actionChosen': 'Install', 'autoID': 3, 'deploymentID': 2,
         'packageID': 'ENDP_GS_1070_Current_Install_0000_26.8.0_WVSTS:6:1:0|WNT7W|WIN8W|WIN8S|'
                      'WINXW|WINXS_22584',
         'packageName': 'Endpoint Security Platform 26.8.0'}]})
# The list after "Mark Finished" (no action) and "Uninstall".
LISTED = json.dumps([
    {'deploymentID': 1, 'name': 'Claude - PD Platform', 'type': 'Fixed', 'packages': [
        {'installCommandLine': '', 'actionChosen': None, 'autoID': 1, 'deploymentID': 1,
         'packageID': 'ENDP_GS_1070_Current_Install_0000_26.8.0_WVSTS:6:1:0_22584',
         'packageName': 'Endpoint Security Platform 26.8.0'}]},
    {'deploymentID': 2, 'name': 'Claude - PD Full', 'type': 'Fixed', 'packages': [
        {'installCommandLine': '/l', 'actionChosen': 'Uninstall', 'autoID': 2, 'deploymentID': 2,
         'packageID': 'ENDP_AM_1070_Current_Install_0000_26.8.0_WVSTS:6:1:0_18496',
         'packageName': 'Endpoint Security Threat Prevention 26.8.0'}]}])


def ok(text):
    """
    Returns the answer of the server for a text.
    """
    return 'OK:\r\n' + text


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


def full_deployment():
    """
    Returns the settings of the D2 test of the lab.
    """
    return NewDeployment('Claude - PD Full', [4, 5],
                         [DeploymentPackage('ENDP_GS_1070', command_line='/qn'),
                          DeploymentPackage('ENDP_AM_1070', command_line='/l')],
                         description='Claude test deployment', auto_update=True,
                         start=datetime.datetime(2026, 12, 31, 23, 30), utc=True,
                         randomization_minutes=30, postpone=(3, 600, 'Claude test'),
                         every_policy_enforcement=True)


def test_docstring_examples():
    assert doctest.testmod(module).failed == 0
    assert doctest.testmod(module).attempted >= 20
    assert doctest.testmod(operations).failed == 0


def test_parameters_as_sent_on_the_lab():
    assert full_deployment().params() == {
        'systemIds': '4,5', 'deploymentName': 'Claude - PD Full',
        'deploymentDescription': 'Claude test deployment',
        'productCodes': 'ENDP_GS_1070,ENDP_AM_1070', 'packageBranches': 'Current,Current',
        'actionsChosen': 'Install,Install', 'commandLineParams': '/qn,/l',
        'everyPolicyEnforcement': 'true', 'canPostpone': 'true', 'numPostpones': '3',
        'postponeExpiresAfter': '600', 'displayText': 'Claude test', 'startType': 'Once',
        'startDate': '31/12/2026', 'startTime': '23:30', 'timeZone': 'utc',
        'enableRandomization': 'true', 'randomizationMinutes': '30', 'autoUpdate': 'true'}
    simple = NewDeployment('P', 4, 'ENDP_GS_1070').params()
    assert simple['startType'] == 'Run Immediately' and 'timeZone' not in simple


def test_local_checks():
    for kwargs, message in (
            (dict(randomization_minutes=0, start=datetime.datetime(2026, 12, 31)), '1 to 1440'),
            (dict(postpone=(3, 10000, '')), '0 to 9999 seconds'),
            (dict(start='31/12/2026'), 'The start is a datetime')):
        with pytest.raises(ValueError, match=message):
            NewDeployment('P', [4], ['X'], **kwargs).check()
    with pytest.raises(ValueError, match='System ids are numbers'):
        NewDeployment('P', ['PC01'], ['X']).check()
    with pytest.raises(ValueError, match='Branch must be one of'):
        NewDeployment('P', [4], [DeploymentPackage('X', branch='current')]).check()
    with pytest.raises(ValueError, match='at least one package'):
        NewDeployment('P', [4], []).check()


def test_read_deployments():
    deployment = ProductDeployment.from_json(json.loads(CREATED))
    assert (deployment.id, deployment.name, deployment.deployment_type) == (2, 'Claude - PD Full',
                                                                            'Fixed')
    # The server sorts the packages; each command line stays with its product.
    assert [(item.product_id, item.command_line) for item in deployment.packages] == [
        ('ENDP_AM_1070', '/l'), ('ENDP_GS_1070', '/qn')]
    finished, uninstall = (ProductDeployment.from_json(item) for item in json.loads(LISTED))
    assert finished.finished and not finished.uninstall and uninstall.uninstall
    text = deployments_to_markdown([finished, uninstall])
    assert '| 2 | Claude - PD Full | Fixed | Uninstall | Endpoint Security Threat Prevention ' \
        '26.8.0 | Current | /l |' in text
    assert '| 1 | Claude - PD Platform | Fixed | Finished |' in text


def test_list():
    epo = FakeServer(ok(LISTED), ok('No deployment task exists.\r\n'))
    assert [item.id for item in epo.deployments.list()] == [1, 2]
    assert epo.deployments.list() == []
    assert epo.requests[0][0] == 'ProductDeployment.listAllDeploymentTasks'


def test_create_checks_then_calls():
    epo = FakeServer(ok(EMPTY), ok('[]'), ok('[]'), ok(SYSTEMS), ok(PACKAGES),
                     ok(CREATED))
    created = epo.deployments.create(full_deployment())
    assert created.id == 2
    assert [command for command, _ in epo.requests] == [
        'ProductDeployment.listAllDeploymentTasks', 'clienttask.find', 'system.findTag',
        'system.find', 'repository.findPackages', 'ProductDeployment.createProductDeploymentTask']
    assert epo.requests[-1][1]['commandLineParams'] == '/qn,/l'


def test_create_with_a_system_name():
    # The name is resolved first (system.find), then the usual checks.
    epo = FakeServer(ok(SYSTEMS), ok(EMPTY), ok('[]'), ok('[]'), ok(SYSTEMS), ok(PACKAGES),
                     ok(CREATED))
    epo.deployments.create(NewDeployment('P', ['W10ENTB01', 5], ['ENDP_GS_1070']))
    assert epo.requests[0][1]['searchText'] == 'W10ENTB01'
    assert epo.requests[-1][1]['systemIds'] == '4,5'


def test_create_refusals():
    # The server accepts the name of a client task: the library refuses it.
    task = json.dumps([{'objectName': 'Update All', 'typeId': 1}])
    with pytest.raises(ValueError, match='A client task is already named "Update All"'):
        FakeServer(ok('No deployment task exists.'), ok(task)).deployments.create(
            NewDeployment('Update All', [4], ['ENDP_GS_1070']))
    tag = json.dumps([{'tagName': 'Claude - PD', 'tagId': 29}])
    with pytest.raises(ValueError, match='A tag is already named'):
        FakeServer(ok('No deployment task exists.'), ok('[]'), ok(tag)).deployments.create(
            NewDeployment('Claude - PD', [4], ['ENDP_GS_1070']))
    # The server accepts an unknown system id: the library refuses it.
    with pytest.raises(ValueError, match='Unknown system id\\(s\\): 99999'):
        FakeServer(ok(EMPTY), ok('[]'), ok('[]'), ok(SYSTEMS)).deployments.create(
            NewDeployment('P', [99999], ['ENDP_GS_1070']))
    with pytest.raises(ValueError, match='No Install package .* NOPE_0000 \\(Current\\)'):
        FakeServer(ok('No deployment task exists.'), ok('[]'), ok('[]'), ok(SYSTEMS),
                   ok(PACKAGES)).deployments.create(NewDeployment('P', [4], ['NOPE_0000']))
    # A refusal of the server: "OK" and its messages as text.
    epo = FakeServer(ok(EMPTY), ok('[]'), ok('[]'), ok(SYSTEMS), ok(PACKAGES),
                     ok('\nDate format is invalid.\nTime format is invalid.'))
    with pytest.raises(EPOError, match='Date format is invalid. Time format is invalid.'):
        epo.deployments.create(NewDeployment('P', [4], ['ENDP_GS_1070']))


def test_actions():
    epo = FakeServer(ok('"Stop" action performed successfully on deployment "Claude - PD Full".'),
                     ok('\nProduct Deployment can\'t be stopped. It might have already stopped.'),
                     ok('\nProductDeployment.errMsg.deploymentIDNotExist'))
    assert epo.deployments.stop(2).startswith('"Stop" action performed successfully')
    assert epo.requests[0][1] == {'deploymentID': '2', 'action': 'Stop'}
    with pytest.raises(EPOError, match="can't be stopped"):
        epo.deployments.stop(2)
    with pytest.raises(EPOError, match='Unknown deployment id'):
        epo.deployments.finish(999)
    epo = FakeServer(ok(LISTED), ok('"Mark Finished" action performed successfully on deployment '
                                    '"Claude - PD Platform".'))
    epo.deployments.finish('Claude - PD Platform')
    assert (epo.requests[1][1]['deploymentID'], epo.requests[1][1]['action']) == (
        '1', 'Mark Finished')


def test_delete():
    epo = FakeServer(ok('Successfully deleted "2" deployment tasks.'),
                     ok('Successfully deleted "0" deployment tasks.'),
                     ok('\nInvalid Deployment IDs.'))
    assert epo.deployments.delete([1, 2]) == 2
    assert epo.requests[0][1]['deploymentIDs'] == '1,2'
    with pytest.raises(EPOError, match='Deleted 0 of the 1 deployment'):
        epo.deployments.delete(999)
    with pytest.raises(EPOError, match='Invalid Deployment IDs'):
        epo.deployments.delete(5)
