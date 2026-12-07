"""
Solidcore server side operations (trellix_epo.eposolidcore), without a
server.

The answers are those of the ePO 5.10 Update 7 lab (2026-10-20, Solidcore
8.4.5, a dummy system without agent): scor.updateWindowCommand (begin, end,
refusals, delete-Task), scor.cpe.find and scor.inventory.import.
systems.json is system.find of the lab.
"""

import datetime
import doctest
import json
import urllib.parse
from pathlib import Path

import pytest

from trellix_epo import eposolidcore as operations
from trellix_epo import EPOClient
from trellix_epo.epo import EPOError

FIXTURES = Path(__file__).parent / 'fixtures'
SYSTEMS = (FIXTURES / 'systems.json').read_text(encoding='utf-8')
AT = datetime.datetime(2026, 12, 31, 23, 0)
BEGIN = {'success': True, 'action': 'begin-Update', 'message': 'Client Task for task type: '
         'Open Update Window successfully scheduled on systems with parameters [time: 12/31/26 '
         '11:00 PM workflow ID: CHG-1 agent wake-up: false].', 'results': [
             {'system': '4', 'success': True, 'action': 'begin-Update',
              'message': 'Client Task for task type: Open Update Window scheduled successfully on '
                         '12/31/26 11:00 PM.', 'taskId': 224}], 'taskId': 224}
NOT_FOUND = {'success': False, 'action': 'begin-Update', 'message': 'Open Update Window Summary:- '
             'Unable to schedule task. Hosts associated with workflow id CHG-2 and system names: '
             'PC99 were not found in Trellix ePO. Returning negative id.', 'results': [
                 {'system': 'PC99', 'success': False, 'action': 'begin-Update',
                  'message': 'Client task not scheduled. System not found in Trellix ePO.',
                  'taskId': -1}], 'taskId': -1}
DELETED = {'success': True, 'action': 'delete-Task',
           'message': 'Delete tasks action completed. See detailed results.', 'results': [
               {'success': True, 'message': 'Client Task successfully deleted.', 'taskId': 224},
               {'success': True, 'message': 'Client Task successfully deleted.', 'taskId': 225}]}
REFUSED = {'success': False, 'action': 'delete-Task',
           'message': 'Delete tasks action completed. See detailed results.', 'results': [
               {'success': False, 'message': 'Client task not deleted. Possible reasons could be: '
                '1. The client task does not exist 2. The user does not have access to the client '
                'task 3. The client task is not of type begin update/end update.', 'taskId': 35}]}


def ok(data):
    """
    Returns the answer of the server for JSON data or a text.
    """
    return 'OK:\r\n' + (data if isinstance(data, str) else json.dumps(data))


class FakeServer(EPOClient):
    """
    EPOClient whose server is a list of answers; the requests are kept in
    self.requests as (command, form fields or multipart body).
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
        if request.get_header('Content-type').startswith('multipart/'):
            fields = request.data
        else:
            fields = dict(urllib.parse.parse_qsl(request.data.decode('utf-8')))
        self.requests.append((command, fields))
        return self.answers.pop(0)


def test_docstring_examples():
    assert doctest.testmod(operations).failed == 0


def test_update_window():
    epo = FakeServer(ok(BEGIN))
    assert epo.solidcore.begin_update([4], 'CHG-1', AT, wake_up=False) == 224
    assert epo.requests[0][1] == {'action': 'begin-Update', 'systemIds': '4', 'workflowId': 'CHG-1',
                                  'time': '2026-12-31 23:00:00', 'wakeupAgent': 'false'}
    # A refusal is "success": false in an OK answer.
    with pytest.raises(EPOError, match='System not found in Trellix ePO'):
        FakeServer(ok(NOT_FOUND)).solidcore.end_update([4], 'CHG-2', AT)
    # The workflow id is required (the server asks for it, its help doesn't).
    with pytest.raises(ValueError, match='workflow id'):
        FakeServer().solidcore.begin_update([4], ' ', AT)
    with pytest.raises(ValueError, match='The time is a datetime'):
        FakeServer().solidcore.begin_update([4], 'CHG-1', '2026-12-31 23:00:00')
    # A system name is resolved first.
    epo = FakeServer(ok(SYSTEMS), ok(BEGIN))
    epo.solidcore.begin_update('W10ENTB01', 'CHG-1', AT)
    assert epo.requests[1][1]['systemIds'] == '4'


def test_delete_update_tasks():
    epo = FakeServer(ok(DELETED))
    assert epo.solidcore.delete_update_tasks([224, 225]) == 2
    assert epo.requests[0][1] == {'action': 'delete-Task', 'taskIds': '224,225'}
    # Another type of task (or unknown): refused by the server.
    with pytest.raises(EPOError, match='Task\\(s\\) not deleted: 35 .*begin update/end update'):
        FakeServer(ok(REFUSED)).solidcore.delete_update_tasks(35)


def test_cpe():
    assert FakeServer(ok('<null>\r\n')).solidcore.cpe() == []
    epo = FakeServer('Error 0 :\r\nNo CPE values found with GUID: 454FB992-B102.')
    assert epo.solidcore.cpe('{454fb992-b102}', exact=False) == []
    assert epo.requests[0][1] == {'agentGuid': '454FB992-B102', 'exactMatch': 'false'}
    with pytest.raises(ValueError, match='canonical, generated, custom, managedCustom'):
        FakeServer().solidcore.cpe(found_method='nope')


def test_import_inventory():
    epo = FakeServer(ok({'text': 'success::::Inventory imported successfully.'}))
    assert epo.solidcore.import_inventory(4, b'<list-solidified/>') == \
        'Inventory imported successfully.'
    body = epo.requests[0][1]
    assert b'name="systemUID"\r\n\r\n4\r\n' in body and b'filename="inventory.xml"' in body
    with pytest.raises(EPOError, match='XML for inventory is malformed'):
        FakeServer(ok({'text': 'XML for inventory is malformed.'})).solidcore.import_inventory(
            4, b'hello')
    with pytest.raises(ValueError, match='empty'):
        FakeServer().solidcore.import_inventory(4, b'')
    # sadmin ls -rax on Linux (RHEL 9.6, 2026-12-06): an error, not an inventory.
    error = (b'<?xml version="1.0" encoding="utf-8"?>\n<solidifier>\n<error>\n'
             b'<error_code>22</error_code>\n<error_message>Invalid argument</error_message>\n'
             b'<error_extra_info>Invalid option &quot;-r&quot;.^JPlease type &quot;sadmin help '
             b'ls&quot; for help.</error_extra_info>\n</error>\n</solidifier>\n')
    epo = FakeServer()
    with pytest.raises(ValueError, match='error of sadmin.*Invalid argument Invalid option "-r". Please'):
        epo.solidcore.import_inventory(4, error)
    assert epo.requests == []


def test_content_update():
    epo = FakeServer(ok('true'))
    assert epo.solidcore.content_update() is True
    assert epo.requests[0][0] == 'scor.contentUpdate.command'
    # Lab (2026-12-06): content 8450 already up to date, nothing applied.
    assert FakeServer(ok('false')).solidcore.content_update() is False
