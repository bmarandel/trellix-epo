"""
DXL fabric (trellix_epo.dxl, epodxl) and TIE (trellix_epo.tie, epotie),
without a server.

Fixtures of the ePO 5.10 Update 7 lab (2026-10-20, DXL 6.1.3.55, one
broker): dxl_brokers.json is DxlClient.queryBrokerRegistry,
dxl_services.json DxlClient.queryRegisteredServices of the broker,
dxl_status.json DxlClient.getStatusReport. The TIE answers are those of the
lab with the TIE server down, and of tie.ioc.cmd.setIOCState on a dummy
system.
"""

import doctest
import json
import urllib.parse
from pathlib import Path

import pytest

from trellix_epo import dxl, epodxl, epotie, tie
from trellix_epo import (EPOClient, CertReputation, FileReputation, brokers_to_markdown,
                         services_to_markdown)
from trellix_epo.epo import EPOError
from trellix_epo.tie import COMPROMISED, KNOWN_MALICIOUS, KNOWN_TRUSTED

FIXTURES = Path(__file__).parent / 'fixtures'
BROKERS = (FIXTURES / 'dxl_brokers.json').read_text(encoding='utf-8')
SERVICES = (FIXTURES / 'dxl_services.json').read_text(encoding='utf-8')
STATUS = (FIXTURES / 'dxl_status.json').read_text(encoding='utf-8')
SYSTEMS = (FIXTURES / 'systems.json').read_text(encoding='utf-8')
SHA1 = 'de2f256064a0af797747c2b9755dcb9f3df0de4f'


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


def test_docstring_examples():
    for module in (dxl, epodxl, tie, epotie):
        assert doctest.testmod(module).failed == 0
    assert doctest.testmod(tie).attempted >= 8 and doctest.testmod(dxl).attempted >= 6


def test_brokers_and_services():
    epo = FakeServer(ok(BROKERS), ok(BROKERS), ok(SERVICES))
    brokers = epo.dxl.brokers()
    assert len(brokers) == 1 and brokers[0].connected and brokers[0].port == 8883
    assert brokers[0].start_time.isoformat().startswith('2026-10-1')
    assert '| CONNECTED |' in brokers_to_markdown(brokers)
    # No filter: every broker is asked (the server requires one).
    services = epo.dxl.services()
    assert epo.requests[2] == ('DxlClient.queryRegisteredServices',
                               {'brokerGuid': brokers[0].id})
    assert '/mcafee/service/tie/management' in {item.service_type for item in services}
    assert services_to_markdown(services).count('\n| /mcafee/') == len(services)


def test_status_and_client():
    epo = FakeServer(ok(STATUS), 'Error 0 :\r\nTimeout waiting for response to message: {e7}',
                     ok(BROKERS), ok('{"brokersHealth": [], "allBrokersRespond": true}'))
    status = epo.dxl.status()
    assert status.connected and status.version == '6.1.3.55' and status.subscriptions
    # A client that is not connected: the server waits for its timeout.
    assert epo.dxl.client('{00000000-0000-0000-0000-000000000000}', timeout=5000) is None
    assert epo.requests[1][1] == {'clientGuid': '{00000000-0000-0000-0000-000000000000}',
                                  'timeout': '5000'}
    assert epo.dxl.fabric_health() == {'brokersHealth': [], 'allBrokersRespond': True}
    assert epo.requests[-1][1] == {'expectedBrokersAsString': '1'}


def test_reputations_checked_here():
    rep = FileReputation(KNOWN_TRUSTED, sha1=SHA1, md5='ASNFZ4mrze8BI0VniavN7w==', name='tool.exe')
    assert rep.to_json() == {'md5': 'ASNFZ4mrze8BI0VniavN7w==',
                             'sha1': '3i8lYGSgr3l3R8K5dV3Lnz3w3k8=', 'name': 'tool.exe',
                             'reputation': '99'}
    with pytest.raises(ValueError, match='one of 1, 15'):
        FileReputation(42, sha1=SHA1).to_json()
    with pytest.raises(ValueError, match='Not a sha256 hash'):
        FileReputation(KNOWN_MALICIOUS, sha256=SHA1).to_json()
    with pytest.raises(ValueError, match='At least one'):
        FakeServer().tie.set_reputations()
    cert = CertReputation(KNOWN_TRUSTED, SHA1, SHA1, comment='CA')
    assert set(cert.to_json()) == {'sha1', 'publicKeySha1', 'comment', 'reputation'}


def test_set_reputations():
    success = ok("Successfully set 1 file reputations and 0 certificate reputations.\n"
                 "Reputation for File name 'tool.exe' set to '99'.")
    epo = FakeServer(success)
    message = epo.tie.set_reputations([FileReputation(KNOWN_TRUSTED, sha1=SHA1, name='tool.exe')])
    assert message.startswith('Successfully set 1 file')
    assert json.loads(epo.requests[0][1]['fileReps'])[0]['sha1'] == '3i8lYGSgr3l3R8K5dV3Lnz3w3k8='
    assert 'certReps' not in epo.requests[0][1]
    down = 'Error 0 :\r\nFailed to set Reputations: unable to locate service for request Error ' \
        'code: -2147483647'
    with pytest.raises(EPOError, match='The TIE server is not reachable'):
        FakeServer(down).tie.set_reputations([FileReputation(KNOWN_TRUSTED, sha1=SHA1)])
    with pytest.raises(ValueError, match='The MD5 of the file is required'):
        FakeServer().tie.refresh_gti(None, sha1=SHA1)


def test_system_health():
    answer = ok("Set System Health Indicator as 'Compromised' for 1 systems: W10ENTB01")
    epo = FakeServer(answer)
    assert epo.tie.set_health([4], COMPROMISED).endswith('W10ENTB01')
    assert epo.requests[0][1] == {'ids': '4', 'iocState': '3'}
    with pytest.raises(ValueError, match='System Health Indicator is one of'):
        FakeServer().tie.set_health([4], 4)
    unknown = ok("Set System Health Indicator as 'Compromised' for 0 systems: ")
    with pytest.raises(EPOError, match='Set 0 of the 1 system'):
        FakeServer(unknown).tie.set_health([99999], COMPROMISED)
    rows = ok(json.dumps([{'EPOLeafNode.NodeName': 'PC01', 'TIEServerIOCState.IOCState': 3,
                           'TIEServerIOCState.ModifiedDate': '2026-10-20T00:22:48+02:00'}]))
    assert FakeServer(rows).tie.health() == [{'system': 'PC01', 'state': 3, 'label': 'Compromised',
                                             'modified': '2026-10-20T00:22:48+02:00'}]
