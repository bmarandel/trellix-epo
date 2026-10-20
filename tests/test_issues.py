"""
Issues (trellix_epo.issues, trellix_epo.epoissues), without a server.

The answers are those of the ePO 5.10 Update 7 lab (2026-10-20, Issue
5.7.0.0, "Claude - ..." issues): issue.listIssues (a list, or one object
with id=), the ids answered by createIssue / updateIssue, the counts of
deleteIssue and issue.purge-issues.
"""

import datetime
import doctest
import json
import urllib.parse

import pytest

from trellix_epo import issues as module
from trellix_epo import epoissues as operations
from trellix_epo import EPOClient, Issue, issues_to_markdown
from trellix_epo.epo import EPOError

ISSUE = {'severity': 'MEDIUM', 'activityLog': [
    {'date': '2026-10-20T07:47:39+02:00', 'dirty': True, 'issueId': 2, 'details': '', 'id': 2,
     'title': 'Issue Created', 'username': 'admin'},
    {'date': '2026-10-20T07:48:03+02:00', 'dirty': True, 'issueId': 2,
     'details': 'state changed from New to Closed; resolution changed from None to Fixed', 'id': 7,
     'title': 'Issue Changed', 'username': 'admin'}],
    'dueDate': '2026-12-31T23:00:00+01:00', 'creatorName': 'admin',
    'description': 'Claude test - delete', 'ticketServerName': None, 'priority': 'HIGH',
    'type': 'issue.type.untyped', 'resolution': 'FIXED', 'createdDate': '2026-10-20T07:47:39+02:00',
    'assigneeName': 'admin', 'subtype': None, 'name': 'Claude - Issue Full v2', 'assignee': None,
    'id': 2, 'state': 'CLOSED', 'ticketId': 'CHG-1'}


def ok(value):
    """
    Returns the answer of the server for a value (JSON encoded) or a text.
    """
    return 'OK:\r\n' + (value if isinstance(value, str) else json.dumps(value)) + '\r\n'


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
        fields = urllib.parse.parse_qsl(request.data.decode('utf-8'), keep_blank_values=True)
        self.requests.append((command, dict(fields)))
        return self.answers.pop(0)


def test_docstring_examples():
    assert doctest.testmod(module).attempted >= 8 and doctest.testmod(module).failed == 0
    assert doctest.testmod(operations).failed == 0


def test_read_issues():
    epo = FakeServer(ok([ISSUE]), ok(ISSUE), ok('<null>'))
    issue = epo.issues.list()[0]
    assert (issue.state, issue.priority, issue.resolution, issue.ticket_id) == (
        'CLOSED', 'HIGH', 'FIXED', 'CHG-1')
    assert issue.activity[1].details.startswith('state changed from New to Closed')
    # With an id the server answers one object, "<null>" for an unknown id.
    assert epo.issues.get(2).name == 'Claude - Issue Full v2'
    assert epo.requests[1][1] == {'id': '2'}
    assert epo.issues.get(999) is None
    text = issues_to_markdown([issue])
    assert '| 2 | Claude - Issue Full v2 | Closed | High | Medium | Fixed | 2026-12-31 23:00 | ' \
        'admin | CHG-1 |' in text
    assert '| Issue Changed | state changed from New to Closed;' in issue.to_markdown()


def test_create_and_update():
    epo = FakeServer(ok('2'), ok(ISSUE))
    issue = epo.issues.create('Claude - Issue Full', 'Claude test - delete', state='new',
                              priority='HIGH', due=datetime.datetime(2026, 12, 31, 23, 0),
                              assignee='admin', ticket_id='CHG-1')
    assert issue.id == 2
    assert epo.requests[0] == ('issue.createIssue', {
        'name': 'Claude - Issue Full', 'desc': 'Claude test - delete', 'state': 'NEW',
        'priority': 'HIGH', 'due': '2026-12-31 23:00:00', 'assigneeName': 'admin',
        'ticketId': 'CHG-1', 'type': 'issue.type.untyped'})
    epo = FakeServer(ok('2'), ok(ISSUE))
    epo.issues.update(Issue(2, 'x'), state='CLOSED', resolution='fixed', assignee='')
    assert epo.requests[0][1] == {'id': '2', 'state': 'CLOSED', 'resolution': 'FIXED',
                                  'assigneeName': ''}
    for call, message in ((lambda: FakeServer().issues.create('x', ' '), 'needs a description'),
                          (lambda: FakeServer().issues.create('x', 'd', severity='SEVERE'),
                           'The severity is one of'),
                          (lambda: FakeServer().issues.update(2, due=''), "can't be cleared"),
                          (lambda: FakeServer().issues.update(2), 'Nothing to change')):
        with pytest.raises(ValueError, match=message):
            call()


def test_delete_and_purge():
    epo = FakeServer(ok('1'), ok('0'))
    with pytest.raises(EPOError, match='Issue\\(s\\) not found: 999'):
        epo.issues.delete([2, 999])
    assert [fields for _, fields in epo.requests] == [{'id': '2'}, {'id': '999'}]
    # The purge takes the date as its first parameter (date= is refused, an
    # age is ignored by the server, which then purges all the closed issues).
    epo = FakeServer(ok('1'))
    assert epo.issues.purge_closed(datetime.datetime(2026, 1, 1)) == 1
    assert epo.requests[0] == ('issue.purge-issues', {'param1': '2026-01-01 00:00:00'})
    with pytest.raises(ValueError, match='The purge date is a datetime'):
        FakeServer().issues.purge_closed('2026-01-01')
