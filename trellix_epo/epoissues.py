# -*- coding: utf-8 -*-
################################################################################
# Copyright (c) 2026 Benjamin Marandel - All Rights Reserved.
################################################################################

"""
This module defines EPOIssues, the issue operations of EPOClient
(epo.issues): list, create, update and delete the issues (Menu >
Automation > Issues), and purge the closed issues before a date (issue.*
commands of the extension Issue 5.7.0.0).

    issue = epo.issues.create('Patch PC01', 'KB123 missing', priority='HIGH',
                              due=datetime.datetime(2026, 12, 31, 18, 0), assignee='admin')
    epo.issues.update(issue, state='CLOSED', resolution='FIXED')
    epo.issues.delete([issue])
    epo.issues.purge_closed(datetime.datetime(2026, 1, 1))   # closed issues before the date

Server behaviours handled here (checked on ePO 5.10 Update 7 with
"Claude - ..." issues):
- issue.createIssue answers the new id, updateIssue the id, deleteIssue the
  number deleted (0 for an unknown id; one id per call, a list is refused);
- an unknown state, priority, severity or resolution answers a Java
  exception ("No enum constant ..."), a bad due date "Timestamp format must
  be yyyy-mm-dd hh:mm:ss": checked here first; due="now" is the time of the
  call;
- an unknown type is replaced by the Basic type (issue.type.untyped) and an
  unknown assignee is kept as a text, without error;
- updateIssue keeps the omitted fields (its help gives defaults); an empty
  assignee clears it, an empty due date is refused (it can't be cleared);
  each change is written in the activity log of the issue;
- issue.listIssues answers a list, one object with id=, "<null>" for an
  unknown id;
- issue.purge-issues (hidden) purges the CLOSED issues before the date
  given as its first positional parameter; date= is refused, and with
  age= and unit= the server ignores the age and purges ALL the closed
  issues ("age=100 unit=years" deleted an issue closed the same minute):
  purge_closed() takes a date only.
"""

import datetime

from .epo import EPOError
from .issues import BASIC, DATE_FORMAT, LEVELS, RESOLUTIONS, STATES, Issue, check_value


class EPOIssues():
    """
    The issue operations of an EPOClient (epo.issues).
    """

    def __init__(self, epo):
        """
        :param: epo: The EPOClient.
        """
        self.epo = epo

    def __repr__(self):
        """
        Shows the server.
        """
        return '<EPOIssues of {!r}>'.format(self.epo)

    def list(self):
        """
        Returns the issues (issue.listIssues).

        Example: [issue.name for issue in epo.issues.list() if issue.state != 'CLOSED'].
        """
        answer = self.epo.call('issue.listIssues')
        return [Issue.from_json(item) for item in (answer if isinstance(answer, list) else [])]

    def get(self, issue):
        """
        Returns an issue by id (or Issue), or None.

        Example: epo.issues.get(2).
        """
        answer = self.epo.call('issue.listIssues', id=_id(issue))
        if isinstance(answer, list):
            answer = answer[0] if answer else None
        return Issue.from_json(answer) if isinstance(answer, dict) else None

    def create(self, name, description, state=None, priority=None, severity=None, resolution=None,
               due=None, assignee=None, ticket_id=None, ticket_server=None, issue_type=None):
        """
        Creates an issue (issue.createIssue) and returns it as the server
        gives it.

        Example: epo.issues.create('Patch PC01', 'KB123 missing', priority='HIGH').

        :param: name: The name (required).
        :param: description: The description (required by the server).
        :param: state: A key of STATES (UNKNOWN when None).
        :param: priority: A key of LEVELS.
        :param: severity: A key of LEVELS.
        :param: resolution: A key of RESOLUTIONS (NONE when None).
        :param: due: The due date (datetime), or 'now'.
        :param: assignee: The assignee (an ePO user name: the server keeps
                          any text).
        :param: ticket_id: The id of a ticket.
        :param: ticket_server: The name of a ticket server.
        :param: issue_type: The type (BASIC when None; the server replaces
                            an unknown type by BASIC).
        """
        if not name or not str(name).strip():
            raise ValueError('The issue needs a name.')
        if description is None or not str(description).strip():
            raise ValueError('The issue needs a description.')
        params = _fields(name=name, desc=description, state=state, priority=priority,
                         severity=severity, resolution=resolution, due=due, assignee=assignee,
                         ticket_id=ticket_id, ticket_server=ticket_server)
        params['type'] = issue_type or BASIC
        issue_id = self.epo.call('issue.createIssue', **params)
        return self._read(issue_id, 'issue.createIssue')

    def update(self, issue, name=None, description=None, state=None, priority=None, severity=None,
               resolution=None, due=None, assignee=None, ticket_id=None, ticket_server=None):
        """
        Changes the given fields of an issue (issue.updateIssue; the others
        are kept) and returns it as the server gives it. assignee='' clears
        the assignee; the due date can't be cleared.

        Example: epo.issues.update(2, state='CLOSED', resolution='FIXED').
        """
        if due == '':
            raise ValueError("The due date of an issue can't be cleared (the server refuses it).")
        params = _fields(name=name, desc=description, state=state, priority=priority,
                         severity=severity, resolution=resolution, due=due, assignee=assignee,
                         ticket_id=ticket_id, ticket_server=ticket_server)
        if not params:
            raise ValueError('Nothing to change.')
        answer = self.epo.call('issue.updateIssue', id=_id(issue), **params)
        return self._read(answer, 'issue.updateIssue')

    def delete(self, issues):
        """
        Deletes issues (issue.deleteIssue, one call per issue) and returns the
        number deleted.

        Example: epo.issues.delete([2, 3]).

        :raise: EPOError: An issue was not found.
        """
        items = issues if isinstance(issues, (list, tuple, set)) else [issues]
        missing = []
        for item in items:
            if int(self.epo.call('issue.deleteIssue', id=_id(item)) or 0) != 1:
                missing.append(str(_id(item)))
        if missing:
            raise EPOError('issue.deleteIssue',
                           'Issue(s) not found: {}.'.format(', '.join(missing)))
        return len(items)

    def purge_closed(self, before):
        """
        Deletes the CLOSED issues before a date (hidden issue.purge-issues,
        the date as its first parameter) and returns the number deleted. A
        date is required: without it, or with an age (ignored by the
        server), every closed issue is deleted.

        Example: epo.issues.purge_closed(datetime.datetime(2026, 1, 1)).

        :param: before: The date (datetime).
        """
        if not isinstance(before, datetime.datetime):
            raise ValueError('The purge date is a datetime: {!r}.'.format(before))
        return int(self.epo.call('issue.purge-issues', before.strftime(DATE_FORMAT)))

    def _read(self, issue_id, command):
        """
        Returns the issue of an id answered by the server, read back.
        """
        try:
            issue_id = int(issue_id)
        except (TypeError, ValueError):
            raise EPOError(command, 'Unexpected answer: {!r}.'.format(issue_id)) from None
        found = self.get(issue_id)
        if found is None:
            raise EPOError(command, 'Issue {} not found after the call.'.format(issue_id))
        return found


def _id(issue):
    """
    Returns the id of an issue given by id or Issue.

    >>> _id(Issue(4, 'x')), _id('5')
    (4, 5)
    """
    return int(issue.id if isinstance(issue, Issue) else issue)


def _fields(name=None, desc=None, state=None, priority=None, severity=None, resolution=None,
            due=None, assignee=None, ticket_id=None, ticket_server=None):
    """
    Returns the parameters of issue.createIssue / updateIssue of the given
    values, checked.

    >>> _fields(priority='high', due=datetime.datetime(2026, 12, 31, 18, 0))
    {'priority': 'HIGH', 'due': '2026-12-31 18:00:00'}
    >>> _fields(due='31/12/2026')
    Traceback (most recent call last):
    ValueError: The due date is a datetime or 'now': '31/12/2026'.
    """
    params = {}
    if name is not None:
        params['name'] = name
    if desc is not None:
        params['desc'] = desc
    for key, value, values in (('state', state, STATES), ('priority', priority, LEVELS),
                               ('severity', severity, LEVELS),
                               ('resolution', resolution, RESOLUTIONS)):
        if value is not None:
            params[key] = check_value(value, values, key)
    if due is not None:
        if isinstance(due, datetime.datetime):
            params['due'] = due.strftime(DATE_FORMAT)
        elif due == 'now':
            params['due'] = 'now'
        else:
            raise ValueError("The due date is a datetime or 'now': {!r}.".format(due))
    if assignee is not None:
        params['assigneeName'] = assignee
    if ticket_id is not None:
        params['ticketId'] = ticket_id
    if ticket_server is not None:
        params['ticketServerName'] = ticket_server
    return params
