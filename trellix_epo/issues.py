# -*- coding: utf-8 -*-
################################################################################
# Copyright (c) 2026 Benjamin Marandel - All Rights Reserved.
################################################################################

"""
This module defines the issues of ePO (Menu > Automation > Issues) as
objects, without a server: Issue (issue.listIssues) with its activity log
(IssueActivity), the values of the state, priority, severity and
resolution, and their console labels.

>>> issue = Issue.from_json({'id': 2, 'name': 'Patch PC01', 'description': 'KB123',
...     'type': 'issue.type.untyped', 'state': 'NEW', 'priority': 'HIGH', 'severity': 'MEDIUM',
...     'resolution': 'NONE', 'dueDate': '2026-12-31T23:00:00+01:00', 'assigneeName': 'admin',
...     'creatorName': 'admin', 'createdDate': '2026-10-20T07:47:39+02:00', 'ticketId': 'CHG-1',
...     'activityLog': [{'date': '2026-10-20T07:47:39+02:00', 'title': 'Issue Created',
...                      'details': '', 'username': 'admin'}]})
>>> issue, issue.type_label, issue.due.isoformat()
(<Issue 2 Patch PC01 (New, High)>, 'Basic', '2026-12-31T23:00:00+01:00')

The operations on a server (epo.issues) are in the epoissues module.
"""

import datetime

from .policies import Policy

# The type of the issues created by the users ("Basic" in the console);
# the extensions may register other types.
BASIC = 'issue.type.untyped'
TYPES = {BASIC: 'Basic'}

# Values of the Web API and console labels.
STATES = {'UNKNOWN': 'Unknown', 'NEW': 'New', 'ASSIGNED': 'Assigned', 'RESOLVED': 'Resolved',
          'CLOSED': 'Closed', 'TICKETED': 'Ticketed', 'TICKET_PENDING': 'Ticket pending'}
LEVELS = {'UNKNOWN': 'Unknown', 'LOWEST': 'Lowest', 'LOW': 'Low', 'MEDIUM': 'Medium',
          'HIGH': 'High', 'HIGHEST': 'Highest'}
RESOLUTIONS = {'NONE': 'None', 'FIXED': 'Fixed', 'WAIVED': 'Waived', 'WILLNOTFIX': 'Will not fix'}

# The date format of the Web API (due date, purge date).
DATE_FORMAT = '%Y-%m-%d %H:%M:%S'


def _date(text):
    """
    Returns the datetime of a date of the Web API, or None.

    >>> _date('2026-10-20T07:47:39+02:00').hour, _date(None)
    (7, None)
    """
    return datetime.datetime.fromisoformat(text) if text else None


def check_value(value, values, what):
    """
    Checks a value of an enumeration (upper case accepted in any case) and
    returns it in upper case (the server answers a Java exception for an
    unknown value).

    >>> check_value('high', LEVELS, 'priority')
    'HIGH'
    >>> check_value('FIXD', RESOLUTIONS, 'resolution')
    Traceback (most recent call last):
    ValueError: The resolution is one of NONE, FIXED, WAIVED, WILLNOTFIX: 'FIXD'.
    """
    text = str(value).upper()
    if text not in values:
        raise ValueError('The {} is one of {}: {!r}.'.format(what, ', '.join(values), value))
    return text


class IssueActivity():
    """
    A line of the activity log of an issue: date, title (Issue Created,
    Issue Changed), details ("state changed from New to Closed") and user.

    >>> IssueActivity(None, 'Issue Changed', 'name changed', 'admin')
    <IssueActivity Issue Changed: name changed>
    """

    def __init__(self, date, title, details='', user=''):
        """
        :param: date: The date (datetime).
        :param: title: The title of the change.
        :param: details: The details of the change.
        :param: user: The user who made it.
        """
        self.date = date
        self.title = title
        self.details = details
        self.user = user

    def __repr__(self):
        """
        Shows the title and the details.
        """
        return '<IssueActivity {}{}>'.format(self.title,
                                             ': ' + self.details if self.details else '')


class Issue():
    """
    An issue of ePO: name, description, type, state, priority, severity,
    resolution, due date, assignee, ticket, creator and activity log.
    """

    def __init__(self, id, name, description='', issue_type=BASIC, state='UNKNOWN',
                 priority='UNKNOWN', severity='UNKNOWN', resolution='NONE', due=None, assignee='',
                 creator='', created=None, ticket_id=None, ticket_server=None, activity=None):
        """
        :param: id: The issue id.
        :param: name: The name.
        :param: description: The description.
        :param: issue_type: The type (BASIC for the issues of the users).
        :param: state: A key of STATES.
        :param: priority: A key of LEVELS.
        :param: severity: A key of LEVELS.
        :param: resolution: A key of RESOLUTIONS.
        :param: due: The due date (datetime) or None.
        :param: assignee: The assignee name (free text for the server).
        :param: creator: The user who created it.
        :param: created: The creation date (datetime).
        :param: ticket_id: The ticket id.
        :param: ticket_server: The ticket server name.
        :param: activity: The activity log (IssueActivity).
        """
        self.id = id
        self.name = name
        self.description = description
        self.issue_type = issue_type
        self.state = state
        self.priority = priority
        self.severity = severity
        self.resolution = resolution
        self.due = due
        self.assignee = assignee
        self.creator = creator
        self.created = created
        self.ticket_id = ticket_id
        self.ticket_server = ticket_server
        self.activity = list(activity or [])

    @classmethod
    def from_json(cls, data):
        """
        Returns the issue of issue.listIssues.
        """
        return cls(data.get('id'), data.get('name'), data.get('description') or '',
                   data.get('type') or BASIC, data.get('state'), data.get('priority'),
                   data.get('severity'), data.get('resolution'), _date(data.get('dueDate')),
                   data.get('assigneeName') or '', data.get('creatorName') or '',
                   _date(data.get('createdDate')), data.get('ticketId'),
                   data.get('ticketServerName'),
                   [IssueActivity(_date(item.get('date')), item.get('title'),
                                  item.get('details') or '', item.get('username') or '')
                    for item in data.get('activityLog') or []])

    def __repr__(self):
        """
        Shows the id, the name, the state and the priority.
        """
        return '<Issue {} {} ({}, {})>'.format(
            self.id, self.name, STATES.get(self.state, self.state),
            LEVELS.get(self.priority, self.priority))

    @property
    def type_label(self):
        """
        The console label of the type (Basic), else the type itself.
        """
        return TYPES.get(self.issue_type, self.issue_type)

    def md_row(self):
        """
        Returns the columns of the issues table: id, name, state, priority,
        severity, resolution, due, assignee, ticket.

        >>> Issue(1, 'Patch', state='NEW').md_row()
        ['1', 'Patch', 'New', 'Unknown', 'Unknown', 'None', '', '', '']
        """
        return [Policy.md_escape(str(value or '')) for value in (
            self.id, self.name, STATES.get(self.state, self.state),
            LEVELS.get(self.priority, self.priority), LEVELS.get(self.severity, self.severity),
            RESOLUTIONS.get(self.resolution, self.resolution),
            self.due.strftime('%Y-%m-%d %H:%M') if self.due else '', self.assignee,
            self.ticket_id)]

    def to_markdown(self):
        """
        Returns the issue in Markdown: its fields, its description and its
        activity log.

        >>> print(Issue(1, 'Patch', 'KB123', state='NEW').to_markdown())
        # Issue 1 - Patch
        <BLANKLINE>
        | Type | State | Priority | Severity | Resolution | Due | Assignee | Ticket |
        |---|---|---|---|---|---|---|---|
        | Basic | New | Unknown | Unknown | None |  |  |  |
        <BLANKLINE>
        KB123
        """
        row = self.md_row()
        lines = ['# Issue {} - {}'.format(self.id, Policy.md_heading(self.name)), '',
                 '| Type | State | Priority | Severity | Resolution | Due | Assignee | Ticket |',
                 '|---|---|---|---|---|---|---|---|',
                 '| ' + ' | '.join([Policy.md_escape(self.type_label)] + row[2:]) + ' |']
        if self.description:
            lines += ['', Policy.md_escape(self.description)]
        if self.activity:
            lines += ['', '| Date | Change | Details | User |', '|---|---|---|---|']
            lines += ['| {} | {} | {} | {} |'.format(
                item.date.strftime('%Y-%m-%d %H:%M') if item.date else '',
                Policy.md_escape(item.title or ''), Policy.md_escape(item.details),
                Policy.md_escape(item.user)) for item in self.activity]
        return '\n'.join(lines)


def issues_to_markdown(issues, title='Issues'):
    """
    Returns the issues as a Markdown table sorted by id.

    >>> print(issues_to_markdown([Issue(1, 'Patch', state='NEW', priority='HIGH')]))
    # Issues
    <BLANKLINE>
    | Id | Name | State | Priority | Severity | Resolution | Due | Assignee | Ticket |
    |---|---|---|---|---|---|---|---|---|
    | 1 | Patch | New | High | Unknown | None |  |  |  |
    """
    lines = ['# ' + Policy.md_heading(title), '',
             '| Id | Name | State | Priority | Severity | Resolution | Due | Assignee | Ticket |',
             '|---|---|---|---|---|---|---|---|---|']
    for issue in sorted(issues, key=lambda item: item.id or 0):
        lines.append('| ' + ' | '.join(issue.md_row()) + ' |')
    return '\n'.join(lines)
