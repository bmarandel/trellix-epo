# -*- coding: utf-8 -*-
################################################################################
# Copyright (c) 2026 Benjamin Marandel - All Rights Reserved.
################################################################################

"""
This module defines EPOSolidcore, the server side operations of Trellix
Application and Change Control (Solidcore) of EPOClient (epo.solidcore):
update windows (the SC: Begin / End Update Mode client tasks scheduled on
systems), the CPE values of the systems, the import of an inventory file
and the content update (scor.* commands of the Solidcore extension 8.4.5;
the Rule Groups are in EPOClient.find_rule_groups() and the sc package).

    task_id = epo.solidcore.begin_update(['PC01'], 'CHG-1234',
                                         datetime.datetime(2026, 12, 31, 23, 0))
    epo.solidcore.end_update(['PC01'], 'CHG-1234', datetime.datetime(2026, 12, 31, 23, 30))
    epo.solidcore.delete_update_tasks([task_id])
    epo.solidcore.import_inventory('PC01', 'PC01_inventory.xml')   # sadmin ls -rax

Server behaviours handled here (checked on ePO 5.10 Update 7, Solidcore
8.4.5, a dummy system without agent):
- scor.updateWindowCommand answers JSON {"success", "action", "message",
  "results": [{"system", "success", "message", "taskId"}], "taskId"} also
  for a refusal ("success": false in an OK answer): the refusals are
  raised as EPOError here;
- its workflowId (change ticket) is required for begin-Update and
  end-Update, although its help gives a default AUTO_n;
- begin-Update creates the client task "Auto: Begin Update Mode <date>_<n>"
  (SOLIDCORE_META, type 23), end-Update "Auto: End Update Mode ..." (type
  26), assigned to the systems, no tag; the time is the local time of the
  systems ("yyyy-MM-dd HH:mm:ss");
- delete-Task deletes Begin/End Update tasks only (any other task is
  refused: "is not of type begin update/end update");
- scor.cpe.find takes the agent GUID as EPOLeafNode.AgentGUID gives it
  (upper case, no braces; exactMatch=false for a prefix) and answers an
  error "No CPE values found ..." when there is none, "<null>" with no
  criterion: both give [] here;
- scor.inventory.import takes the file of `sadmin ls -rax` on the endpoint
  (multipart "file") and the system id (systemUID); a bad XML answers OK
  {"text": "XML for inventory is malformed."}, an XML without item
  "success::::Inventory imported successfully."; the import runs as a
  server task ("Import Inventory") and the inventory of the system is
  updated about 20 seconds after the answer (checked on RHEL 9.6, 13520
  files: 3 new files, Inventory Update Time of the system changed);
- on Linux, `sadmin ls -rax` refuses "-r" and writes an XML <error>
  (code 22) instead of the inventory: refused here before the import;
  the Linux inventory is `sadmin ls -lax`;
- scor.contentUpdate.command answers false when there is nothing to apply
  (content already up to date: its server task ends Failed, "Unable to
  process content package.").
"""

import datetime
import html
import json
import os
import re

from .epo import EPOError

# Actions of scor.updateWindowCommand.
BEGIN_UPDATE = 'begin-Update'
END_UPDATE = 'end-Update'
DELETE_TASK = 'delete-Task'

# The time format of scor.updateWindowCommand (local time of the systems).
TIME_FORMAT = '%Y-%m-%d %H:%M:%S'

# The CPE found methods of scor.cpe.find.
CPE_METHODS = ('canonical', 'generated', 'custom', 'managedCustom')


class EPOSolidcore():
    """
    The Solidcore server side operations of an EPOClient (epo.solidcore).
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
        return '<EPOSolidcore of {!r}>'.format(self.epo)

    def _window(self, action, systems, workflow_id, at, wake_up):
        """
        Schedules an update window task (begin-Update or end-Update) and
        returns its client task id.
        """
        if not workflow_id or not str(workflow_id).strip():
            raise ValueError('The workflow id (change ticket) is required.')
        if not isinstance(at, datetime.datetime):
            raise ValueError('The time is a datetime (local time of the systems): {!r}.'.format(at))
        ids = self.epo.systems._ids(systems)
        answer = self.epo.call('scor.updateWindowCommand', action=action,
                               systemIds=','.join(str(item) for item in ids),
                               workflowId=str(workflow_id), time=at.strftime(TIME_FORMAT),
                               wakeupAgent='true' if wake_up else 'false')
        return _task_id('scor.updateWindowCommand', answer)

    def begin_update(self, systems, workflow_id, at, wake_up=True):
        """
        Schedules the opening of the update window of systems (client task SC:
        Begin Update Mode, "Auto: Begin Update Mode ...") and returns its
        client task id.

        Example: epo.solidcore.begin_update(['PC01'], 'CHG-1234',
        datetime.datetime(2026, 12, 31, 23, 0)).

        :param: systems: Names, ids or System objects.
        :param: workflow_id: The workflow id (change ticket), required.
        :param: at: The start (datetime, local time of the systems).
        :param: wake_up: Wake up the agents to send them the task.
        """
        return self._window(BEGIN_UPDATE, systems, workflow_id, at, wake_up)

    def end_update(self, systems, workflow_id, at, wake_up=True):
        """
        Schedules the closing of the update window of systems (client task SC:
        End Update Mode) and returns its client task id (see begin_update()).
        """
        return self._window(END_UPDATE, systems, workflow_id, at, wake_up)

    def delete_update_tasks(self, task_ids):
        """
        Deletes Begin/End Update client tasks (the server refuses the other
        tasks) and returns the number deleted.

        :raise: EPOError: A task was not deleted (unknown, or another type).
        """
        ids = [int(item) for item in ([task_ids] if isinstance(task_ids, int) else task_ids)]
        if not ids:
            raise ValueError('At least one task id is required.')
        answer = self.epo.call('scor.updateWindowCommand', action=DELETE_TASK,
                               taskIds=','.join(str(item) for item in ids))
        results = (answer.get('results') or []) if isinstance(answer, dict) else []
        failed = [str(item.get('taskId')) for item in results if not item.get('success')]
        if not isinstance(answer, dict) or failed or not results:
            raise EPOError('scor.updateWindowCommand', 'Task(s) not deleted: {} ({}).'.format(
                ', '.join(failed) or ', '.join(str(item) for item in ids),
                _message(answer, results)))
        return len(results)

    def cpe(self, agent_guid=None, exact=True, found_method=None, start=None, batch=None):
        """
        Returns the CPE values (scor.cpe.find), [] when there is none.

        :param: agent_guid: The agent GUID (EPOLeafNode.AgentGUID, braces
                            removed) or a System.
        :param: exact: Exact GUID, else a prefix.
        :param: found_method: canonical, generated, custom or managedCustom.
        :param: start: The first index (paging).
        :param: batch: The batch size (paging).
        """
        guid = getattr(agent_guid, 'agent_guid', agent_guid)
        if guid:
            guid = str(guid).strip('{}').upper()
        if found_method is not None and found_method not in CPE_METHODS:
            raise ValueError('The found method is one of {}: {!r}.'.format(', '.join(CPE_METHODS),
                                                                            found_method))
        try:
            answer = self.epo.call('scor.cpe.find', agentGuid=guid,
                                   exactMatch=None if exact else 'false', foundMethod=found_method,
                                   startIndex=start, batchSize=batch)
        except EPOError as error:
            if 'No CPE values found' in str(error):
                return []
            raise
        if isinstance(answer, str):
            return [] if answer.strip() in ('', '<null>') else [answer.strip()]
        return answer or []

    def import_inventory(self, system, inventory):
        """
        Imports the inventory of a system (scor.inventory.import), as Actions >
        Application Control > Import Inventory in the System Tree, and
        returns the message of the server. The import runs as a server task
        ("Import Inventory").

        Example: epo.solidcore.import_inventory('PC01', 'PC01_inventory.xml').

        :param: system: The system (name, id or System).
        :param: inventory: The file of `sadmin ls -rax` on the endpoint
                           (`sadmin ls -lax` on Linux; path or bytes).
        :raise: EPOError: The server refused the file.
        :raise: ValueError: The file is empty or is an error of sadmin.
        """
        content = inventory
        if not isinstance(inventory, (bytes, bytearray)):
            with open(inventory, 'rb') as file:
                content = file.read()
        if not content:
            raise ValueError('The inventory file is empty.')
        if b'<error>' in content and b'<list-solidified' not in content:
            parts = (re.search(b'<' + tag + b'>(.*?)</' + tag + b'>', bytes(content), re.S)
                     for tag in (b'error_message', b'error_extra_info'))
            raise ValueError('The inventory file is an error of sadmin, not an inventory: {}'.format(
                ' '.join(html.unescape(part.group(1).decode('utf-8', 'replace')).replace('^J', ' ')
                         for part in parts if part)))
        system_id = next(iter(self.epo.systems._ids(system)))
        name = os.path.basename(inventory) if isinstance(inventory, str) else 'inventory.xml'
        answer = self.epo.call('scor.inventory.import', systemUID=str(system_id),
                               files={'file': (name, bytes(content))})
        text = answer.get('text', '') if isinstance(answer, dict) else str(answer)
        if not text.startswith('success::::'):
            raise EPOError('scor.inventory.import', text or json.dumps(answer))
        return text[len('success::::'):].strip()

    def content_update(self):
        """
        Applies the latest Solidcore content package of the Main Repository
        on the server (scor.contentUpdate.command: Trellix Rule Groups, GTI
        certificates, policies refreshed): True when a content was applied,
        False when the server applied nothing.

        The command runs the server task "Content update for Application
        Control and Change Control" and answers false when there is nothing
        to apply: on the lab, already up to date (content version 8450), the
        task ends Failed with the messages "Current content version 8450
        detected." then "Unable to process content package.".
        """
        answer = self.epo.call('scor.contentUpdate.command')
        return answer is True or str(answer).strip().lower() == 'true'


def _message(answer, results):
    """
    Returns the messages of an answer and its results.

    >>> _message({'message': 'Done.'}, [{'message': 'Not deleted.'}])
    'Done. Not deleted.'
    """
    parts = [(answer or {}).get('message') if isinstance(answer, dict) else str(answer)]
    parts += [item.get('message') for item in results or []]
    return ' '.join(re.sub(r'\s+', ' ', part).strip() for part in parts if part)


def _task_id(command, answer):
    """
    Returns the task id of a scheduled update window, or raises EPOError.

    >>> _task_id('c', {'success': True, 'taskId': 224, 'results': [{'success': True}]})
    224
    >>> _task_id('c', {'success': False, 'message': 'Missing mandatory argument:time',
    ...                'taskId': -1})
    Traceback (most recent call last):
    trellix_epo.epo.EPOError: c: Missing mandatory argument:time
    """
    results = (answer.get('results') or []) if isinstance(answer, dict) else []
    if not isinstance(answer, dict) or not answer.get('success') or \
            any(not item.get('success') for item in results) or (answer.get('taskId') or -1) < 0:
        raise EPOError(command, _message(answer, results) or 'Unexpected answer.')
    return answer['taskId']
