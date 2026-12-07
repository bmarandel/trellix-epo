# -*- coding: utf-8 -*-
################################################################################
# Copyright (c) 2026 Benjamin Marandel - All Rights Reserved.
################################################################################

"""
This module defines EPOTIE, the Threat Intelligence Exchange operations of
EPOClient (epo.tie): set enterprise reputations of files and certificates,
ask a GTI refresh of a file, set and read the System Health Indicator of
systems (tie.* commands of the extension TIEServerMgmt 4.6.1.310, checked
again with TIE 5.0.0.4073).

    epo.tie.set_reputations([FileReputation(KNOWN_MALICIOUS, sha256='...',
                                            name='bad.exe', comment='IR 42')])
    epo.tie.set_health(['PC01'], COMPROMISED)
    epo.tie.health()                       # [{system, state, label, modified}...]

The reputations themselves are read with SQUID on the TIE database
(TieServerSchema tables, epo.queries with database=): see the default
"Threat Intelligence Exchange" queries.

Server behaviours handled here (checked on ePO 5.10 Update 7 with the TIE
server down, and the System Health Indicator on a dummy system):
- tie.setReputations answers "Error processing Reputation" for every
  invalid input (no parameter, bad JSON, a level without name such as 42,
  no hash): the reputations are checked here first;
- with the TIE server unreachable on DXL: "Failed to set Reputations:
  unable to locate service for request Error code: -2147483647" (nothing
  is queued);
- the four tie.remove*Reputations commands can't be used through the Web
  API: their parameter is a Java set ("Unable to convert String to
  required Set", JSON or hashes alike): not exposed here;
- success with a TIE 5.0 server (2026-12-06): "Successfully set 1 file
  reputations and 0 certificate reputations.Reputation for File name
  'x.exe' set to 'Might be Trusted'." (a certificate unknown to TIE is
  named 'Unknown'), read back at once in TieServerSchema.fileJoined /
  file_rep_enterprise / certificate_rep_enterprise;
- tie.refreshGtiReputation requires the MD5 of a file and answers
  "Successfully refreshed 1 GTI file reputations and 0 GTI certificate
  reputations.GTI Reputation for File '[md5: ...]' refreshed.";
- tie.ioc.cmd.setIOCState stores any number (4 is shown as 'null') and
  answers "... for 0 systems" for unknown ids: the state and the count are
  checked here; deleting a system removes its state.
"""

import json
import re

from .epo import EPOError
from .tie import HEALTH_STATES, hash_base64

# The answer of an unreachable TIE server.
NO_SERVICE = 'unable to locate service'


class EPOTIE():
    """
    The TIE operations of an EPOClient (epo.tie).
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
        return '<EPOTIE of {!r}>'.format(self.epo)

    def set_reputations(self, files=(), certificates=()):
        """
        Sets enterprise reputations (tie.setReputations) and returns the
        message of the server ("Successfully set 1 file reputations and 0
        certificate reputations." and the details).

        Example: epo.tie.set_reputations([FileReputation(KNOWN_TRUSTED,
        sha1='de2f...', name='tool.exe')]).

        :param: files: FileReputation objects.
        :param: certificates: CertReputation objects.
        :raise: ValueError: No reputation, or an invalid one (checked here).
        :raise: EPOError: The server refused them (the TIE server is
                          unreachable, for example).
        """
        file_items = [item.to_json() for item in files]
        cert_items = [item.to_json() for item in certificates]
        if not file_items and not cert_items:
            raise ValueError('At least one file or certificate reputation is required.')
        params = {}
        if file_items:
            params['fileReps'] = json.dumps(file_items)
        if cert_items:
            params['certReps'] = json.dumps(cert_items)
        try:
            answer = str(self.epo.call('tie.setReputations', **params))
        except EPOError as error:
            if NO_SERVICE in str(error):
                raise EPOError('tie.setReputations', 'The TIE server is not reachable on the DXL '
                               'fabric ({}).'.format(error.message), error.code) from None
            raise
        match = re.search(r'Successfully set (\d+) file reputations and (\d+) certificate', answer)
        if not match:
            raise EPOError('tie.setReputations', answer.strip() or 'Unexpected empty answer.')
        if (int(match.group(1)), int(match.group(2))) != (len(file_items), len(cert_items)):
            raise EPOError('tie.setReputations', 'Set {} file and {} certificate reputation(s) '
                           'of {} and {}: {}'.format(match.group(1), match.group(2),
                                                     len(file_items), len(cert_items),
                                                     answer.strip()))
        return answer.strip()

    def refresh_gti(self, md5, sha1=None, sha256=None):
        """
        Asks TIE to refresh the GTI reputation of a file
        (tie.refreshGtiReputation; the MD5 is required) and returns the
        answer of the server.

        Example: epo.tie.refresh_gti('0123456789abcdef0123456789abcdef').
        """
        hashes = [{'type': kind, 'value': hash_base64(value, kind)}
                  for kind, value in (('md5', md5), ('sha1', sha1), ('sha256', sha256)) if value]
        if not md5:
            raise ValueError('The MD5 of the file is required for a GTI refresh.')
        return self.epo.call('tie.refreshGtiReputation', gtiFile=json.dumps({'hashes': hashes}))

    def set_health(self, systems, state):
        """
        Sets the System Health Indicator of systems (tie.ioc.cmd.setIOCState)
        and returns the message of the server.

        Example: epo.tie.set_health(['PC01', 12], COMPROMISED).

        :param: systems: Names, ids or System objects.
        :param: state: HEALTHY (1), POSSIBLY_COMPROMISED (2) or COMPROMISED (3).
        :raise: EPOError: The server changed fewer systems than given.
        """
        if isinstance(state, bool) or state not in HEALTH_STATES:
            raise ValueError('The System Health Indicator is one of {}: {!r}.'.format(
                ', '.join('{} ({})'.format(key, value) for key, value in HEALTH_STATES.items()),
                state))
        ids = self.epo.systems._ids(systems)
        answer = str(self.epo.call('tie.ioc.cmd.setIOCState',
                                   ids=','.join(str(item) for item in ids), iocState=str(state)))
        match = re.search(r' for (\d+) systems', answer)
        if not match or int(match.group(1)) != len(ids):
            raise EPOError('tie.ioc.cmd.setIOCState', 'Set {} of the {} system(s): {}'.format(
                match.group(1) if match else '?', len(ids), answer.strip()))
        return answer.strip()

    def health(self):
        """
        Returns the System Health Indicator of the systems that have one
        (TIEServerIOCState table): [{"system", "state", "label",
        "modified"}], sorted by system name.
        """
        rows = self.epo.call(
            'core.executeQuery', target='TIEServerIOCState',
            select='(select EPOLeafNode.NodeName TIEServerIOCState.IOCState '
                   'TIEServerIOCState.ModifiedDate)')
        result = [{'system': row.get('EPOLeafNode.NodeName'),
                   'state': row.get('TIEServerIOCState.IOCState'),
                   'label': HEALTH_STATES.get(row.get('TIEServerIOCState.IOCState')),
                   'modified': row.get('TIEServerIOCState.ModifiedDate')} for row in rows]
        return sorted(result, key=lambda item: (item['system'] or '').lower())
