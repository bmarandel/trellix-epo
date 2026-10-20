# -*- coding: utf-8 -*-
################################################################################
# Copyright (c) 2026 Benjamin Marandel - All Rights Reserved.
################################################################################

"""
This module defines the Threat Intelligence Exchange (TIE) objects of the
Web API, without a server: the reputation levels (TRUST_LEVELS, constants
of the TIE server com.mcafee.jti.constants.ReputationLevels), the
enterprise reputation of a file (FileReputation) or a certificate
(CertReputation) for tie.setReputations, and the System Health Indicator
(HEALTH_STATES) of tie.ioc.cmd.setIOCState.

>>> rep = FileReputation(KNOWN_TRUSTED, sha1='de2f256064a0af797747c2b9755dcb9f3df0de4f',
...                      name='tool.exe', comment='Signed by IT')
>>> rep.to_json()           # doctest: +NORMALIZE_WHITESPACE
{'sha1': '3i8lYGSgr3l3R8K5dV3Lnz3w3k8=', 'name': 'tool.exe', 'comment': 'Signed by IT',
 'reputation': '99'}

A hash is given in hexadecimal (as the console shows it) or in Base64 (as
the Web API takes it): the library sends Base64. The operations on a
server (epo.tie) are in the epotie module.
"""

import base64
import binascii
import re

# Reputation levels of TIE (ReputationLevels of the TIE server) and their
# console label.
NOT_SET = 0
KNOWN_MALICIOUS = 1
MOST_LIKELY_MALICIOUS = 15
MIGHT_BE_MALICIOUS = 30
UNKNOWN = 50
MIGHT_BE_TRUSTED = 70
MOST_LIKELY_TRUSTED = 85
KNOWN_TRUSTED = 99
KNOWN_TRUSTED_INSTALLER = 100
TRUST_LEVELS = {
    NOT_SET: 'Not Set',
    KNOWN_MALICIOUS: 'Known Malicious',
    MOST_LIKELY_MALICIOUS: 'Most Likely Malicious',
    MIGHT_BE_MALICIOUS: 'Might be Malicious',
    UNKNOWN: 'Unknown',
    MIGHT_BE_TRUSTED: 'Might be Trusted',
    MOST_LIKELY_TRUSTED: 'Most Likely Trusted',
    KNOWN_TRUSTED: 'Known Trusted',
    KNOWN_TRUSTED_INSTALLER: 'Known Trusted Installer',
}

# The levels an enterprise reputation can be set to (not "Not Set": the
# server checks 1 to 100 and refuses a level that has no name, e.g. 42).
SETTABLE_LEVELS = tuple(level for level in TRUST_LEVELS if level != NOT_SET)

# System Health Indicator of tie.ioc.cmd.setIOCState (the server stores any
# number: 4 is shown as 'null').
HEALTHY = 1
POSSIBLY_COMPROMISED = 2
COMPROMISED = 3
HEALTH_STATES = {HEALTHY: 'Healthy', POSSIBLY_COMPROMISED: 'Possibly Compromised',
                 COMPROMISED: 'Compromised'}

# Bytes of each hash.
HASH_SIZES = {'md5': 16, 'sha1': 20, 'sha256': 32}


def hash_base64(value, kind):
    """
    Returns a hash in Base64, from hexadecimal or Base64.

    >>> hash_base64('de2f256064a0af797747c2b9755dcb9f3df0de4f', 'sha1')
    '3i8lYGSgr3l3R8K5dV3Lnz3w3k8='
    >>> hash_base64('3i8lYGSgr3l3R8K5dV3Lnz3w3k8=', 'sha1')
    '3i8lYGSgr3l3R8K5dV3Lnz3w3k8='
    >>> hash_base64('abc', 'md5')
    Traceback (most recent call last):
    ValueError: Not a md5 hash (16 bytes, hexadecimal or Base64): 'abc'.
    """
    size = HASH_SIZES[kind]
    text = str(value or '').strip()
    if re.fullmatch(r'[0-9a-fA-F]{%d}' % (2 * size), text):
        return base64.b64encode(bytes.fromhex(text)).decode('ascii')
    try:
        raw = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError):
        raw = b''
    if len(raw) != size:
        raise ValueError('Not a {} hash ({} bytes, hexadecimal or Base64): {!r}.'.format(
            kind, size, value))
    return base64.b64encode(raw).decode('ascii')


def check_level(level):
    """
    Checks a reputation level to set and returns it.

    >>> check_level(85)
    85
    >>> check_level(42)
    Traceback (most recent call last):
    ValueError: The reputation level is one of 1, 15, 30, 50, 70, 85, 99, 100: 42.
    """
    if isinstance(level, bool) or level not in SETTABLE_LEVELS:
        raise ValueError('The reputation level is one of {}: {!r}.'.format(
            ', '.join(str(item) for item in SETTABLE_LEVELS), level))
    return level


class FileReputation():
    """
    The enterprise reputation of a file to set (tie.setReputations
    fileReps): at least one hash (md5, sha1, sha256), the level, a file name
    and a comment.

    >>> FileReputation(KNOWN_MALICIOUS, md5='0123456789abcdef0123456789abcdef')
    <FileReputation Known Malicious md5=ASNFZ4mrze8BI0VniavN7w==>
    """

    def __init__(self, level, md5=None, sha1=None, sha256=None, name='', comment=''):
        """
        :param: level: The reputation level (TRUST_LEVELS, not NOT_SET).
        :param: md5: The MD5 (hexadecimal or Base64).
        :param: sha1: The SHA-1 (hexadecimal or Base64).
        :param: sha256: The SHA-256 (hexadecimal or Base64).
        :param: name: The file name shown in TIE.
        :param: comment: The comment of the reputation.
        """
        self.level = level
        self.hashes = {kind: value for kind, value in (('md5', md5), ('sha1', sha1),
                                                       ('sha256', sha256)) if value}
        self.name = name
        self.comment = comment

    def __repr__(self):
        """
        Shows the level and the first hash.
        """
        kind = next(iter(self.hashes), '')
        return '<FileReputation {} {}={}>'.format(
            TRUST_LEVELS.get(self.level, self.level), kind,
            hash_base64(self.hashes[kind], kind) if kind else '')

    def to_json(self):
        """
        Returns the item of the fileReps JSON (hashes in Base64, the level as
        text), checked.

        >>> FileReputation(KNOWN_TRUSTED).to_json()
        Traceback (most recent call last):
        ValueError: A file reputation needs a md5, sha1 or sha256 hash.
        """
        check_level(self.level)
        if not self.hashes:
            raise ValueError('A file reputation needs a md5, sha1 or sha256 hash.')
        item = {kind: hash_base64(value, kind) for kind, value in self.hashes.items()}
        if self.name:
            item['name'] = self.name
        if self.comment:
            item['comment'] = self.comment
        item['reputation'] = str(self.level)
        return item


class CertReputation():
    """
    The enterprise reputation of a certificate to set (tie.setReputations
    certReps): its SHA-1 and the SHA-1 of its public key (both required),
    the level and a comment.

    >>> CertReputation(KNOWN_TRUSTED, 'de2f256064a0af797747c2b9755dcb9f3df0de4f',
    ...                'de2f256064a0af797747c2b9755dcb9f3df0de4f').to_json()['publicKeySha1']
    '3i8lYGSgr3l3R8K5dV3Lnz3w3k8='
    """

    def __init__(self, level, sha1, public_key_sha1, comment=''):
        """
        :param: level: The reputation level (TRUST_LEVELS, not NOT_SET).
        :param: sha1: The SHA-1 of the certificate (hexadecimal or Base64).
        :param: public_key_sha1: The SHA-1 of its public key.
        :param: comment: The comment of the reputation.
        """
        self.level = level
        self.sha1 = sha1
        self.public_key_sha1 = public_key_sha1
        self.comment = comment

    def __repr__(self):
        """
        Shows the level and the SHA-1.
        """
        return '<CertReputation {} sha1={}>'.format(TRUST_LEVELS.get(self.level, self.level),
                                                    self.sha1)

    def to_json(self):
        """
        Returns the item of the certReps JSON, checked.
        """
        check_level(self.level)
        item = {'sha1': hash_base64(self.sha1, 'sha1'),
                'publicKeySha1': hash_base64(self.public_key_sha1, 'sha1')}
        if self.comment:
            item['comment'] = self.comment
        item['reputation'] = str(self.level)
        return item
