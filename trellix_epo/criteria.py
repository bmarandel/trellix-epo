# -*- coding: utf-8 -*-
################################################################################
# Copyright (c) 2026 Benjamin Marandel - All Rights Reserved.
################################################################################

"""
This module defines the criteria of the console criteria builder (Query
Builder, Tag Catalog, Policy Assignment Rules, Automatic Responses, report
Runtime Parameters) as objects, without a server: what the builder can
show, the SQUID expression the server makes of it, and the XML the browser
and the server exchange. Read in ePO 5.10 Update 7 (CriteriaBuilderUtil and
the display types of orion-core-common.jar, the operators of the
squidbeans.xml files; the value texts checked against the Trellix unit
tests of the mfstests extension):

- A criteria is a list of conditions (property, operator, value). Only
  consecutive conditions on the same property are joined with "or" (or
  "and"); the groups are always joined with "and". An "or" between
  different properties, a "not" or a deeper nesting can't be shown by the
  console (from_squid() refuses them).
- The server stores the SQUID expression ("( where ... )"), never the XML:

  <conditions>
    <condition grouping="or"><prop-key>Table.Column</prop-key>
      <op-key>eq</op-key><value>text</value></condition>
  </conditions>

  The value is the text of the display type of the column for the
  operator (DISPLAY_TYPES), e.g. "10-giga" for 10 GB of disk space or
  "2009:5:27:11:53" for 27 June 2009 11:53 (Java months start at 0).

>>> criteria = Criteria.from_squid('( where ( and ( or ( eq EPOComputerProperties.OSPlatform '
...                                '"Server" ) ( eq EPOComputerProperties.OSPlatform '
...                                '"Workstation" ) ) ( gt EPOComputerProperties.FreeDiskSpace '
...                                '10240 ) ) )')
>>> print(criteria.to_xml({'EPOComputerProperties.FreeDiskSpace': 'megabytes'}))
... # doctest: +NORMALIZE_WHITESPACE
<conditions><condition grouping="or"><prop-key>EPOComputerProperties.OSPlatform</prop-key><op-key>eq</op-key><value>Server</value></condition><condition
grouping="or"><prop-key>EPOComputerProperties.OSPlatform</prop-key><op-key>eq</op-key><value>Workstation</value></condition><condition
grouping="and"><prop-key>EPOComputerProperties.FreeDiskSpace</prop-key><op-key>gt</op-key><value>10-giga</value></condition></conditions>

The tag criteria (tags.TagCriteria) are built on this module; the SQUID
text is the one of the squid module. The rules and the display types are
in the trellix-epo skill (reference/criteria-builder.md).
"""

import datetime
import ipaddress
import re
import xml.etree.ElementTree as et

from .squid import SquidString, console_sexp, squid_parse

# Durations of the server display type "duration": unit and milliseconds,
# in the order the server reads a duration back (the first unit that
# divides it exactly; a month is 30 days, a quarter 91 days, a year 365).
DURATION_UNITS = {'year': 365 * 86400000, 'quarter': 91 * 86400000, 'month': 30 * 86400000,
                  'week': 7 * 86400000, 'day': 86400000, 'hour': 3600000, 'minute': 60000,
                  'second': 1000, 'millisecond': 1}

# Size units of the size display types, in base units of the column
# (megabytes: MB, bytes and size_select: bytes), largest unit last.
SIZE_UNITS = {
    'megabytes': {'mega': 1, 'giga': 1024, 'tera': 1024 ** 2},
    'bytes': {'kilo': 1024, 'mega': 1024 ** 2, 'giga': 1024 ** 3, 'tera': 1024 ** 4},
    'size_select': {'kb': 1024, 'mb': 1024 ** 2, 'gb': 1024 ** 3, 'tb': 1024 ** 4},
}

# Display type of each operator, per SQUID column type (SquidOperatorInfo
# of the core and of the ComputerMgmt, EPOCore and CommonEvents extensions).
_BLANK = {'isBlank': 'blank', 'not_isBlank': 'blank'}
_NUMBER = ('eq', 'ne', 'lt', 'le', 'gt', 'ge')
_TEXT = ('eq', 'ne', 'contains', 'notContains', 'startsWith', 'endsWith', 'like')
_VERSION = ('version_eq', 'version_neq', 'version_ge', 'version_lt')
OPERATOR_DISPLAY_TYPES = {
    'string': {**dict.fromkeys(_TEXT, 'text_text'), **_BLANK},
    'string_lookup': {**dict.fromkeys(_TEXT, 'text_lookup'), **_BLANK},
    'string_enum': {'eq': 'string_enum', 'ne': 'string_enum', **_BLANK},
    'int': dict.fromkeys(_NUMBER, 'text_int'),
    'long': dict.fromkeys(_NUMBER, 'text_long'),
    'float': {'lt': 'text_float', 'gt': 'text_float'},
    'double': {'lt': 'text_double', 'gt': 'text_double'},
    'enum': {'eq': 'enum', 'ne': 'enum', **_BLANK},
    'boolean': {'eq': 'boolean_list', 'ne': 'boolean_list'},
    'boolean_success': {'eq': 'boolean_success_list', 'ne': 'boolean_success_list'},
    'timestamp': {'newerThan': 'duration', 'newerThanFull': 'duration', 'olderThan': 'duration',
                  'newerThanAbsolute': 'timestamp', 'olderThanAbsolute': 'timestamp',
                  'between': 'timestamp_range', 'beforeNow': 'blank', **_BLANK},
    'ipv4': {'eq': 'ipv4', 'ne': 'ipv4', 'between': 'ipv4range', 'notBetween': 'ipv4range',
             'in_subnet': 'ipv4cidr', 'not_in_subnet': 'ipv4cidr', 'match_any': 'ipv4any',
             **_BLANK},
    'ipv6': {'eq': 'ipv6', 'ne': 'ipv6', 'between': 'ipv6range', 'notBetween': 'ipv6range',
             'in_ipv6_subnet': 'ipv6cidr', 'not_in_ipv6_subnet': 'ipv6cidr',
             'match_any': 'ipv6any', 'not_match_any': 'ipv6any', **_BLANK},
    'mac': {'mac_match_any': 'mac_any', 'mac_not_match_any': 'mac_any'},
    'megabytes': dict.fromkeys(_NUMBER, 'megabytes'),
    'bytes': dict.fromkeys(_NUMBER, 'bytes'),
    'int_select': dict.fromkeys(_NUMBER, 'size_select'),
    'datVersion': {**dict.fromkeys(_VERSION, 'version.2'), **_BLANK},
    'engineVersion': dict.fromkeys(_VERSION, 'version.2'),
    'productVersion': {**dict.fromkeys(_VERSION, 'version.4'), **_BLANK},
    'productVersion2': {**{'version2' + op[7:]: 'version2.4' for op in _VERSION}, **_BLANK},
    'group': {'descendsFrom': 'text_group', 'childOf': 'text_group'},
    'multiselect_group': {'descendsFrom': 'text_multiselect_group',
                          'childOf': 'text_multiselect_group'},
    'applied_tags': {'hasTag': 'text_tags', 'hasTagExcluded': 'text_tags',
                     'doesNotHaveTag': 'text_tags', 'doesNotHaveAnyTag': 'empty',
                     'containsTag': 'text_text'},
    'threatcategory': {'threatcategory_belongs': 'threatcategory_dt',
                       'threatcategory_not_belongs': 'threatcategory_dt'},
}

# The display types this module converts, and their maximum text length.
DISPLAY_TYPES = ('blank', 'empty', 'text_text', 'text_lookup', 'string_enum', 'text_int',
                 'text_long', 'enum', 'text_float', 'text_double', 'boolean', 'boolean_list',
                 'boolean_success_list', 'isNotNull', 'duration', 'timestamp', 'timestamp_range',
                 'ipv4', 'ipv6', 'ipv4range', 'ipv6range', 'ipv4cidr', 'ipv6cidr', 'ipv4any',
                 'ipv6any', 'mac_any', 'megabytes', 'bytes', 'size_select', 'version.2',
                 'version.4', 'version2.4', 'text_group', 'text_multiselect_group', 'text_tags',
                 'threatcategory_dt')
MAX_LENGTHS = {'text_text': 100, 'text_lookup': 255}


def display_type(column_type, operator):
    """
    Returns the display type of an operator on a column type, or
    'text_text' (the server default) when the pair is unknown.

    >>> display_type('timestamp', 'olderThan'), display_type('megabytes', 'gt')
    ('duration', 'megabytes')
    >>> display_type('custom', 'eq')
    'text_text'
    """
    return OPERATOR_DISPLAY_TYPES.get(column_type, {}).get(operator, 'text_text')


# ------------------------------ Values ------------------------------
def ip_text(value, version):
    """
    Returns an address in the form the server writes it: an IPv4 address as
    given (also for an IPv6 column), an IPv6 address with 8 groups, upper
    case, no leading zero.

    >>> ip_text('fd00::5', 6), ip_text('10.0.0.5', 6)
    ('FD00:0:0:0:0:0:0:5', '10.0.0.5')
    >>> ip_text('fd00::5', 4)
    Traceback (most recent call last):
    ValueError: Invalid IPv4 address "fd00::5".
    """
    try:
        address = ipaddress.ip_address(str(value).strip())
    except ValueError:
        address = None
    if address is None or (version == 4 and address.version != 4):
        raise ValueError('Invalid IPv{} address "{}".'.format(version, value))
    if address.version == 4:
        return str(address)
    return ':'.join('{:X}'.format(int(part, 16)) for part in address.exploded.split(':'))


_VERSION_PART = re.compile(r'\d{1,10}')


def version_parts(value, count=4):
    """
    Returns the numbers of a version of 1 to count parts (1 to 10 digits,
    at most 2147483647 each), as the console checks it.

    >>> version_parts('5.8.6.185')
    [5, 8, 6, 185]
    >>> version_parts('5.x')
    Traceback (most recent call last):
    ValueError: Invalid version "5.x" (1 to 4 numbers separated by dots).
    """
    parts = str(value).strip().split('.')
    if not 1 <= len(parts) <= count or not all(_VERSION_PART.fullmatch(part) for part in parts) \
            or any(int(part) > 2147483647 for part in parts):
        raise ValueError('Invalid version "{}" (1 to {} numbers separated by dots).'
                         .format(value, count))
    return [int(part) for part in parts]


def version2_number(value):
    """
    Returns the number ePO stores for a "Product Version (Fast)" property:
    major, then minor on 3 digits, revision on 6 digits, build on 6 digits.

    >>> version2_number('10.7.20.14066'), version2_number('5.8')
    ('10007000020014066', '5008000000000000')
    """
    parts = (version_parts(value) + [0, 0, 0])[:4]
    if parts[1] > 999 or parts[2] > 999999 or parts[3] > 999999:
        raise ValueError('Version "{}" too large for a "Product Version (Fast)" property '
                         '(minor 999, revision and build 999999).'.format(value))
    return str(parts[0] * 10 ** 15 + parts[1] * 10 ** 12 + parts[2] * 10 ** 6 + parts[3])


def version2_text(number):
    """
    Returns the version of a "Product Version (Fast)" number.

    >>> version2_text('10007000020014066')
    '10.7.20.14066'
    """
    number = int(number)
    return '{}.{}.{}.{}'.format(number // 10 ** 15, number // 10 ** 12 % 1000,
                                number // 10 ** 6 % 1000000, number % 1000000)


def _date_value(text, tz):
    """
    Returns the milliseconds of a console date "year:month:day:hour:minute"
    (the month from 0, as Java counts it) in the time zone tz.

    >>> _date_value('2009:5:27:11:53', datetime.timezone.utc)
    1246103580000
    >>> _date_value('2009-06-27', datetime.timezone.utc)
    Traceback (most recent call last):
    ValueError: Invalid console date "2009-06-27" (year:month from 0:day:hour:minute).
    """
    parts = str(text).strip().split(':')
    if len(parts) != 5 or not all(re.fullmatch(r'\d{1,4}', part) for part in parts):
        raise ValueError('Invalid console date "{}" (year:month from 0:day:hour:minute).'
                         .format(text))
    year, month, day, hour, minute = (int(part) for part in parts)
    date = datetime.datetime(year, month + 1, day, hour, minute, tzinfo=tz)
    return int(date.timestamp() * 1000)


def _date_text(milliseconds, tz):
    """
    Returns milliseconds since 1970 as a console date
    "year:month:day:hour:minute" (the month from 0) in the time zone tz.

    >>> _date_text(1246103580000, datetime.timezone.utc)
    '2009:5:27:11:53'
    """
    date = datetime.datetime.fromtimestamp(int(milliseconds) / 1000, tz)
    return '{}:{}:{}:{}:{}'.format(date.year, date.month - 1, date.day, date.hour, date.minute)


def _unit_value(text, units, label):
    """
    Returns the base units of "<number>-<unit>" (a duration or a size).

    >>> _unit_value('3-week', DURATION_UNITS, 'duration')
    1814400000
    >>> _unit_value('3 weeks', DURATION_UNITS, 'duration')    # doctest: +ELLIPSIS
    Traceback (most recent call last):
    ValueError: Invalid duration "3 weeks" (<number>-<unit>, unit in year, quarter, ...).
    """
    count, _, unit = str(text).strip().partition('-')
    if not re.fullmatch(r'\d+', count) or unit not in units:
        raise ValueError('Invalid {} "{}" (<number>-<unit>, unit in {}).'
                         .format(label, text, ', '.join(units)))
    return int(count) * units[unit]


def _unit_text(number, units, largest_first=True):
    """
    Returns a duration or a size as "<number>-<unit>" with the unit the
    server chooses: the first unit that divides it exactly (durations, from
    the year), the largest one for the sizes.

    >>> _unit_text(7776000000, DURATION_UNITS), _unit_text(10240, SIZE_UNITS['megabytes'], False)
    ('3-month', '10-giga')
    """
    items = list(units.items()) if largest_first else list(reversed(list(units.items())))
    for unit, length in items:
        if number % length == 0:
            return '{}-{}'.format(number // length, unit)
    unit, length = items[-1]
    return '{}-{}'.format(number // length, unit)


def _int_text(text, label):
    """
    Returns the SQUID text of an integer value.

    >>> _int_text(' 42 ', 'text_int')
    '42'
    >>> _int_text('4x', 'text_int')
    Traceback (most recent call last):
    ValueError: text_int: "4x" is not an integer.
    """
    text = str(text).strip()
    if not re.fullmatch(r'-?\d+', text):
        raise ValueError('{}: "{}" is not an integer.'.format(label, text))
    return str(int(text))


def _ip_item(text, version):
    """
    Returns the parsed SQUID item of an address, a range "a-b" or a subnet
    "a/n" of an address list.

    >>> _ip_item('10.0.0.0/8', 4)
    ['ipsubnet', ['ipv4', SquidString('10.0.0.0')], '8']
    """
    function = 'ipv{}'.format(version)
    if '-' in text:
        start, end = text.split('-', 1)
        return ['iprange', [function, SquidString(ip_text(start, version))],
                [function, SquidString(ip_text(end, version))]]
    if '/' in text:
        address, length = text.split('/', 1)
        return ['ipsubnet', [function, SquidString(ip_text(address, version))],
                _int_text(length, 'subnet')]
    return [function, SquidString(ip_text(text, version))]


def _ip_item_text(item):
    """
    Returns the text of a parsed SQUID address item.

    >>> _ip_item_text(['iprange', ['ipv4', '10.0.0.1'], ['ipv4', '10.0.0.9']])
    '10.0.0.1-10.0.0.9'
    """
    if item[0] == 'iprange':
        return '{}-{}'.format(_ip_item_text(item[1]), _ip_item_text(item[2]))
    if item[0] == 'ipsubnet':
        return '{}/{}'.format(_ip_item_text(item[1]), item[2])
    return str(item[1])


def value_to_squid(display, text, tz=datetime.timezone.utc):
    """
    Returns the SQUID items (parsed form, after the property) of the value
    text of a display type, as the server converts it (DisplayType
    .toSexpValues). Dates are read in the time zone tz: the server uses its
    own.

    >>> value_to_squid('megabytes', '10-giga'), value_to_squid('duration', '2-week')
    (['10240'], ['1209600000'])
    >>> value_to_squid('ipv4any', '10.0.0.1, 10.0.0.2-10.0.0.5')
    ... # doctest: +NORMALIZE_WHITESPACE
    [['ipv4', SquidString('10.0.0.1')],
     ['iprange', ['ipv4', SquidString('10.0.0.2')], ['ipv4', SquidString('10.0.0.5')]]]
    >>> value_to_squid('text_group', '6_/My Organization/Workstations')
    [SquidString('6')]
    >>> value_to_squid('text_text', 'x' * 101)
    Traceback (most recent call last):
    ValueError: text_text: the value is longer than 100 characters.
    """
    text = '' if text is None else str(text)
    if display in ('blank', 'empty'):
        return []
    if display in MAX_LENGTHS:
        if len(text) > MAX_LENGTHS[display]:
            raise ValueError('{}: the value is longer than {} characters.'
                             .format(display, MAX_LENGTHS[display]))
        return [SquidString(text)]
    if display in ('string_enum', 'text_tags', 'threatcategory_dt'):
        return [SquidString(text)]
    if display in ('text_group', 'text_multiselect_group'):
        # The browser sends the group id; the server writes "id_path" (one
        # group) or "id_type|:|id_type" (several) for the console, and a
        # group "id_path" in the SQUID fails (checked on ePO 5.10 U7).
        items = [item.split('_', 1)[0].strip() for item in text.split('|:|') if item.strip()]
        if not items or not all(re.fullmatch(r'\d+', item) for item in items) or \
                display == 'text_group' and len(items) > 1:
            raise ValueError('{}: "{}" is not a System Tree group id.'.format(display, text))
        return [SquidString(item) for item in items]
    if display in ('text_int', 'text_long', 'enum'):
        return [_int_text(text, display)]
    if display in ('text_float', 'text_double'):
        try:
            return [repr(float(text.strip()))]
        except ValueError:
            raise ValueError('{}: "{}" is not a number.'.format(display, text))
    if display in ('boolean', 'boolean_list', 'boolean_success_list', 'isNotNull'):
        return ['t' if text.strip() == '1' else 'f']
    if display == 'duration':
        return [str(_unit_value(text, DURATION_UNITS, 'duration'))]
    if display in SIZE_UNITS:
        return [str(_unit_value(text, SIZE_UNITS[display], 'size'))]
    if display == 'timestamp':
        return [str(_date_value(text, tz))]
    if display == 'timestamp_range':
        start, separator, end = text.partition('-')
        if not separator:
            raise ValueError('Invalid date range "{}" (start-end).'.format(text))
        return [['timestamp', str(_date_value(start, tz))], ['timestamp', str(_date_value(end, tz))]]
    if display in ('ipv4', 'ipv6'):
        return [_ip_item(text.strip(), int(display[-1]))]
    if display in ('ipv4range', 'ipv6range'):
        start, separator, end = text.partition('-')
        if not separator:
            raise ValueError('Invalid address range "{}" (start-end).'.format(text))
        return _ip_item(text.strip(), int(display[3]))[1:]
    if display in ('ipv4cidr', 'ipv6cidr'):
        if '/' not in text:
            raise ValueError('Invalid subnet "{}" (address/prefix length).'.format(text))
        return _ip_item(text.strip(), int(display[3]))[1:]
    if display in ('ipv4any', 'ipv6any'):
        items = [item for item in re.split(r'[,\s]+', text) if item]
        if not items:
            raise ValueError('{}: the address list is empty.'.format(display))
        return [_ip_item(item, int(display[3])) for item in items]
    if display == 'mac_any':
        items = [item for item in re.split(r'[,\s]+', text) if item]
        return [['mac_range', ['mac', SquidString(item.split('-', 1)[0])],
                 ['mac', SquidString(item.split('-', 1)[1])]] if '-' in item
                else ['mac', SquidString(item)] for item in items]
    if display in ('version.2', 'version.4'):
        version_parts(text, int(display[-1]))
        return [SquidString(text.strip())]
    if display == 'version2.4':
        return [SquidString(version2_number(text))]
    raise ValueError('Unknown display type "{}".'.format(display))


def value_from_squid(display, items, tz=datetime.timezone.utc):
    """
    Returns the value text of the SQUID items (parsed form, after the
    property) of a display type, as the server writes it for the console
    (DisplayType.toStringValue).

    >>> value_from_squid('megabytes', ['10240']), value_from_squid('duration', ['7776000000'])
    ('10-giga', '3-month')
    >>> value_from_squid('timestamp', ['1246103580000'])
    '2009:5:27:11:53'
    >>> value_from_squid('ipv4any', [['ipv4', '10.0.0.1'], ['ipsubnet', ['ipv4', '10.0.0.0'], '8']])
    '10.0.0.1\\n10.0.0.0/8\\n'
    """
    if display in ('blank', 'empty') or not items:
        return ''
    first = items[0]
    if display in ('text_int', 'text_long', 'enum', 'text_float', 'text_double', 'text_group',
                   'text_tags', 'threatcategory_dt', 'version.2', 'version.4') \
            or display in MAX_LENGTHS or display == 'string_enum':
        return str(first)
    if display in ('boolean', 'boolean_list', 'boolean_success_list', 'isNotNull'):
        return '1' if str(first).lower() in ('t', 'true', '1') else '0'
    if display == 'duration':
        return _unit_text(int(first), DURATION_UNITS)
    if display in SIZE_UNITS:
        return _unit_text(int(first), SIZE_UNITS[display], False)
    if display == 'timestamp':
        return _date_text(first, tz)
    if display == 'timestamp_range':
        return '{}-{}'.format(_date_text(items[0][1], tz), _date_text(items[1][1], tz))
    if display in ('ipv4', 'ipv6'):
        return _ip_item_text(first)
    if display in ('ipv4range', 'ipv6range'):
        return '{}-{}'.format(_ip_item_text(items[0]), _ip_item_text(items[1]))
    if display in ('ipv4cidr', 'ipv6cidr'):
        return '{}/{}'.format(_ip_item_text(items[0]), items[1])
    if display in ('ipv4any', 'ipv6any'):
        return ''.join(_ip_item_text(item) + '\n' for item in items)
    if display == 'mac_any':
        return ''.join(('{}-{}'.format(item[1][1], item[2][1]) if item[0] == 'mac_range'
                        else str(item[1])) + '\n' for item in items)
    if display == 'version2.4':
        return version2_text(first)
    if display == 'text_multiselect_group':
        return '|:|'.join(str(item) for item in items)
    raise ValueError('Unknown display type "{}".'.format(display))


# ------------------------------ Structure ------------------------------
def criteria_groups(text):
    """
    Returns the groups of a SQUID criteria the console builder can show:
    [(grouping, [condition, ...])], each condition parsed by squid_parse()
    ([operator, property, values...]), the conditions of a group on the
    same property; [] for an empty criteria.

    :raise: ValueError: Not "( where ... )", or a criteria the console
                        builder would show differently (an "or" between
                        different properties, a "not", a deeper nesting).

    >>> criteria_groups('( where ( and ( or ( eq A.B 1 ) ( eq A.B 2 ) ) ( eq A.C "x" ) ) )')
    [('or', [['eq', 'A.B', '1'], ['eq', 'A.B', '2']]), ('and', [['eq', 'A.C', SquidString('x')]])]
    >>> criteria_groups('( where ( or ( eq A.B 1 ) ( eq A.C 2 ) ) )')
    Traceback (most recent call last):
    ValueError: Criteria not supported by the console builder: ( where ( or ( eq A.B 1 ) ( eq A.C 2 ) ) )
    """
    if isinstance(text, str) and not text.strip():
        return []
    tree = squid_parse(text) if isinstance(text, str) else text
    if not (isinstance(tree, list) and tree and tree[0] == 'where' and len(tree) <= 2):
        raise ValueError('A criteria must be "( where ... )": {}'.format(text))
    unsupported = ValueError('Criteria not supported by the console builder: {}'.format(text))
    # The console flattens the tree: each condition with the logical
    # operator of its parent and the parent it comes from.
    flat = []
    node = tree[1] if len(tree) == 2 else None
    for origin, (parent, child) in enumerate(_children(node)):
        if not _is_logic(child):
            flat.append((parent, 'top' if parent == 'or' else None, child))
            continue
        if child[0] == 'not' or parent == 'or' or any(_is_logic(item) for item in child[1:]) \
                or child[0] == 'or' and len({_key(item) for item in child[1:]}) != 1:
            raise unsupported
        flat += [(child[0], origin if child[0] == 'or' else None, item) for item in child[1:]]
    # The server joins the consecutive conditions on the same property: the
    # criteria is kept only when each group is one "or" of the tree or
    # conditions joined with "and".
    groups = []
    for parent, origin, condition in flat:
        if groups and _key(groups[-1][2][-1]) == _key(condition):
            groups[-1][1].add(origin if parent == 'or' else 'and')
            groups[-1][2].append(condition)
        else:
            groups.append((parent, {origin if parent == 'or' else 'and'}, [condition]))
    if any(len(origins) > 1 for _, origins, _ in groups):
        raise unsupported
    if node is not None and node[0] == 'or' and len(groups) > 1:
        raise unsupported
    return [('or' if parent == 'or' else 'and', conditions) for parent, _, conditions in groups]


def _children(node):
    """
    Returns the items under "where" with the logical operator of their
    parent: [(parent, item)], the parent None for a condition alone.

    >>> _children(['and', ['eq', 'A.B', '1'], ['or', ['eq', 'A.C', '2']]])
    [('and', ['eq', 'A.B', '1']), ('and', ['or', ['eq', 'A.C', '2']])]
    >>> _children(['eq', 'A.B', '1'])
    [(None, ['eq', 'A.B', '1'])]
    """
    if node is None:
        return []
    if _is_logic(node) and node[0] != 'not':
        return [(node[0], child) for child in node[1:]]
    return [(None, node)]


def _is_logic(item):
    """
    Tells whether a parsed SQUID item is a logical operator (and, or, not).

    >>> _is_logic(['or', ['eq', 'A.B', '1']]), _is_logic(['eq', 'A.B', '1'])
    (True, False)
    """
    return isinstance(item, list) and bool(item) and item[0] in ('and', 'or', 'not')


def _key(condition):
    """
    Returns the property of a parsed condition (its second item), or None.

    >>> _key(['eq', 'A.B', '1']), _key(['or'])
    ('A.B', None)
    """
    return condition[1] if isinstance(condition, list) and len(condition) > 1 \
        and not _is_logic(condition) else None


def criteria_tree(groups):
    """
    Returns the SQUID tree (squid_parse() form) of groups
    [(grouping, [condition, ...])], as the server builds it from the XML:
    a group of one condition is the condition, the groups are joined with
    "and", one group alone is the whole criteria; [] gives ['where'].

    >>> criteria_tree([('or', [['eq', 'A.B', '1'], ['eq', 'A.B', '2']])])
    ['where', ['or', ['eq', 'A.B', '1'], ['eq', 'A.B', '2']]]
    >>> criteria_tree([('and', [['eq', 'A.B', '1']]), ('and', [['eq', 'A.C', '2']])])
    ['where', ['and', ['eq', 'A.B', '1'], ['eq', 'A.C', '2']]]
    """
    parts = [conditions[0] if len(conditions) == 1 else [grouping] + list(conditions)
             for grouping, conditions in groups if conditions]
    if not parts:
        return ['where']
    return ['where', parts[0] if len(parts) == 1 else ['and'] + parts]


# ------------------------------ Criteria ------------------------------
class CriteriaCondition():
    """
    A condition of the criteria builder: a property ("Table.Column"), an
    operator and its SQUID values (squid_parse() form).

    >>> CriteriaCondition('EPOComputerProperties.OSPlatform', 'eq', [SquidString('Server')])
    <CriteriaCondition ( eq EPOComputerProperties.OSPlatform "Server" )>
    """

    def __init__(self, key, operator, values=()):
        """
        :param: key: The property, e.g. 'EPOComputerProperties.OSPlatform'.
        :param: operator: The SQUID operator, e.g. 'eq'.
        :param: values: The SQUID values after the property (parsed form:
                        SquidString for a quoted text, a list for a
                        function such as ['ipv4', SquidString('10.0.0.1')]).
        """
        self.key = key
        self.operator = operator
        self.values = list(values)

    def __repr__(self):
        """
        Shows the SQUID text.
        """
        return '<CriteriaCondition {}>'.format(self.squid())

    def __eq__(self, other):
        """
        Two conditions are equal when they give the same SQUID text.
        """
        return isinstance(other, CriteriaCondition) and self.squid() == other.squid()

    def tree(self):
        """
        Returns the condition in the squid_parse() form.

        >>> CriteriaCondition('A.B', 'isBlank').tree()
        ['isBlank', 'A.B']
        """
        return [self.operator, self.key] + self.values

    def squid(self):
        """
        Returns the condition as the console writes it (console_sexp()).

        >>> CriteriaCondition('A.B', 'gt', ['10240']).squid()
        '( gt A.B 10240  )'
        """
        return console_sexp(self.tree())

    def value_text(self, display, tz=datetime.timezone.utc):
        """
        Returns the value as the text of the display type (the <value> of
        the XML).

        >>> CriteriaCondition('A.B', 'gt', ['10240']).value_text('megabytes')
        '10-giga'
        """
        return value_from_squid(display, self.values, tz)

    @classmethod
    def from_tree(cls, tree):
        """
        Returns the condition of a parsed SQUID condition.

        >>> CriteriaCondition.from_tree(['eq', 'A.B', '1']).values
        ['1']
        """
        return cls(tree[1], tree[0], tree[2:])

    @classmethod
    def from_text(cls, key, operator, text, display, tz=datetime.timezone.utc):
        """
        Returns the condition of a value given as the text of its display
        type (the <value> of the XML).

        >>> CriteriaCondition.from_text('A.B', 'olderThan', '2-week', 'duration')
        <CriteriaCondition ( olderThan A.B 1209600000  )>
        """
        return cls(key, operator, value_to_squid(display, text, tz))


class Criteria():
    """
    The criteria of the console builder: groups of conditions, each group
    on one property with its grouping ("and" or "or"), the groups joined
    with "and".

    >>> criteria = Criteria()
    >>> criteria.add('A.B', 'eq', ['1']).add('A.B', 'eq', ['2'], grouping='or').add('A.C', 'isBlank')
    <Criteria ( where ( and ( or ( eq A.B 1  ) ( eq A.B 2  ) ) ( isBlank A.C ) ) )>
    """

    def __init__(self, groups=None):
        """
        :param: groups: [(grouping, [CriteriaCondition, ...])], the
                        conditions of a group on one property.
        """
        self.groups = [(grouping, list(conditions)) for grouping, conditions in groups or []]

    def __repr__(self):
        """
        Shows the SQUID text.
        """
        return '<Criteria {}>'.format(self.to_squid())

    def __len__(self):
        """
        Returns the number of conditions.
        """
        return sum(len(conditions) for _, conditions in self.groups)

    def __iter__(self):
        """
        Iterates over the conditions, in order.
        """
        return (condition for _, conditions in self.groups for condition in conditions)

    def __eq__(self, other):
        """
        Two criteria are equal when they give the same SQUID text.
        """
        return isinstance(other, Criteria) and self.to_squid() == other.to_squid()

    def add(self, key, operator, values=(), grouping=None):
        """
        Adds a condition and returns the criteria (calls can be chained).
        A condition on the property of the last group joins it, with the
        grouping given (default: the one of the group); on another property
        it starts a new group.

        :raise: ValueError: grouping not "and" or "or".
        """
        if grouping not in (None, 'and', 'or'):
            raise ValueError('Grouping must be "and" or "or".')
        condition = key if isinstance(key, CriteriaCondition) else \
            CriteriaCondition(key, operator, values)
        if self.groups and self.groups[-1][1][-1].key == condition.key:
            current, conditions = self.groups[-1]
            self.groups[-1] = (grouping or current, conditions + [condition])
        else:
            self.groups.append((grouping or 'and', [condition]))
        return self

    def tree(self):
        """
        Returns the criteria in the squid_parse() form.
        """
        return criteria_tree([(grouping, [condition.tree() for condition in conditions])
                              for grouping, conditions in self.groups])

    def to_squid(self):
        """
        Returns the criteria as the console writes it ("( where ... )"), ''
        for an empty criteria.
        """
        return console_sexp(self.tree()) if self.groups else ''

    @classmethod
    def from_squid(cls, text):
        """
        Returns the criteria of a SQUID expression (see criteria_groups()).

        :raise: ValueError: A criteria the console builder can't show.

        >>> len(Criteria.from_squid('( where ( and ( eq A.B 1 ) ( eq A.C 2 ) ) )'))
        2
        """
        return cls([(grouping, [CriteriaCondition.from_tree(item) for item in conditions])
                    for grouping, conditions in criteria_groups(text)])

    def to_xml(self, column_types=None, tz=datetime.timezone.utc):
        """
        Returns the XML of the criteria builder, as the server writes it for
        the console (convertSexpToClientXml): each condition with the
        grouping of its group ('' for a criteria of one condition), the
        value as the text of its display type.

        :param: column_types: {property: SQUID column type} (e.g.
                              'megabytes', see OPERATOR_DISPLAY_TYPES), or a
                              function (property, operator) -> display
                              type; a property not given is text
                              ('text_text', the server default).
        :param: tz: The time zone of the server, for the dates.

        >>> print(Criteria.from_squid('( where ( isBlank A.B ) )').to_xml())
        <conditions><condition grouping=""><prop-key>A.B</prop-key><op-key>isBlank</op-key><value></value></condition></conditions>
        """
        resolve = _resolver(column_types)
        single = len(self.groups) == 1 and len(self.groups[0][1]) == 1
        parts = ['<conditions>']
        for grouping, conditions in self.groups:
            for condition in conditions:
                parts.append('<condition grouping="{}"><prop-key>{}</prop-key><op-key>{}</op-key>'
                             '<value>{}</value></condition>'.format(
                                 '' if single else grouping, _xml_text(condition.key),
                                 _xml_text(condition.operator),
                                 _xml_text(condition.value_text(
                                     resolve(condition.key, condition.operator), tz))))
        parts.append('</conditions>')
        return ''.join(parts)

    @classmethod
    def from_xml(cls, xml, column_types=None, tz=datetime.timezone.utc):
        """
        Returns the criteria of an XML of the criteria builder, as the server
        reads it (convertXmltoSexp): a group starts with the grouping of its
        first condition ("and", any other text "or") and goes on while the
        next condition has the same property; a property of 3 parts loses
        the first one.

        :param: column_types, tz: See to_xml().

        >>> xml = ('<conditions><condition grouping="or"><prop-key>A.B</prop-key><op-key>eq'
        ...        '</op-key><value>1</value></condition><condition grouping="or"><prop-key>'
        ...        'A.B</prop-key><op-key>eq</op-key><value>2</value></condition></conditions>')
        >>> Criteria.from_xml(xml, {'A.B': 'int'})
        <Criteria ( where ( or ( eq A.B 1  ) ( eq A.B 2  ) ) )>
        """
        resolve = _resolver(column_types)
        root = et.fromstring(xml.encode('utf-8') if isinstance(xml, str) else xml)
        elements = [root] if root.tag == 'condition' else list(root.iter('condition'))
        groups = []
        previous = None
        for element in elements:
            key = (element.findtext('prop-key') or '').strip()
            if len(key.split('.')) == 3:
                key = key.split('.', 1)[1]
            operator = (element.findtext('op-key') or '').strip()
            condition = CriteriaCondition.from_text(
                key, operator, (element.findtext('value') or '').strip(),
                resolve(key, operator), tz)
            if previous is not None and previous == key:
                groups[-1][1].append(condition)
            else:
                groups.append(('and' if element.get('grouping') == 'and' else 'or', [condition]))
            previous = key
        return cls(groups)


def _resolver(column_types):
    """
    Returns a function (property, operator) -> display type from a dict of
    column types, a function, or None (all text).

    >>> _resolver({'A.B': 'megabytes'})('A.B', 'gt'), _resolver(None)('A.B', 'gt')
    ('megabytes', 'text_text')
    """
    if callable(column_types):
        return column_types
    types = column_types or {}
    return lambda key, operator: display_type(types.get(key, 'string'), operator) \
        if key in types else ('blank' if operator in ('isBlank', 'not_isBlank', 'beforeNow')
                              else 'text_text')


def _xml_text(text):
    """
    Returns a text escaped for the XML (StringEscapeUtils.escapeXml11: & < >
    " and ').

    >>> _xml_text('a<b & "c"')
    'a&lt;b &amp; &quot;c&quot;'
    """
    return (str(text).replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')
            .replace('"', '&quot;').replace("'", '&apos;'))
