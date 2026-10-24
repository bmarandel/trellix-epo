"""
Criteria of the console criteria builder (trellix_epo.criteria), without a
server.

The rules come from CriteriaBuilderUtil of ePO 5.10 Update 7; the value
texts are checked against the Trellix unit tests of the mfstests extension
(query.display.*Test: the same inputs and outputs); the tag criteria are the
ones made in the console of the lab (tags_export.xml), the query conditions
the default ones of the query fixtures.
"""

import datetime
import doctest
import re
from pathlib import Path

import pytest

from trellix_epo import criteria as module
from trellix_epo import tagcatalog as cat
from trellix_epo import QueryDefinitionList, TagCriteria, TagList
from trellix_epo.criteria import (Criteria, CriteriaCondition, criteria_groups, display_type,
                                  value_from_squid, value_to_squid)
from trellix_epo.querydefinitions import first_expression
from trellix_epo.squid import SquidString, squid_format, squid_parse
from trellix_epo.tags import RawCriteria

FIXTURES = Path(__file__).parent / 'fixtures'
UTC = datetime.timezone.utc


def compact(text):
    """
    Returns a SQUID text in the compact form (spaces of the console removed).
    """
    return squid_format(squid_parse(text))


def test_docstring_examples():
    result = doctest.testmod(module)
    assert result.attempted >= 45 and result.failed == 0


def test_display_types_of_the_operators():
    assert display_type('timestamp', 'between') == 'timestamp_range'
    assert display_type('ipv6', 'in_ipv6_subnet') == 'ipv6cidr'
    assert display_type('ipv4', 'match_any') == 'ipv4any'
    assert display_type('productVersion2', 'version2_ge') == 'version2.4'
    assert display_type('applied_tags', 'hasTag') == 'text_tags'
    assert display_type('string', 'isBlank') == 'blank'
    assert display_type('unknown', 'eq') == 'text_text'
    for operators in module.OPERATOR_DISPLAY_TYPES.values():
        assert set(operators.values()) <= set(module.DISPLAY_TYPES)


# ------------------------------ Trellix test vectors ------------------------------
@pytest.mark.parametrize('text, milliseconds', [
    ('3-hour', 10800000), ('3-day', 259200000), ('3-week', 1814400000),
    ('3-month', 7776000000), ('3-quarter', 23587200000), ('3-year', 94608000000)])
def test_duration(text, milliseconds):
    # DurationDisplayTypeTest: each unit, read back with the same unit.
    assert value_to_squid('duration', text) == [str(milliseconds)]
    assert value_from_squid('duration', [str(milliseconds)]) == text


def test_duration_preferred_unit():
    # The first unit that divides exactly, from the year.
    assert value_from_squid('duration', [str(14 * 86400000)]) == '2-week'
    assert value_from_squid('duration', [str(91 * 86400000)]) == '1-quarter'
    assert value_from_squid('duration', ['90000']) == '90-second'
    with pytest.raises(ValueError):
        value_to_squid('duration', '3 weeks')


def test_timestamp():
    # TimestampDTTest: "2009:5:27:11:53" is 27 June 2009 11:53 (month from 0).
    milliseconds = value_to_squid('timestamp', '2009:5:27:11:53', UTC)[0]
    date = datetime.datetime.fromtimestamp(int(milliseconds) / 1000, UTC)
    assert (date.year, date.month, date.day, date.hour, date.minute) == (2009, 6, 27, 11, 53)
    assert value_from_squid('timestamp', [milliseconds], UTC) == '2009:5:27:11:53'
    # The server reads the date in its own time zone.
    paris = datetime.timezone(datetime.timedelta(hours=2))
    assert int(value_to_squid('timestamp', '2009:5:27:11:53', paris)[0]) == \
        int(milliseconds) - 2 * 3600000
    with pytest.raises(ValueError):
        value_to_squid('timestamp', '1')


def test_timestamp_range():
    # TimestampRangeDisplayTypeTest.
    items = value_to_squid('timestamp_range', '2009:5:27:11:53-2010:3:5:8:7', UTC)
    assert [item[0] for item in items] == ['timestamp', 'timestamp']
    assert value_from_squid('timestamp_range', items, UTC) == '2009:5:27:11:53-2010:3:5:8:7'


@pytest.mark.parametrize('text, expected', [('1', 't'), ('  1  ', 't'), ('0', 'f'),
                                            ('  0  ', 'f'), ('', 'f'), ('   ', 'f'), ('a', 'f')])
def test_boolean(text, expected):
    # BooleanDTTest, BooleanListDTTest: "1" is true, anything else false.
    assert value_to_squid('boolean_list', text) == [expected]
    assert value_from_squid('boolean_list', [expected]) == ('1' if expected == 't' else '0')


def test_ip_lists():
    # IPAnyDisplayTypeTest: separated by spaces or commas, read back one
    # item per line, each line ended by a new line.
    items = value_to_squid('ipv4any', '255.255.255.255 192.168.0.1')
    assert len(items) == 2
    assert value_from_squid('ipv4any', items) == '255.255.255.255\n192.168.0.1\n'
    items = value_to_squid('ipv4any', '192.168.0.1-255.255.255.255')
    assert items[0][0] == 'iprange'
    assert value_from_squid('ipv4any', items) == '192.168.0.1-255.255.255.255\n'
    items = value_to_squid('ipv4any', '255.255.255.254/31')
    assert items == [['ipsubnet', ['ipv4', SquidString('255.255.255.254')], '31']]
    assert value_from_squid('ipv4any', items) == '255.255.255.254/31\n'


def test_ipv6():
    # IPv6CidrDisplayTypeTest, IPv6RangeDisplayTypeTest: the server form has
    # no leading zero.
    items = value_to_squid('ipv6cidr', '1080:0:0:0:8:800:200C:417A/16')
    assert items == [['ipv6', SquidString('1080:0:0:0:8:800:200C:417A')], '16']
    assert value_from_squid('ipv6cidr', items) == '1080:0:0:0:8:800:200C:417A/16'
    items = value_to_squid('ipv6range', '0123:4567:89AB:CDEF:0123:4567:89AB:CDEF-'
                                        '89AB:CDEF:0123:4567:89AB:CDEF:0123:4567')
    assert value_from_squid('ipv6range', items) == \
        '123:4567:89AB:CDEF:123:4567:89AB:CDEF-89AB:CDEF:123:4567:89AB:CDEF:123:4567'
    with pytest.raises(ValueError):
        value_to_squid('ipv4', 'fd00::5')


def test_mac():
    # MacDisplayTypeTest: a list, a range with "-".
    items = value_to_squid('mac_any', 'aa:bb:cc:dd:ee:ff, aa:bb:cc:dd:ef:ff')
    assert [item[0] for item in items] == ['mac', 'mac']
    assert value_from_squid('mac_any', items) == 'aa:bb:cc:dd:ee:ff\naa:bb:cc:dd:ef:ff\n'
    items = value_to_squid('mac_any', 'aa:bb:cc:dd:ee:ff-aa:bb:cc:dd:ef:ff')
    assert items[0][0] == 'mac_range'
    assert value_from_squid('mac_any', items) == 'aa:bb:cc:dd:ee:ff-aa:bb:cc:dd:ef:ff\n'


def test_sizes():
    assert value_to_squid('megabytes', '10-giga') == ['10240']
    assert value_from_squid('megabytes', ['10240']) == '10-giga'
    assert value_from_squid('megabytes', ['1500']) == '1500-mega'
    assert value_to_squid('bytes', '2-kilo') == ['2048']
    assert value_from_squid('bytes', [str(3 * 1024 ** 3)]) == '3-giga'
    assert value_to_squid('size_select', '1-gb') == [str(1024 ** 3)]
    with pytest.raises(ValueError):
        value_to_squid('megabytes', '10 GB')


def test_texts_and_numbers():
    assert value_to_squid('text_text', 'x' * 100) == [SquidString('x' * 100)]
    with pytest.raises(ValueError):
        value_to_squid('text_text', 'x' * 101)
    assert value_to_squid('text_lookup', 'x' * 255) == [SquidString('x' * 255)]
    with pytest.raises(ValueError):
        value_to_squid('text_lookup', 'x' * 256)
    assert value_to_squid('text_int', ' 42 ') == ['42']
    with pytest.raises(ValueError):
        value_to_squid('enum', 'Yes')
    assert value_to_squid('blank', 'ignored') == []
    assert value_from_squid('blank', []) == ''


def test_versions():
    assert value_to_squid('version.4', '5.8.7.232') == [SquidString('5.8.7.232')]
    with pytest.raises(ValueError):
        value_to_squid('version.2', '5.8.7')
    assert value_to_squid('version2.4', '10.7.20.14066') == [SquidString('10007000020014066')]
    assert value_from_squid('version2.4', [SquidString('10007000020014066')]) == '10.7.20.14066'


# ------------------------------ Structure ------------------------------
def test_groups_of_the_console():
    assert criteria_groups('') == [] and criteria_groups('( where )') == []
    groups = criteria_groups('( where ( and ( or ( eq A.B 1 ) ( eq A.B 2 ) ) ( eq A.C 3 ) '
                             '( eq A.D 4 ) ( eq A.D 5 ) ) )')
    assert [(grouping, len(items)) for grouping, items in groups] == \
        [('or', 2), ('and', 1), ('and', 2)]
    # One "or" on one property, alone.
    assert criteria_groups('( where ( or ( eq A.B 1 ) ( eq A.B 2 ) ) )')[0][0] == 'or'


@pytest.mark.parametrize('text', [
    '( where ( or ( eq A.B 1 ) ( eq A.C 2 ) ) )',                               # or, 2 properties
    '( where ( not ( eq A.B 1 ) ) )',                                           # not
    '( where ( and ( or ( eq A.B 1 ) ( and ( eq A.B 2 ) ( eq A.B 3 ) ) ) ) )',  # nested
    '( where ( and ( or ( eq A.B 1 ) ( eq A.C 2 ) ) ( eq A.D 3 ) ) )',          # or, 2 properties
    # The server would join these groups on one property in one "or".
    '( where ( and ( or ( eq A.B 1 ) ( eq A.B 2 ) ) ( or ( eq A.B 3 ) ( eq A.B 4 ) ) ) )',
    '( where ( and ( or ( eq A.B 1 ) ( eq A.B 2 ) ) ( eq A.B 3 ) ) )',
    '( where ( or ( eq A.B 1 ) ( and ( eq A.C 2 ) ) ) )',
])
def test_not_shown_by_the_console(text):
    with pytest.raises(ValueError, match='not supported by the console builder'):
        criteria_groups(text)


def test_not_a_criteria():
    with pytest.raises(ValueError, match='must be'):
        criteria_groups('( eq A.B 1 )')


def test_criteria_add():
    criteria = Criteria().add('A.B', 'eq', ['1']).add('A.B', 'eq', ['2'], grouping='or')
    criteria.add('A.C', 'gt', ['10240']).add('A.B', 'eq', ['3'])
    assert len(criteria) == 4 and [g for g, _ in criteria.groups] == ['or', 'and', 'and']
    assert compact(criteria.to_squid()) == \
        '(where (and (or (eq A.B 1) (eq A.B 2)) (gt A.C 10240) (eq A.B 3)))'
    assert Criteria().to_squid() == '' and list(Criteria()) == []
    with pytest.raises(ValueError):
        Criteria().add('A.B', 'eq', ['1'], grouping='xor')


# ------------------------------ XML ------------------------------
def condition(grouping, key, operator, value):
    """
    Returns a <condition> of the XML of the criteria builder.
    """
    return ('<condition grouping="{}"><prop-key>{}</prop-key><op-key>{}</op-key>'
            '<value>{}</value></condition>'.format(grouping, key, operator, value))


def test_xml_to_squid_as_the_server():
    types = {'A.B': 'int', 'A.C': 'megabytes', 'A.D': 'timestamp'}
    xml = '<conditions>{}{}{}{}</conditions>'.format(
        condition('or', 'A.B', 'eq', '1'), condition('or', 'A.B', 'eq', '2'),
        condition('and', 'A.C', 'gt', '10-giga'), condition('and', 'A.D', 'olderThan', '2-week'))
    assert compact(Criteria.from_xml(xml, types).to_squid()) == \
        '(where (and (or (eq A.B 1) (eq A.B 2)) (gt A.C 10240) (olderThan A.D 1209600000)))'
    # Any grouping other than "and" (even empty) is an "or".
    xml = '<conditions>{}{}</conditions>'.format(condition('', 'A.B', 'eq', '1'),
                                                 condition('', 'A.B', 'eq', '2'))
    assert compact(Criteria.from_xml(xml, types).to_squid()) == \
        '(where (or (eq A.B 1) (eq A.B 2)))'
    # The same property twice, not consecutive: two groups.
    xml = '<conditions>{}{}{}</conditions>'.format(
        condition('and', 'A.B', 'eq', '1'), condition('and', 'A.C', 'gt', '1-mega'),
        condition('and', 'A.B', 'eq', '2'))
    assert len(Criteria.from_xml(xml, types).groups) == 3


def test_xml_details():
    # A single <condition> root, a property of 3 parts (the first removed),
    # a text value (unknown property), escaped characters.
    xml = condition('', 'Schema.A.B', 'eq', 'a&amp;b')
    criteria = Criteria.from_xml(xml)
    assert compact(criteria.to_squid()) == '(where (eq A.B "a&b"))'
    assert criteria.to_xml() == '<conditions>{}</conditions>'.format(
        condition('', 'A.B', 'eq', 'a&amp;b'))
    # A function of the display type.
    types = lambda key, operator: 'ipv4any'
    criteria = Criteria.from_xml(condition('', 'A.IP', 'match_any', '10.0.0.1,10.0.0.0/8'), types)
    assert compact(criteria.to_squid()) == \
        '(where (match_any A.IP (ipv4 "10.0.0.1") (ipsubnet (ipv4 "10.0.0.0") 8)))'
    assert '<value>10.0.0.1\n10.0.0.0/8\n</value>' in criteria.to_xml(types)


def test_condition():
    item = CriteriaCondition.from_text('A.B', 'between', '2009:5:27:11:53-2010:3:5:8:7',
                                       'timestamp_range')
    assert item.operator == 'between' and len(item.values) == 2
    assert item.value_text('timestamp_range') == '2009:5:27:11:53-2010:3:5:8:7'
    assert item == CriteriaCondition.from_tree(item.tree())


# ------------------------------ Lab data ------------------------------
def lab_tag_criteria():
    """
    Returns the criteria of the tags of the lab export (not the raw ones).
    """
    tags = TagList((FIXTURES / 'tags_export.xml').read_bytes())
    return [tag.criteria for tag in tags
            if tag.criteria is not None and not isinstance(tag.criteria, RawCriteria)]


def test_lab_tags_through_the_xml():
    # Each criteria made in the console goes to the XML and back unchanged
    # (values as the display types of the property kinds).
    criteria_list = lab_tag_criteria()
    assert len(criteria_list) >= 10
    for tag_criteria in criteria_list:
        xml = tag_criteria.to_xml()
        types = {c.prop.key: cat.COLUMN_TYPES[c.prop.kind] for c in tag_criteria}
        back = Criteria.from_xml(xml, types)
        assert compact(back.to_squid()) == compact(tag_criteria.to_squid()), xml
        assert TagCriteria.from_squid(back.to_squid()) == tag_criteria


def test_default_query_conditions():
    # The conditions of the default queries all fit the console builder
    # (the first expression of the unbalanced TIE conditions).
    count = 0
    for name in ('queries_agent_management.xml', 'queries_special.xml',
                 'queries_console_l2.xml'):
        for query in QueryDefinitionList((FIXTURES / name).read_bytes()):
            if query.condition and query.condition.strip():
                text = first_expression(query.condition)[0]
                criteria = Criteria.from_squid(text)
                assert compact(criteria.to_squid()) == compact(text) or \
                    re.search(r'\( and \( [^()]*\) \) \)$', text)
                count += 1
    assert count >= 10


def test_group_values():
    # The browser sends the group id; the server writes "id_path" for the
    # console and "id_path" fails in the SQUID (checked on the lab): the id.
    assert value_to_squid('text_group', '6') == [SquidString('6')]
    assert value_to_squid('text_group', '6_/My Organization/Workstations') == [SquidString('6')]
    assert value_to_squid('text_multiselect_group', '6_4|:|9_4') == [SquidString('6'),
                                                                   SquidString('9')]
    assert value_from_squid('text_multiselect_group', ['6', '9']) == '6|:|9'
    for text in ('Workstations', '6|:|9'):
        with pytest.raises(ValueError, match='not a System Tree group id'):
            value_to_squid('text_group', text)
    assert display_type('group', 'childOf') == 'text_group'
    assert display_type('multiselect_group', 'descendsFrom') == 'text_multiselect_group'


def test_dates_in_a_time_zone_with_daylight_saving():
    zoneinfo = pytest.importorskip('zoneinfo')
    paris = zoneinfo.ZoneInfo('Europe/Paris')
    # Winter (UTC+1) and summer (UTC+2) in the same time zone.
    assert value_to_squid('timestamp', '2026:0:1:0:0', paris) == ['1767222000000']
    assert value_to_squid('timestamp', '2026:6:1:0:0', paris) == ['1782856800000']
    assert value_from_squid('timestamp', ['1782856800000'], paris) == '2026:6:1:0:0'
