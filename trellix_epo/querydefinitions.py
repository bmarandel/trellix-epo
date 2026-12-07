# -*- coding: utf-8 -*-
################################################################################
# Copyright (c) 2026 Benjamin Marandel - All Rights Reserved.
################################################################################

"""
This module defines the saved query definitions of Queries & Reports as
objects, to read the file of the console export (Queries & Reports > select
queries > Actions > Export Definitions) or to write a file for its import
(Actions > Import Definitions). The ePO Web API has no command to export,
import or change a saved query: the file is imported by hand in the console.

>>> from trellix_epo.squid import older_than
>>> query = QueryDefinition('Inactive systems', 'EPOLeafNode',
...                         ['NodeName', 'EPOComputerProperties.IPV6', 'LastUpdate'],
...                         older_than('LastUpdate', days=30))
>>> query.condition
'( where ( olderThan EPOLeafNode.LastUpdate 2592000000  ) )'
>>> query.to_query().params()['where']
'(olderThan EPOLeafNode.LastUpdate 2592000000)'
>>> queries = QueryDefinitionList()
>>> queries.add(query)
>>> b'<target>EPOLeafNode</target>' in queries.get_xml_content()
True

A definition is a Java object serialized by the console (XStream): name,
description, target table and three URIs of "key=value" parameters
URL-encoded as java.net.URLEncoder does:
- table-uri (query:table): the columns of the table view
  (orion.table.columns, "Table.Column" joined with ":"), the sort
  (orion.table.order: az, za, asc or desc) and the sorted columns
  (orion.table.order.by);
- condition-uri (query:condition): the condition (orion.condition.sexp, a
  SQUID expression in "( where ... )" written with spaces, see
  squid.console_sexp()) and, for some default queries, a condition the
  console doesn't let change (orion.requied.sexp, misspelled by Trellix;
  three queries also have orion.required.sexp);
- summary-uri (query:summary): the display (orion.query.type: table.table
  or a chart), whether the rows are summarized (orion.sum.query), the
  grouping (orion.sum.group.by), the aggregation (orion.sum.aggregation:
  count, sum, avg, max, distinct, valueOf; orion.sum.aggregation.column),
  the sort and the limit of the groups (orion.sum.order, orion.sum.limit.
  count, orion.show.other), the time grouping of a date (orion.sum.time.
  cols, orion.sum.time.unit) and the labels of the chart (pie.slice.title,
  bool.green.criteria...). A summary of several groups writes one value
  per group, joined with ":" (orion.sum.order=desc:desc).

The order of the parameters differs from query to query (the default
queries were written by each product): a read definition keeps its
parameters, their order and their text, so a file is written back byte
for byte (checked on the 354 default queries of ePO 5.10 Update 7). The
group of a query and who can see it are not in the file: the console asks
for them at the import.
"""

import re
import urllib.parse
import xml.etree.ElementTree as et
from xml.sax.saxutils import escape

from .policies import Policy
from .squid import Expression, Query, column_name, console_sexp, squid_format, squid_parse

# Schemes of the three URIs.
TABLE_SCHEME = 'query:table'
CONDITION_SCHEME = 'query:condition'
SUMMARY_SCHEME = 'query:summary'

# Parameters of the table view.
COLUMNS = 'orion.table.columns'
ORDER = 'orion.table.order'
ORDER_BY = 'orion.table.order.by'

# Parameters of the condition: the condition of the query, and the
# condition the console doesn't let change (written "requied" by Trellix;
# three queries of ENS Firewall also write "required", with the same text).
CONDITION = 'orion.condition.sexp'
REQUIRED = ('orion.requied.sexp', 'orion.required.sexp')

# Parameters of the summary.
QUERY_TYPE = 'orion.query.type'
SUMMARIZED = 'orion.sum.query'
GROUP_BY = 'orion.sum.group.by'

# Sorts of the table view: ascending or descending (az / za for a text,
# asc / desc for a number or a date in the default queries).
ASCENDING = ('az', 'asc')
DESCENDING = ('za', 'desc')

# Displays of a query (orion.query.type) and their console label (Query
# Builder, Chart page), with the number of default queries of ePO 5.10
# Update 7 using them.
DISPLAYS = {
    'table.table': 'Table',                              # 22
    'pie.pie': 'Pie Chart',                              # 69
    'pie.bool': 'Boolean Pie Chart',                     # 21
    'bar.bar': 'Bar Chart',                              # 34
    'bar.groupedbar': 'Grouped Bar Chart',               # 15
    'bar.stackedbar': 'Stacked Bar Chart',               # 5
    'line.line': 'Single Line Chart',                    # 77
    'line.multiline': 'Multi-Line Chart',                # 5
    'summary.topn': 'Summary Table',                     # 70
    'summary.multigroup': 'Multi-group Summary Table',   # 36
}

# Separator of the columns and of the values of each group.
SEPARATOR = ':'


# ------------------------------ URI ------------------------------
def url_encode(text):
    """
    Returns a text URL-encoded as java.net.URLEncoder does (the console):
    letters, digits and ".-*_" kept, a space as "+", the rest as %XX of
    its UTF-8 bytes.

    >>> url_encode('( eq A.B "x~y" )'), url_encode('A.B:A.C')
    ('%28+eq+A.B+%22x%7Ey%22+%29', 'A.B%3AA.C')
    """
    return urllib.parse.quote_plus(text, safe='*').replace('~', '%7E')


class QueryURI():
    """
    A URI of a query definition: a scheme and its "key=value" parameters, in
    the order of the file.

    >>> uri = QueryURI.from_text('query:table?orion.table.columns=A.B%3AA.C&orion.table.order=az')
    >>> uri.get('orion.table.columns')
    'A.B:A.C'
    >>> uri.set('orion.table.order', 'za').to_text()
    'query:table?orion.table.columns=A.B%3AA.C&orion.table.order=za'
    """

    def __init__(self, scheme, params=None):
        """
        :param: scheme: query:table, query:condition or query:summary.
        :param: params: The (key, value) parameters, decoded, in order.
        """
        self.scheme = scheme
        self.params = list(params or [])

    def __repr__(self):
        """
        Shows the URI.
        """
        return '<QueryURI {}>'.format(self.to_text())

    def __eq__(self, other):
        """
        Two URIs are equal when they have the same scheme and parameters, in
        the same order.
        """
        return isinstance(other, QueryURI) and (self.scheme, self.params) == \
            (other.scheme, other.params)

    def __contains__(self, key):
        """
        Tells whether a parameter is set.
        """
        return any(name == key for name, _ in self.params)

    @classmethod
    def from_text(cls, text):
        """
        Returns the URI of a text of the file (the parameters decoded). A URI
        without parameters has no "?" (query:condition of a query without
        condition, in the default queries).

        >>> QueryURI.from_text('query:condition').params
        []
        >>> QueryURI.from_text('query:summary?show.percentage=&a=1').params
        [('show.percentage', ''), ('a', '1')]
        """
        scheme, _, text = text.partition('?')
        params = []
        for item in text.split('&') if text else []:
            key, _, value = item.partition('=')
            params.append((urllib.parse.unquote_plus(key), urllib.parse.unquote_plus(value)))
        return cls(scheme, params)

    def to_text(self):
        """
        Returns the URI as the file writes it.

        >>> QueryURI('query:condition', [('orion.condition.sexp', '( where )')]).to_text()
        'query:condition?orion.condition.sexp=%28+where+%29'
        """
        if not self.params:
            return self.scheme
        return self.scheme + '?' + '&'.join(url_encode(key) + '=' + url_encode(value)
                                            for key, value in self.params)

    def get(self, key, default=None):
        """
        Returns the value of a parameter (the first one), or the default.
        """
        for name, value in self.params:
            if name == key:
                return value
        return default

    def set(self, key, value):
        """
        Sets a parameter: its value is replaced in place, or the parameter
        is added at the end. Returns the URI.
        """
        for index, (name, _) in enumerate(self.params):
            if name == key:
                self.params[index] = (key, value)
                return self
        self.params.append((key, value))
        return self

    def remove(self, key):
        """
        Removes a parameter. Returns the URI.

        >>> QueryURI('s', [('a', '1'), ('b', '2')]).remove('a').params
        [('b', '2')]
        """
        self.params = [(name, value) for name, value in self.params if name != key]
        return self

    def values(self, key):
        """
        Returns the values of a parameter joined with ":" (columns, one value
        per group), [] when it is missing or empty.

        >>> QueryURI('s', [('orion.sum.order', 'desc:desc')]).values('orion.sum.order')
        ['desc', 'desc']
        """
        value = self.get(key, '')
        return value.split(SEPARATOR) if value else []


# ------------------------------ Conditions ------------------------------
def where_sexp(condition, target=None):
    """
    Returns a condition as the definition writes it: "( where ... )" with the
    spaces of the console, '' for no condition.

    :param: condition: A Condition, a Logic, an Expression, a SQUID text with
                       or without "where", or None.
    :param: target: The table of the query (for the columns without a table
                    name).

    >>> from .squid import eq
    >>> where_sexp(eq('ManagedState', 1), 'EPOLeafNode')
    '( where ( eq EPOLeafNode.ManagedState 1  ) )'
    >>> where_sexp('(where (eq A.B "x"))'), where_sexp(None)
    ('( where ( eq A.B "x" ) )', '')
    """
    if condition is None or condition == '':
        return ''
    text = condition if isinstance(condition, str) else condition.squid(target)
    tree = squid_parse(text)
    if not tree or tree[0] != 'where':
        tree = ['where', tree]
    return console_sexp(tree)


def first_expression(sexp):
    """
    Returns the first complete expression of a condition of a definition,
    and the text after it ('' when the condition is well formed). Five
    default TIE queries of ePO 5.10 Update 7 ("Unsigned Unknown Files"...)
    end with an unbalanced remainder after their "( where ... )":
    "gt fileJoined.ent_count 0  ) ) )". The server ignores it too (checked
    with TIE 5.0 on 2026-12-06: the saved queries count an unknown file
    with Enterprise Count 0, and their condition text has no "Enterprise
    Count").

    >>> first_expression('( where ( isBlank A.B ) ) gt A.C 0  ) ) )')
    ('( where ( isBlank A.B ) )', 'gt A.C 0  ) ) )')
    >>> first_expression('( where ( eq A.B "(" ) )')
    ('( where ( eq A.B "(" ) )', '')
    >>> first_expression('( where ( eq A.B 1')
    Traceback (most recent call last):
    ValueError: Unbalanced parentheses in the SQUID expression.
    """
    depth = 0
    # A token: a parenthesis, a quoted string (escapes kept), or a word.
    for match in re.finditer(r'\(|\)|"(?:\\.|[^"\\])*"|[^\s()"]+', sexp):
        if match.group() == '(':
            depth += 1
        elif match.group() == ')':
            depth -= 1
            if depth == 0:
                return sexp[:match.end()].strip(), sexp[match.end():].strip()
    raise ValueError('Unbalanced parentheses in the SQUID expression.')


def where_squid(sexp):
    """
    Returns the SQUID of core.executeQuery (where parameter) of a condition
    of a definition: compact, without "where" ('' for no condition; the
    conditions of a "where" with several items joined with and). A
    remainder after the first complete expression is left out (see
    first_expression()).

    >>> where_squid('( where ( and ( olderThan A.B 2592000000  ) ( eq A.C 1  ) ) )')
    '(and (olderThan A.B 2592000000) (eq A.C 1))'
    >>> where_squid(''), where_squid('( where )')
    ('', '')
    """
    if not sexp or not sexp.strip():
        return ''
    tree = squid_parse(first_expression(sexp)[0])
    items = tree[1:] if tree and tree[0] == 'where' else [tree]
    if not items:
        return ''
    return squid_format(items[0] if len(items) == 1 else ['and'] + items)


# ------------------------------ Query definition ------------------------------
class QueryDefinition():
    """
    A saved query of Queries & Reports, as the console exports it.

    >>> QueryDefinition('Systems', 'EPOLeafNode', ['NodeName'])
    <QueryDefinition 'Systems' EPOLeafNode Table>
    """

    def __init__(self, name, target, columns=(), condition=None, description='',
                 sort='az', sort_columns=None):
        """
        Returns a new query, displayed as a table (the summary of the
        default query "Inactive Agents": orion.query.type=table.table and
        orion.sum.query=false).

        :param: name: The query name.
        :param: target: The table of the query (e.g. EPOLeafNode).
        :param: columns: The columns of the table view ("Table.Column", or
                         "Column" of the target).
        :param: condition: The condition (see where_sexp()), or None.
        :param: description: The description.
        :param: sort: az or asc (ascending), za or desc (descending).
        :param: sort_columns: The sorted columns (all the columns when None,
                              as most default queries).
        """
        self.name = name
        self.description = description
        self.target = target
        self.table = QueryURI(TABLE_SCHEME)
        self.conditions = QueryURI(CONDITION_SCHEME, [(CONDITION, '')])
        self.summary = QueryURI(SUMMARY_SCHEME, [(QUERY_TYPE, 'table.table'),
                                                 (SUMMARIZED, 'false')])
        self.columns = columns
        self.table.set(ORDER, sort)
        self.sort_columns = self.columns if sort_columns is None else sort_columns
        self.condition = where_sexp(condition, target)

    def __repr__(self):
        """
        Shows the name, the target and the display.
        """
        return '<QueryDefinition {!r} {} {}>'.format(self.name, self.target, self.display)

    # The columns and the sort of the table view.
    @property
    def columns(self):
        """
        The columns of the table view ("Table.Column").

        >>> QueryDefinition('Q', 'EPOLeafNode', ['NodeName', 'EPOTag.Name']).columns
        ['EPOLeafNode.NodeName', 'EPOTag.Name']
        """
        return self.table.values(COLUMNS)

    @columns.setter
    def columns(self, columns):
        """
        Sets the columns, the ones without a table name prefixed with the
        target.
        """
        self.table.set(COLUMNS, SEPARATOR.join(column_name(column, self.target)
                                               for column in columns))

    @property
    def sort(self):
        """
        The sort of the table view: az, za, asc or desc.
        """
        return self.table.get(ORDER, '')

    @sort.setter
    def sort(self, sort):
        """
        Sets the sort (az, za, asc or desc).

        >>> QueryDefinition('Q', 'T', ['A']).sort = 'up'
        Traceback (most recent call last):
        ValueError: Unknown sort: up (az, asc, za, desc).
        """
        if sort not in ASCENDING + DESCENDING:
            raise ValueError('Unknown sort: {} ({}).'.format(sort, ', '.join(ASCENDING + DESCENDING)))
        self.table.set(ORDER, sort)

    @property
    def sort_columns(self):
        """
        The sorted columns of the table view ("Table.Column").
        """
        return self.table.values(ORDER_BY)

    @sort_columns.setter
    def sort_columns(self, columns):
        """
        Sets the sorted columns, the ones without a table name prefixed with
        the target.
        """
        self.table.set(ORDER_BY, SEPARATOR.join(column_name(column, self.target)
                                                for column in columns))

    # The conditions.
    @property
    def condition(self):
        """
        The condition, as the definition writes it ("( where ... )", '' for
        none).
        """
        return self.conditions.get(CONDITION, '')

    @condition.setter
    def condition(self, condition):
        """
        Sets the condition: a Condition, a Logic, an Expression, a SQUID text
        (with or without "where"), or None (see where_sexp()).

        >>> from .squid import eq
        >>> query = QueryDefinition('Q', 'EPOLeafNode', ['NodeName'])
        >>> query.condition = eq('NodeName', 'PC01')
        >>> query.conditions.to_text()
        'query:condition?orion.condition.sexp=%28+where+%28+eq+EPOLeafNode.NodeName+%22PC01%22+%29+%29'
        """
        self.conditions.set(CONDITION, where_sexp(condition, self.target))

    @property
    def required_condition(self):
        """
        The condition the console doesn't let change (orion.requied.sexp of
        some default queries), '' for none.
        """
        for key in REQUIRED:
            if key in self.conditions:
                return self.conditions.get(key)
        return ''

    def where(self):
        """
        Returns the SQUID of core.executeQuery of the query: its condition and
        its required condition ('' for none).

        >>> query = QueryDefinition('Q', 'EPOLeafNode', ['NodeName'], '(eq EPOLeafNode.Type 1)')
        >>> _ = query.conditions.set('orion.requied.sexp', '( where ( eq EPOLeafNode.ManagedState 1  ) )')
        >>> query.where()
        '(and (eq EPOLeafNode.ManagedState 1) (eq EPOLeafNode.Type 1))'
        """
        parts = [text for text in (where_squid(self.required_condition),
                                   where_squid(self.condition)) if text]
        if len(parts) < 2:
            return parts[0] if parts else ''
        return '(and {})'.format(' '.join(parts))

    # The summary.
    @property
    def display(self):
        """
        The console label of the display (Table, Pie Chart...), or the
        orion.query.type value when it is not known.
        """
        query_type = self.summary.get(QUERY_TYPE, '')
        return DISPLAYS.get(query_type, query_type)

    @property
    def summarized(self):
        """
        Tells whether the rows are summarized by groups (a chart or a
        summary table): orion.sum.query=true (missing in 3 default queries
        with a chart, which have a grouping).
        """
        value = self.summary.get(SUMMARIZED)
        return value == 'true' if value is not None else bool(self.group_by) or \
            self.summary.get(QUERY_TYPE) == 'pie.bool'

    @property
    def group_by(self):
        """
        The grouping columns of the summary ("Table.Column"), [] for none.
        """
        return self.summary.values(GROUP_BY)

    def to_query(self):
        """
        Returns the table view of the query as a squid.Query, to run it with
        core.executeQuery (epo.queries.run): target, columns, conditions and
        sort. The summary of a chart is not converted: it is the grouping of
        these rows.

        >>> QueryDefinition('Q', 'EPOLeafNode', ['NodeName'], sort='za').to_query().params()
        {'target': 'EPOLeafNode', 'select': '(select EPOLeafNode.NodeName)', 'order': '(order (desc EPOLeafNode.NodeName))'}
        """
        query = Query(self.target).select(*self.columns)
        where = self.where()
        if where:
            query.where(Expression(where))
        for column in self.sort_columns:
            query.order(column, desc=self.sort in DESCENDING)
        return query

    def check(self):
        """
        Checks the definition before an export: a name, a target and at least
        one column (the console Query Builder doesn't save a query without
        them), and a condition that starts with a complete expression (a
        remainder after it is kept, see first_expression()).

        >>> QueryDefinition('', 'EPOLeafNode', ['NodeName']).check()
        Traceback (most recent call last):
        ValueError: The query needs a name.
        >>> QueryDefinition('Q', 'EPOLeafNode', ['NodeName']).check()
        """
        if not self.name.strip():
            raise ValueError('The query needs a name.')
        if not self.target:
            raise ValueError('Query "{}": no target table.'.format(self.name))
        if not self.columns:
            raise ValueError('Query "{}": no column.'.format(self.name))
        for text in (self.condition, self.required_condition):
            if text:
                first_expression(text)

    def to_xml(self, first_id, indent='  '):
        """
        Returns the <query> element as XStream writes it, its ids numbered
        from first_id (query, then its dictionary), at the indentation indent
        (its lines two spaces further).

        >>> print(QueryDefinition('Q & A', 'T', ['A'], description="It's").to_xml(2))
          <query id="2">
            <dictionary id="3"/>
            <name>Q &amp; A</name>
            <description>It&apos;s</description>
            <target>T</target>
            <table-uri>query:table?orion.table.columns=T.A&amp;orion.table.order=az&amp;orion.table.order.by=T.A</table-uri>
            <condition-uri>query:condition?orion.condition.sexp=</condition-uri>
            <summary-uri>query:summary?orion.query.type=table.table&amp;orion.sum.query=false</summary-uri>
          </query>
        """
        inner = indent + '  '
        lines = ['{}<query id="{}">'.format(indent, first_id),
                 '{}<dictionary id="{}"/>'.format(inner, first_id + 1)]
        for tag, text in (('name', self.name), ('description', self.description),
                          ('target', self.target), ('table-uri', self.table.to_text()),
                          ('condition-uri', self.conditions.to_text()),
                          ('summary-uri', self.summary.to_text())):
            if text is not None:
                lines.append('{0}<{1}>{2}</{1}>'.format(inner, tag, xstream_escape(text)))
        lines.append('{}</query>'.format(indent))
        return '\n'.join(lines)

    @classmethod
    def from_element(cls, element):
        """
        Returns the query of a <query> element (export of the console, or
        query embedded in a report).
        """
        dictionary = element.find('dictionary')
        if dictionary is not None and len(dictionary):
            raise ValueError('Query "{}": a non-empty <dictionary> is not supported.'.format(
                element.findtext('name')))
        query = cls.__new__(cls)
        query.name = element.findtext('name')
        query.description = element.findtext('description')
        query.target = element.findtext('target')
        query.table = QueryURI.from_text(element.findtext('table-uri') or TABLE_SCHEME)
        query.conditions = QueryURI.from_text(element.findtext('condition-uri') or
                                              CONDITION_SCHEME)
        query.summary = QueryURI.from_text(element.findtext('summary-uri') or SUMMARY_SCHEME)
        return query

    def md_row(self):
        """
        Returns the columns of the query table: name, target, display,
        columns, grouping, condition (compact SQUID).

        >>> QueryDefinition('Q', 'EPOLeafNode', ['NodeName'], '(eq EPOLeafNode.Type 1)').md_row()
        ['Q', 'EPOLeafNode', 'Table', 'EPOLeafNode.NodeName', '', '(eq EPOLeafNode.Type 1)']
        """
        return [Policy.md_escape(value) for value in (
            self.name, self.target, self.display, ', '.join(self.columns),
            ', '.join(self.group_by), self.where())]


def xstream_escape(text):
    """
    Returns a text escaped as XStream writes it: & < > " and ' as entities,
    a carriage return as &#xd; (a tab is kept, as in a default query).

    >>> xstream_escape('a & "b" <c> \\'d\\'\\r')
    'a &amp; &quot;b&quot; &lt;c&gt; &apos;d&apos;&#xd;'
    """
    return escape(text, {'"': '&quot;', "'": '&apos;', '\r': '&#xd;'})


# ------------------------------ List of definitions ------------------------------
class QueryDefinitionList():
    """
    The queries of a console export (Export Definitions), or a new list to
    import in the console (Import Definitions).

    >>> queries = QueryDefinitionList()
    >>> queries.add(QueryDefinition('Systems', 'EPOLeafNode', ['NodeName']))
    >>> queries
    <QueryDefinitionList of 1 query(ies)>
    """

    def __init__(self, xml=None):
        """
        :param: xml: The XML of the console export (bytes or text), or None
                     for an empty list.
        """
        self.queries = []
        if xml is not None:
            root = et.fromstring(xml)
            if root.tag != 'list':
                raise ValueError('Not a query definition file: <{}>.'.format(root.tag))
            for element in root:
                if element.tag != 'query':
                    raise ValueError('Not a query definition: <{}>.'.format(element.tag))
                self.queries.append(QueryDefinition.from_element(element))

    def __repr__(self):
        """
        Shows the number of queries.
        """
        return '<QueryDefinitionList of {} query(ies)>'.format(len(self.queries))

    def __iter__(self):
        """
        Iterates over the queries.
        """
        return iter(self.queries)

    def __len__(self):
        """
        Returns the number of queries.
        """
        return len(self.queries)

    def get(self, name):
        """
        Returns the first query of this name, or None (two default queries of
        different groups can have the same name).
        """
        for query in self.queries:
            if query.name == name:
                return query
        return None

    def add(self, query):
        """
        Adds a query at the end of the list.
        """
        query.check()
        self.queries.append(query)

    def remove(self, name):
        """
        Removes the queries of this name.
        """
        self.queries = [query for query in self.queries if query.name != name]

    def get_xml_content_str(self):
        """
        Returns the file as the console exports it: XStream, two-space
        indentation, LF line ends, no XML declaration and no line end after
        the last line, the ids numbered from 1 in the order of the elements.
        """
        lines = ['<list id="1">']
        for index, query in enumerate(self.queries):
            lines.append(query.to_xml(2 + 2 * index))
        return '\n'.join(lines) + '\n</list>'

    def get_xml_content(self):
        """
        Returns the file to import (UTF-8 bytes).
        """
        for query in self.queries:
            query.check()
        return self.get_xml_content_str().encode('utf-8')

    def check_server(self, epo):
        """
        Checks the queries against an ePO server (read only, core.listTables):
        each target table and each column of the table view, of the sort and
        of the grouping exists.

        :param: epo: An EPOClient.
        :return: The problems found, one text per problem ([] when the
                 tables and the columns exist).
        """
        tables = {item['target']: table_columns(item.get('columns') or '')
                  for item in epo.call('core.listTables')}
        problems = []
        for query in self.queries:
            if query.target not in tables:
                problems.append('Query "{}": target table {} not found.'.format(
                    query.name, query.target))
            for column in dict.fromkeys(query.columns + query.sort_columns + query.group_by):
                table, _, name = column.rpartition('.')
                if table not in tables:
                    problems.append('Query "{}": table {} of the column {} not found.'.format(
                        query.name, table, column))
                elif name not in tables[table]:
                    problems.append('Query "{}": column {} not found.'.format(query.name, column))
        return problems

    def save_to_file(self, file_path):
        """
        Writes the file to import in the console.
        """
        with open(file_path, 'wb') as xml_file:
            xml_file.write(self.get_xml_content())

    @classmethod
    def load_from_file(cls, file_path):
        """
        Reads a file of the console export.
        """
        with open(file_path, 'rb') as xml_file:
            return cls(xml_file.read())

    def to_markdown(self, title='Queries'):
        """
        Returns the queries as a Markdown table: name, target, display,
        columns, grouping and condition (the SQUID of core.executeQuery).

        >>> queries = QueryDefinitionList()
        >>> queries.add(QueryDefinition('Systems', 'EPOLeafNode', ['NodeName']))
        >>> print(queries.to_markdown())
        # Queries
        <BLANKLINE>
        | Query | Target | Display | Columns | Grouped by | Condition |
        |---|---|---|---|---|---|
        | Systems | EPOLeafNode | Table | EPOLeafNode.NodeName |  |  |
        """
        lines = ['# ' + Policy.md_heading(title), '',
                 '| Query | Target | Display | Columns | Grouped by | Condition |',
                 '|---|---|---|---|---|---|']
        for query in self.queries:
            lines.append('| ' + ' | '.join(query.md_row()) + ' |')
        return '\n'.join(lines)


def table_columns(text):
    """
    Returns the column names of a table of core.listTables (its "columns"
    text: a header, a line of dashes, then one column per line).

    >>> sorted(table_columns('Name  Type\\n----  ----\\nAutoID  int\\nNodeName  string\\n'))
    ['AutoID', 'NodeName']
    >>> sorted(table_columns('Name\\n------\\nEPOComputerProperties\\n'))   # relatedTables
    ['EPOComputerProperties']
    """
    lines = text.splitlines()
    for index, line in enumerate(lines):
        if re.match(r'\s*-+(\s|$)', line):
            return {line.split()[0] for line in lines[index + 1:] if line.strip()}
    return set()
