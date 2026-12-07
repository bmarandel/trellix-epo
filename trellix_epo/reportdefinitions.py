# -*- coding: utf-8 -*-
################################################################################
# Copyright (c) 2026 Benjamin Marandel - All Rights Reserved.
################################################################################

"""
This module defines the report definitions of Queries & Reports as objects,
to read the file of the console export (Reports > select reports > Actions >
Export Definitions) or to write a file for its import (Actions > Import
Definitions). As for the saved queries, the ePO Web API has no command to
export, import or run a report: the file is imported by hand in the console.

>>> from trellix_epo import QueryDefinition
>>> report = ReportDefinition('Inactive systems', 'Systems not seen for 30 days.')
>>> report.add(ReportElement.static_text('Inactive systems - {datetime}', font_size=14))
>>> report.add(ReportElement.query_table(QueryDefinition('Inactive', 'EPOLeafNode', ['NodeName'])))
>>> reports = ReportDefinitionList()
>>> reports.add(report)
>>> b'<OrionReport id="2">' in reports.get_xml_content()
True

A report is a Java object serialized by the console (XStream), each object
written as a list of <entry> (a key, then its value):
- OrionReport: name, description and content, the report: its orientation
  (portrait), its page size (size=a4, only when the default page setup is
  turned off), its elements and its filters (texts such as
  "queryChart:::EPOComputerProperties.OSType", kept as read; empty in the
  default reports);
- an element (ReportElement) has a type (ReportElementType): staticText
  (text, fontSize, align: 0 Left, 1 Center - the default -, 2 Right),
  queryChart or queryTable (Query = the whole <query> definition embedded,
  see querydefinitions; queryName, the name of that query; showElement of
  a chart: chart "Chart Image Only", legend "Legend Table Only", both
  (any other value) "Both Chart Image and Legend Table"; placement of both:
  0 side by side chart first, 1 side by side legend first, 2 chart above
  the legend, 3 legend above the chart; showLabel: true or on, only in the
  default reports; fontSize 6 to 48; Database, the database of the query:
  name ePO, missing on some elements), or pageBreak (checked in the Report
  Builder code, report extension 5.10.0.1698: StaticText, QueryChart);
- a Grid lays out elements in columns (col, elements, colWidths, e.g. 0.5
  and 0.5 for two columns): in the default reports, a grid of one column
  holds one element; the console puts every element in a grid.

A report created in the console (ePO 5.10 Update 7) also writes an
ajaxNonce entry first in each element: the anti-CSRF token of the console
session of the export. It is kept as read (written back byte for byte) and
never written by the constructors (an import without it works).

Importing a report in the console also imports its embedded queries as
saved queries, in the group chosen at the import (checked on ePO 5.10
Update 7): a query whose name exists is created as "<name> (imported)" and
the imported report uses that name. The console export of a report written
by this module is the same text (names apart).

The default reports were written by different products and versions (the
ePO Summary Report has no grid and no Database, the EDR and TIE reports put
each element in a grid): a read element keeps its entries, their order and
their text, so a file is written back byte for byte (checked on the 3
default reports of ePO 5.10 Update 7). A static text can hold "{datetime}",
replaced by the date when the report runs.

The Web API can't run a report: epo.queries.run_report(report) runs each
query of the report as the saved query of the same name and target on the
server (core.executeQuery by id: the rows of a table, the grouped rows of a
chart, as the server gives them) and returns a ReportResult, written as
JSON (the server rows untouched) or Markdown (a table per query). A query
the server doesn't have (the queries of the EDR default report) is not run:
import report.queries() in the console first.

XStream numbers every object in the order of the file: one id for a list,
a float array and a query dictionary, two for an object written as entries
(OrionReport, report, Grid, ReportElement, Database: the object and its
map) and for the element list; a Database already written and the list
behind the element list are written as a reference to that id.
"""

import json
import xml.etree.ElementTree as et

from .policies import Policy
from .querydefinitions import QueryDefinition, QueryDefinitionList, xstream_escape
from .squid import rows_to_md_table

# Keys of the entries.
TYPE = 'ReportElementType'
QUERY = 'Query'
QUERY_NAME = 'queryName'
DATABASE = 'Database'

# Types of the elements and their label in the Markdown export.
STATIC_TEXT, QUERY_CHART, QUERY_TABLE, PAGE_BREAK = (
    'staticText', 'queryChart', 'queryTable', 'pageBreak')
ELEMENT_TYPES = {
    STATIC_TEXT: 'Text',
    QUERY_CHART: 'Query chart',
    QUERY_TABLE: 'Query table',
    PAGE_BREAK: 'Page break',
}

# Values of the Report Builder (report extension 5.10.0.1698): text
# alignment (iText), what a chart shows, and where (both).
ALIGNMENTS = {'0': 'Left', '1': 'Center', '2': 'Right'}
SHOW_ELEMENTS = {'chart': 'Chart Image Only', 'legend': 'Legend Table Only',
                 'both': 'Both Chart Image and Legend Table'}
PLACEMENTS = {'0': 'Chart left of the legend', '1': 'Legend left of the chart',
              '2': 'Chart above the legend', '3': 'Legend above the chart'}


def _check_font_size(font_size):
    """
    Raise ValueError unless the font size is 6 to 48 (Report Builder).

    >>> _check_font_size(5)
    Traceback (most recent call last):
    ...
    ValueError: Font size: 6 to 48, not 5.
    """
    if not str(font_size).isdigit() or not 6 <= int(font_size) <= 48:
        raise ValueError('Font size: 6 to 48, not {!r}.'.format(font_size))

# XStream tag of the database of a query element.
DATABASE_TAG = 'com.mcafee.orion.core.query.db.DatabaseServiceImpl_-1'

# Indentation of each level.
INDENT = '  '


# ------------------------------ Elements ------------------------------
class ReportDatabase():
    """
    The database of a query of a report element (name ePO, empty schema in
    the default reports).

    >>> ReportDatabase()
    <ReportDatabase 'ePO'>
    """

    def __init__(self, name='ePO', schema=''):
        """
        :param: name: The database name (ePO for the ePO database).
        :param: schema: The schema ('' for the ePO database).
        """
        self.name = name
        self.schema = schema

    def __repr__(self):
        """
        Shows the name.
        """
        return '<ReportDatabase {!r}>'.format(self.name)

    def key(self):
        """
        Returns what identifies the database: the file writes it once, then
        a reference to it.

        >>> ReportDatabase().key()
        ('ePO', '')
        """
        return self.name, self.schema


class ReportElement():
    """
    An element of a report: a static text, a query (chart or table) or a
    page break, as a list of entries (key, value) in the order of the file.

    >>> ReportElement.page_break()
    <ReportElement pageBreak>
    """

    def __init__(self, element_type, entries=None):
        """
        Returns an element of this type (see the static_text(),
        query_chart(), query_table() and page_break() constructors).

        :param: element_type: staticText, queryChart, queryTable or
                              pageBreak.
        :param: entries: The other entries, [(key, value)...] in the order
                         of the file (value: a text, a QueryDefinition for
                         Query, a ReportDatabase for Database), or None to
                         put the type alone.
        """
        self.entries = list(entries) if entries is not None else [(TYPE, element_type)]
        if TYPE not in dict(self.entries):
            self.entries.insert(0, (TYPE, element_type))

    def __repr__(self):
        """
        Shows the type and the text or the query name.
        """
        detail = self.get('text') or self.get(QUERY_NAME)
        return '<ReportElement {}{}>'.format(self.type, ' {!r}'.format(detail) if detail else '')

    @classmethod
    def static_text(cls, text, font_size=12, align=1):
        """
        Returns a static text (the entries of the TIE and EDR default
        reports: type, fontSize, text, align). The text can hold
        "{datetime}", replaced by the date when the report runs.

        >>> ReportElement.static_text('Summary - {datetime}').entries
        [('ReportElementType', 'staticText'), ('fontSize', '12'), ('text', 'Summary - {datetime}'), ('align', '1')]
        """
        _check_font_size(font_size)
        if str(align) not in ALIGNMENTS:
            raise ValueError('Text alignment: 0 (Left), 1 (Center) or 2 (Right), not {!r}.'.format(
                align))
        return cls(STATIC_TEXT, [(TYPE, STATIC_TEXT), ('fontSize', str(font_size)),
                                 ('text', text), ('align', str(align))])

    @classmethod
    def query_chart(cls, query, show='both', font_size=8, placement=0, database=None):
        """
        Returns a query shown as its chart (the entries of the EDR default
        report, extension 50.3: Query, Database, queryName, type, fontSize,
        showElement, placement, showLabel=on).

        >>> from trellix_epo import QueryDefinition
        >>> chart = ReportElement.query_chart(QueryDefinition('Q', 'EPOLeafNode', ['NodeName']))
        >>> [key for key, _ in chart.entries]
        ['Query', 'Database', 'queryName', 'ReportElementType', 'fontSize', 'showElement', 'placement', 'showLabel']

        :param: query: The QueryDefinition, embedded in the report.
        :param: show: chart (Chart Image Only), legend (Legend Table Only)
                      or both (Both Chart Image and Legend Table).
        :param: placement: of both: 0 side by side chart first, 1 side by
                           side legend first, 2 chart above, 3 legend above.
        :param: database: The ReportDatabase (ePO when None).
        """
        return cls._query(QUERY_CHART, query, show, font_size, placement, database)

    @classmethod
    def query_table(cls, query, show='both', font_size=8, placement=0, database=None):
        """
        Returns a query shown as its table (same entries as query_chart()).

        >>> from trellix_epo import QueryDefinition
        >>> ReportElement.query_table(QueryDefinition('Q', 'EPOLeafNode', ['NodeName']))
        <ReportElement queryTable 'Q'>
        """
        return cls._query(QUERY_TABLE, query, show, font_size, placement, database)

    @classmethod
    def _query(cls, element_type, query, show, font_size, placement, database):
        """
        Returns a query element of this type (see query_chart()).

        >>> ReportElement._query(QUERY_TABLE, QueryDefinition('Q', 'T', ['A']), 'both', 8, 0, None).query.name
        'Q'
        """
        query.check()
        _check_font_size(font_size)
        if show not in SHOW_ELEMENTS:
            raise ValueError('Show: {}, not {!r}.'.format(', '.join(SHOW_ELEMENTS), show))
        if str(placement) not in PLACEMENTS:
            raise ValueError('Placement: 0 to 3, not {!r}.'.format(placement))
        return cls(element_type, [(QUERY, query), (DATABASE, database or ReportDatabase()),
                                  (QUERY_NAME, query.name), (TYPE, element_type),
                                  ('fontSize', str(font_size)), ('showElement', show),
                                  ('placement', str(placement)), ('showLabel', 'on')])

    @classmethod
    def page_break(cls):
        """
        Returns a page break.

        >>> ReportElement.page_break().entries
        [('ReportElementType', 'pageBreak')]
        """
        return cls(PAGE_BREAK)

    def get(self, key, default=None):
        """
        Returns the value of an entry, or default.

        >>> ReportElement.static_text('Title', font_size=14).get('fontSize')
        '14'
        """
        for name, value in self.entries:
            if name == key:
                return value
        return default

    def set(self, key, value):
        """
        Sets the value of an entry (added at the end when missing) and
        returns the element.

        >>> ReportElement.static_text('A').set('text', 'B').get('text')
        'B'
        """
        for index, (name, _) in enumerate(self.entries):
            if name == key:
                self.entries[index] = (key, value)
                return self
        self.entries.append((key, value))
        return self

    @property
    def type(self):
        """
        The element type (staticText, queryChart, queryTable, pageBreak).
        """
        return self.get(TYPE)

    @property
    def query(self):
        """
        The embedded QueryDefinition of a query element, or None.
        """
        return self.get(QUERY)

    def check(self):
        """
        Checks the element before an export: a known type, a query for a
        query element (its queryName is the query name, as in every default
        report), a text for a static text.

        >>> ReportElement('chart').check()
        Traceback (most recent call last):
        ValueError: Unknown report element type: chart.
        >>> ReportElement(QUERY_CHART).check()
        Traceback (most recent call last):
        ValueError: The report element queryChart has no query.
        """
        if self.type not in ELEMENT_TYPES:
            raise ValueError('Unknown report element type: {}.'.format(self.type))
        if self.type in (QUERY_CHART, QUERY_TABLE):
            if not isinstance(self.query, QueryDefinition):
                raise ValueError('The report element {} has no query.'.format(self.type))
            self.query.check()
        if self.type == STATIC_TEXT and self.get('text') is None:
            raise ValueError('The static text of the report has no text.')

    def queries(self):
        """
        Returns the embedded queries ([] or [the query]).
        """
        return [self.query] if isinstance(self.query, QueryDefinition) else []

    def md_rows(self, number):
        """
        Returns the rows of the Markdown table of the elements: number,
        element, content, display.

        >>> ReportElement.static_text('Title', font_size=14).md_rows('1')
        [['1', 'Text (size 14)', 'Title', 'Center']]
        """
        label = ELEMENT_TYPES.get(self.type or '', self.type)
        if self.type == STATIC_TEXT:
            # The values of a file are escaped: an unknown alignment or font
            # size is shown as read, never as Markdown or HTML.
            align = str(self.get('align') or '1')
            return [[number, '{} (size {})'.format(label, Policy.md_escape(self.get('fontSize'))),
                     Policy.md_escape(self.get('text') or ''),
                     ALIGNMENTS.get(align, Policy.md_escape(align))]]
        if self.query is not None:
            query = self.query
            content = '{} ({}, {})'.format(query.name, query.target, query.display)
            show = self.get('showElement') or ''
            if self.type == QUERY_CHART and show:
                show = SHOW_ELEMENTS.get(show, SHOW_ELEMENTS['both'])
                if show == SHOW_ELEMENTS['both']:
                    show += ', ' + PLACEMENTS.get(self.get('placement') or '0', '').lower()
            return [[number, label, Policy.md_escape(content), show]]
        return [[number, label, '', '']]

    def to_xml(self, writer, depth):
        """
        Writes the element (see ReportWriter).
        """
        writer.entries('ReportElement', self.entries, depth)

    @classmethod
    def from_element(cls, element, reader):
        """
        Returns the element of a <ReportElement>.
        """
        entries = reader.entries(element)
        return cls(dict(entries).get(TYPE), entries)


class ReportGrid():
    """
    A grid of a report: its elements laid out in columns (col, elements,
    colWidths: one width per column, as a fraction of the page).

    >>> ReportGrid([ReportElement.page_break()])
    <ReportGrid of 1 column(s), 1 element(s)>
    """

    def __init__(self, elements=None, columns=1, widths=None):
        """
        :param: elements: The elements (ReportElement).
        :param: columns: The number of columns.
        :param: widths: The width of each column ("1.0" for one column), the
                        page shared equally when None.
        """
        self.elements = list(elements or [])
        self.columns = columns
        self.widths = widths if widths is not None else [repr(1.0 / columns)] * columns

    def __repr__(self):
        """
        Shows the number of columns and of elements.
        """
        return '<ReportGrid of {} column(s), {} element(s)>'.format(self.columns,
                                                                   len(self.elements))

    def check(self):
        """
        Checks the grid: a whole number of columns, one width per column,
        each width a number, valid elements.

        >>> ReportGrid(columns=2, widths=['1.0']).check()
        Traceback (most recent call last):
        ValueError: The report grid has 2 column(s) and 1 width(s).
        >>> ReportGrid(widths=['1.0</float><x/>']).check()
        Traceback (most recent call last):
        ValueError: Report grid: the column width '1.0</float><x/>' is not a number.
        """
        if isinstance(self.columns, bool) or not isinstance(self.columns, int):
            raise ValueError('Report grid: the number of columns {!r} is not a whole number.'
                             .format(self.columns))
        if len(self.widths) != self.columns:
            raise ValueError('The report grid has {} column(s) and {} width(s).'.format(
                self.columns, len(self.widths)))
        for width in self.widths:
            try:
                float(width)
            except (TypeError, ValueError):
                raise ValueError('Report grid: the column width {!r} is not a number.'.format(
                    width)) from None
        for element in self.elements:
            element.check()

    def queries(self):
        """
        Returns the embedded queries of its elements.
        """
        return [query for element in self.elements for query in element.queries()]

    def md_rows(self, number):
        """
        Returns the Markdown rows of its elements, numbered number.1,
        number.2...

        >>> ReportGrid([ReportElement.page_break()]).md_rows('3')
        [['3.1', 'Page break', '', '']]
        """
        return [row for index, element in enumerate(self.elements, 1)
                for row in element.md_rows('{}.{}'.format(number, index))]

    def to_xml(self, writer, depth):
        """
        Writes the grid (see ReportWriter).
        """
        writer.entries('Grid', [('col', self.columns), ('elements', self.elements),
                                ('colWidths', FloatArray(self.widths))], depth)

    @classmethod
    def from_element(cls, element, reader):
        """
        Returns the grid of a <Grid>.
        """
        entries = dict(reader.entries(element))
        if list(entries) != ['col', 'elements', 'colWidths']:
            raise ValueError('Report grid: unexpected entries {}.'.format(list(entries)))
        grid = cls(entries['elements'], entries['col'], list(entries['colWidths']))
        grid.check()
        return grid


class FloatArray(list):
    """
    The column widths of a grid, written as an XStream float array (texts,
    kept as read: "1.0").
    """


# ------------------------------ Report ------------------------------
class ReportDefinition():
    """
    A report of Queries & Reports, as the console exports it.

    >>> ReportDefinition('Summary')
    <ReportDefinition 'Summary' of 0 element(s)>
    """

    def __init__(self, name, description='', orientation='portrait', elements=None, size=None,
                 filters=None):
        """
        :param: name: The report name.
        :param: description: The description.
        :param: orientation: The page orientation (portrait in the default
                             reports).
        :param: elements: The elements (ReportElement, ReportGrid).
        :param: size: The page size (a4 when the default page setup is
                      turned off in the console), None for the default.
        :param: filters: The report filters, as the console writes them
                         ("queryChart:::EPOComputerProperties.OSType"), kept
                         as read.
        """
        self.name = name
        self.description = description
        self.orientation = orientation
        self.elements = list(elements or [])
        self.size = size
        self.filters = list(filters or [])

    def __repr__(self):
        """
        Shows the name and the number of elements.
        """
        return '<ReportDefinition {!r} of {} element(s)>'.format(self.name, len(self.elements))

    def add(self, element):
        """
        Adds an element (ReportElement or ReportGrid) at the end.
        """
        element.check()
        self.elements.append(element)

    def queries(self):
        """
        Returns the embedded queries, in the order of the report.
        """
        return [query for element in self.elements for query in element.queries()]

    def runtime_columns(self):
        """
        Returns the columns of the Runtime Parameters of the report (its
        filters "type:::column"), in the order of the report, without
        repeats.

        >>> ReportDefinition('R', filters=['queryChart:::EPOComputerProperties.OSType',
        ...                                'queryTable:::EPOComputerProperties.OSType']).runtime_columns()
        ['EPOComputerProperties.OSType']
        """
        return list(dict.fromkeys(text.rpartition(':::')[2] for text in self.filters))

    def flat_elements(self):
        """
        Returns the elements in the order of the report, the elements of a
        grid in its place (the grid is the layout only).

        >>> grid = ReportGrid([ReportElement.page_break()])
        >>> ReportDefinition('R', elements=[ReportElement.static_text('T'), grid]).flat_elements()
        [<ReportElement staticText 'T'>, <ReportElement pageBreak>]
        """
        return [item for element in self.elements
                for item in (element.elements if isinstance(element, ReportGrid) else [element])]

    def check(self):
        """
        Checks the report before an export: a name, at least one element,
        valid elements.

        >>> ReportDefinition('Summary').check()
        Traceback (most recent call last):
        ValueError: Report "Summary": no element.
        """
        if not self.name or not self.name.strip():
            raise ValueError('The report needs a name.')
        if not self.elements:
            raise ValueError('Report "{}": no element.'.format(self.name))
        for element in self.elements:
            element.check()

    def to_xml(self, writer, depth):
        """
        Writes the report (see ReportWriter).
        """
        content = ReportContent(self.orientation, self.elements, self.size, self.filters)
        writer.entries('OrionReport', [('name', self.name), ('description', self.description),
                                       ('content', content)], depth)

    @classmethod
    def from_element(cls, element, reader):
        """
        Returns the report of an <OrionReport>.
        """
        entries = dict(reader.entries(element))
        content = entries.get('content')
        if not isinstance(content, ReportContent):
            raise ValueError('Report "{}": no content.'.format(entries.get('name')))
        report = cls(entries.get('name') or '', '', content.orientation, content.elements,
                     content.size, content.filters)
        # A report without description is written back without it.
        report.description = entries.get('description')
        return report

    def to_markdown(self, level=2):
        """
        Returns the report in Markdown: name, description, orientation, its
        elements, and its queries (target, display, columns, grouping,
        condition).

        >>> print(ReportDefinition('Summary', 'Daily.', elements=[ReportElement.page_break()]).to_markdown())
        ## Summary
        <BLANKLINE>
        Daily.
        <BLANKLINE>
        Orientation: portrait.
        <BLANKLINE>
        | # | Element | Content | Shows |
        |---|---|---|---|
        | 1 | Page break |  |  |
        """
        lines = ['#' * level + ' ' + Policy.md_heading(self.name), '']
        if self.description:
            lines += [Policy.md_escape(self.description), '']
        lines += ['Orientation: {}.'.format(self.orientation), '',
                  '| # | Element | Content | Shows |', '|---|---|---|---|']
        for index, element in enumerate(self.elements, 1):
            lines += ['| ' + ' | '.join(row) + ' |' for row in element.md_rows(str(index))]
        queries = self.queries()
        if queries:
            lines += ['', '#' * (level + 1) + ' Queries of ' + Policy.md_heading(self.name), '',
                      '| Query | Target | Display | Columns | Grouped by | Condition |',
                      '|---|---|---|---|---|---|']
            lines += ['| ' + ' | '.join(query.md_row()) + ' |' for query in queries]
        return '\n'.join(lines)


class ReportContent():
    """
    The content of a report as read or written (its <report> entry):
    orientation, page size (only when set in the console), elements,
    filters.
    """

    def __init__(self, orientation, elements, size=None, filters=None):
        """
        :param: orientation: The page orientation.
        :param: elements: The elements (ReportElement, ReportGrid).
        :param: size: The page size (a4), None when not set.
        :param: filters: The filters (texts).
        """
        self.orientation = orientation
        self.elements = elements
        self.size = size
        self.filters = list(filters or [])

    def to_xml(self, writer, depth):
        """
        Writes the <report> (see ReportWriter).
        """
        writer.entries('report', [('orientation', self.orientation), ('size', self.size),
                                  ('elements', ElementList(self.elements)),
                                  ('filters', self.filters)], depth)


class ElementList(list):
    """
    The elements of a report, written as the unmodifiable list of XStream
    (UnmodifiableRandomAccessList).
    """


# ------------------------------ Report data ------------------------------
class ReportResult():
    """
    The data of a report run with the Web API (epo.queries.run_report()):
    one item per element, in the order of the report.
    - a text: {"type": "staticText", "text": ..., "fontSize": ...}
      ("{datetime}" replaced by the time of the run);
    - a query: {"type": "queryChart" or "queryTable", "query": name,
      "queryId": id, "group": group, "rows": [the rows of the server]}, or
      "error" instead of "rows" when the query was not run (not saved on
      the server, several saved queries of that name, or an error of the
      server);
    - a page break: {"type": "pageBreak"}.

    >>> result = ReportResult('R', '', '2026-10-19 21:00', [{'type': 'pageBreak'}])
    >>> result.to_dict()['elements']
    [{'type': 'pageBreak'}]
    """

    def __init__(self, name, description, run_at, elements, labels=None, notes=None,
                 runtime_parameters=None, parameters=None):
        """
        :param: name: The report name.
        :param: description: The report description.
        :param: run_at: The time of the run (text).
        :param: elements: The items of the elements (see the class).
        :param: labels: The console labels of the columns of each query
                        item ({index of the item: {column: label}}), for the
                        Markdown table.
        :param: notes: A note under the table of a query item ({index:
                       text}, Markdown only): the green criteria of a
                       Boolean Pie Chart.
        :param: runtime_parameters: The Runtime Parameters the report
                                    declares (filters of the report, see
                                    ReportDefinition.runtime_columns()):
                                    not applied, listed so that the reader
                                    knows the data is not filtered.
        :param: parameters: The Runtime Parameters given to the run
                            ({column: SQUID criteria}); each query item
                            lists the ones applied to it
                            ("runtimeParameters") or not applied to it
                            ("runtimeParametersNotApplied": a chart).
        """
        self.name = name
        self.description = description
        self.run_at = run_at
        self.elements = elements
        self.labels = labels or {}
        self.notes = notes or {}
        self.runtime_parameters = list(runtime_parameters or [])
        self.parameters = dict(parameters or {})

    def __repr__(self):
        """
        Shows the name and the number of queries run.
        """
        run = sum('rows' in item for item in self.elements)
        return '<ReportResult {!r}: {} query(ies) run, {} not run>'.format(
            self.name, run, sum('error' in item for item in self.elements))

    def to_dict(self):
        """
        Returns the report data: name, description, run time and elements.
        """
        data = {'report': self.name, 'description': self.description, 'runAt': self.run_at}
        if self.parameters:
            data['runtimeParameters'] = self.parameters
        if self.runtime_parameters:
            data['runtimeParametersNotApplied'] = self.runtime_parameters
        data['elements'] = self.elements
        return data

    def to_json(self, indent=1):
        """
        Returns the report data as JSON text (the rows as the server gave
        them).
        """
        return json.dumps(self.to_dict(), indent=indent, ensure_ascii=False)

    def to_markdown(self):
        """
        Returns the report in Markdown: a heading per text (## from the font
        size 14, ### below), a table per query with the console labels of
        its columns, a rule per page break.

        >>> print(ReportResult('Daily', '', '2026-10-19 21:00', [
        ...     {'type': 'staticText', 'text': 'Agents', 'fontSize': '14'},
        ...     {'type': 'queryChart', 'query': 'Per handler', 'queryId': 7, 'group': 'G',
        ...      'rows': [{'count': 5, 'EPOAgentHandlers.DNSName': 'SRV01'}]},
        ...     {'type': 'queryTable', 'query': 'EDR', 'error': 'Not saved.'}],
        ...     {1: {'EPOAgentHandlers.DNSName': 'Agent Handler'}}).to_markdown())
        # Daily
        <BLANKLINE>
        Run on 2026-10-19 21:00.
        <BLANKLINE>
        ## Agents
        <BLANKLINE>
        ### Per handler
        <BLANKLINE>
        | count | Agent Handler |
        |---|---|
        | 5 | SRV01 |
        <BLANKLINE>
        ### EDR
        <BLANKLINE>
        > Not run: Not saved.
        """
        lines = ['# ' + Policy.md_heading(self.name), '']
        if self.description:
            lines += [Policy.md_escape(self.description), '']
        lines += ['Run on {}.'.format(self.run_at)]
        for column, criteria in self.parameters.items():
            lines += ['', 'Runtime parameter {}: `{}`.'.format(Policy.md_escape(column),
                                                               criteria.replace('`', "'"))]
        if self.runtime_parameters:
            lines += ['', 'Runtime parameters of the report, not applied: {}.'.format(
                ', '.join(Policy.md_escape(column) for column in self.runtime_parameters))]
        for index, item in enumerate(self.elements):
            if item['type'] == STATIC_TEXT:
                size = int(item.get('fontSize') or 0)
                lines += ['', ('## ' if size >= 14 else '### ') + Policy.md_heading(item['text'])]
            elif item['type'] == PAGE_BREAK:
                lines += ['', '---']
            else:
                lines += ['', '### ' + Policy.md_heading(item['query']), '']
                if 'error' in item:
                    lines.append('> Not run: ' + Policy.md_escape(item['error']))
                elif item['rows']:
                    lines.append(rows_to_md_table(item['rows'], self.labels.get(index)))
                else:
                    lines.append('No data.')
                if index in self.notes and 'error' not in item:
                    lines += ['', Policy.md_escape(self.notes[index])]
                if item.get('runtimeParametersNotApplied'):
                    lines += ['', '> Runtime parameters not applied (chart or summary, run by '
                              'id): {}.'.format(', '.join(Policy.md_escape(column) for column in
                                                          item['runtimeParametersNotApplied']))]
        return '\n'.join(lines)

    def save_to_file(self, file_path):
        """
        Writes the report: JSON when the file name ends with .json, else
        Markdown.
        """
        text = self.to_json() if file_path.lower().endswith('.json') else self.to_markdown()
        with open(file_path, 'w', encoding='utf-8') as report_file:
            report_file.write(text + '\n')


# ------------------------------ XStream ------------------------------
class ReportWriter():
    """
    Writes the XStream text of reports: the lines, the next id, the ids of
    the databases already written.
    """

    def __init__(self):
        """
        Starts with the id 1 (the root list).
        """
        self.lines = []
        self.next_id = 1
        self.databases = {}

    def take_id(self, count=1):
        """
        Returns the next id and reserves count ids.

        >>> writer = ReportWriter()
        >>> writer.take_id(2), writer.take_id()
        (1, 3)
        """
        object_id = self.next_id
        self.next_id += count
        return object_id

    def entries(self, tag, entries, depth):
        """
        Writes an object written as entries (two ids): each entry is the key
        (<string>) and its value.
        """
        indent = INDENT * depth
        self.lines.append('{}<{} id="{}">'.format(indent, tag, self.take_id(2)))
        for key, value in entries:
            if value is None:
                continue
            self.lines.append(indent + INDENT + '<entry>')
            self.lines.append('{}<string>{}</string>'.format(indent + INDENT * 2,
                                                             xstream_escape(key)))
            self.value(value, depth + 2)
            self.lines.append(indent + INDENT + '</entry>')
        self.lines.append('{}</{}>'.format(indent, tag))

    def value(self, value, depth):
        """
        Writes the value of an entry: a text, a number (int), a query, a
        database, a float array, the element list of a report, a list of
        elements, or an object with to_xml().
        """
        indent = INDENT * depth
        if isinstance(value, str):
            self.lines.append('{}<string>{}</string>'.format(indent, xstream_escape(value)))
        elif isinstance(value, bool):
            raise TypeError('No boolean entry in a report.')
        elif isinstance(value, int):
            self.lines.append('{}<int>{}</int>'.format(indent, value))
        elif isinstance(value, QueryDefinition):
            self.lines.append(value.to_xml(self.take_id(2), indent))
        elif isinstance(value, ReportDatabase):
            self.database(value, depth)
        elif isinstance(value, FloatArray):
            self.lines.append('{}<float-array id="{}">'.format(indent, self.take_id()))
            self.lines += ['{}<float>{}</float>'.format(indent + INDENT, xstream_escape(width))
                           for width in value]
            self.lines.append(indent + '</float-array>')
        elif isinstance(value, ElementList):
            self.element_list(value, depth)
        elif isinstance(value, list):
            list_id = self.take_id()
            if not value:
                self.lines.append('{}<list id="{}"/>'.format(indent, list_id))
                return
            self.lines.append('{}<list id="{}">'.format(indent, list_id))
            for element in value:
                if isinstance(element, str):
                    self.value(element, depth + 1)
                else:
                    element.to_xml(self, depth + 1)
            self.lines.append(indent + '</list>')
        else:
            value.to_xml(self, depth)

    def database(self, database, depth):
        """
        Writes a database, or a reference to the same database already
        written.
        """
        indent = INDENT * depth
        if database.key() in self.databases:
            self.lines.append('{}<{} reference="{}"/>'.format(indent, DATABASE_TAG,
                                                             self.databases[database.key()]))
            return
        database_id = self.next_id
        self.databases[database.key()] = database_id
        self.entries(DATABASE_TAG, [('name', database.name), ('schema', database.schema)],
                     depth)

    def element_list(self, elements, depth):
        """
        Writes the elements of a report: an unmodifiable list (two ids)
        holding the list (c), then a reference to that list.
        """
        indent = INDENT * depth
        self.lines.append('{}<UnmodifiableRandomAccessList id="{}" resolves-to="UnmodifiableList">'
                          .format(indent, self.take_id(2)))
        list_id = self.take_id()
        if elements:
            self.lines.append('{}<c class="list" id="{}">'.format(indent + INDENT, list_id))
            for element in elements:
                element.to_xml(self, depth + 2)
            self.lines.append(indent + INDENT + '</c>')
        else:
            self.lines.append('{}<c class="list" id="{}"/>'.format(indent + INDENT, list_id))
        self.lines.append('{}<list reference="{}"/>'.format(indent + INDENT, list_id))
        self.lines.append(indent + '</UnmodifiableRandomAccessList>')


class ReportReader():
    """
    Reads the XStream objects of a report file: the entries of an object and
    their values, the databases by id (for the references).
    """

    def __init__(self):
        """
        Starts with no database.
        """
        self.databases = {}

    def entries(self, element):
        """
        Returns the entries of an object: [(key, value)...] in the order of
        the file.
        """
        entries = []
        for entry in element:
            if entry.tag != 'entry' or len(entry) != 2 or entry[0].tag != 'string':
                raise ValueError('Unexpected <{}> in <{}>.'.format(entry.tag, element.tag))
            entries.append((entry[0].text or '', self.value(entry[1])))
        return entries

    def value(self, element):
        """
        Returns the value of an entry (see ReportWriter.value()).
        """
        tag = element.tag
        if tag == 'string':
            return element.text or ''
        if tag == 'int':
            return int(element.text)
        if tag == 'query':
            return QueryDefinition.from_element(element)
        if tag == DATABASE_TAG:
            return self.database(element)
        if tag == 'float-array':
            return FloatArray(child.text for child in element)
        if tag == 'UnmodifiableRandomAccessList':
            return ElementList(self.element(child) for child in element.find('c'))
        if tag == 'list':
            return [child.text or '' if child.tag == 'string' else self.element(child)
                    for child in element]
        if tag == 'report':
            entries = dict(self.entries(element))
            return ReportContent(entries.get('orientation'), list(entries.get('elements') or []),
                                 entries.get('size'), entries.get('filters'))
        raise ValueError('Unexpected <{}> in a report.'.format(tag))

    def element(self, element):
        """
        Returns a report element or a grid.
        """
        if element.tag == 'ReportElement':
            return ReportElement.from_element(element, self)
        if element.tag == 'Grid':
            return ReportGrid.from_element(element, self)
        raise ValueError('Unexpected report element <{}>.'.format(element.tag))

    def database(self, element):
        """
        Returns a database, or the database a reference points to.
        """
        reference = element.get('reference')
        if reference is not None:
            if reference not in self.databases:
                raise ValueError('Unknown database reference {}.'.format(reference))
            return self.databases[reference]
        entries = dict(self.entries(element))
        database = ReportDatabase(entries.get('name', ''), entries.get('schema', ''))
        self.databases[element.get('id')] = database
        return database


# ------------------------------ List of reports ------------------------------
class ReportDefinitionList():
    """
    The reports of a console export (Export Definitions), or a new list to
    import in the console (Import Definitions).

    >>> ReportDefinitionList()
    <ReportDefinitionList of 0 report(s)>
    """

    def __init__(self, xml=None):
        """
        :param: xml: The XML of the console export (bytes or text), or None
                     for an empty list.
        """
        self.reports = []
        if xml is not None:
            root = et.fromstring(xml)
            if root.tag != 'list':
                raise ValueError('Not a report definition file: <{}>.'.format(root.tag))
            reader = ReportReader()
            for element in root:
                if element.tag != 'OrionReport':
                    raise ValueError('Not a report definition: <{}>.'.format(element.tag))
                self.reports.append(ReportDefinition.from_element(element, reader))

    def __repr__(self):
        """
        Shows the number of reports.
        """
        return '<ReportDefinitionList of {} report(s)>'.format(len(self.reports))

    def __iter__(self):
        """
        Iterates over the reports.
        """
        return iter(self.reports)

    def __len__(self):
        """
        Returns the number of reports.
        """
        return len(self.reports)

    def get(self, name):
        """
        Returns the report of this name, or None.
        """
        for report in self.reports:
            if report.name == name:
                return report
        return None

    def add(self, report):
        """
        Adds a report at the end of the list.
        """
        report.check()
        self.reports.append(report)

    def remove(self, name):
        """
        Removes the reports of this name.
        """
        self.reports = [report for report in self.reports if report.name != name]

    def queries(self):
        """
        Returns the embedded queries of every report, as a QueryDefinitionList.
        """
        queries = QueryDefinitionList()
        queries.queries = [query for report in self.reports for query in report.queries()]
        return queries

    def get_xml_content_str(self):
        """
        Returns the file as the console exports it: XStream, two-space
        indentation, LF line ends, no XML declaration and no line end after
        the last line, the ids numbered from 1 in the order of the objects.
        """
        writer = ReportWriter()
        writer.lines.append('<list id="{}">'.format(writer.take_id()))
        for report in self.reports:
            report.to_xml(writer, 1)
        writer.lines.append('</list>')
        return '\n'.join(writer.lines)

    def get_xml_content(self):
        """
        Returns the file to import (UTF-8 bytes).
        """
        for report in self.reports:
            report.check()
        return self.get_xml_content_str().encode('utf-8')

    def check_server(self, epo):
        """
        Checks the embedded queries against an ePO server (read only): the
        tables and the columns (core.listTables, see
        QueryDefinitionList.check_server()), and the names of the saved
        queries (core.listQueries): importing a report imports its queries,
        and a query whose name exists is created as "<name> (imported)".

        :return: The problems found, one text per problem.
        """
        problems = self.queries().check_server(epo)
        saved = {item['name'] for item in epo.call('core.listQueries')}
        for report in self.reports:
            for query in report.queries():
                if query.name in saved:
                    problems.append('Report "{}": a saved query is named "{}": the import will '
                                    'create "{} (imported)".'.format(report.name, query.name,
                                                                     query.name))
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

    def to_markdown(self, title='Reports'):
        """
        Returns the reports in Markdown (see ReportDefinition.to_markdown()).

        >>> print(ReportDefinitionList().to_markdown())
        # Reports
        """
        parts = ['# ' + Policy.md_heading(title)]
        parts += [report.to_markdown() for report in self.reports]
        return '\n\n'.join(parts)
