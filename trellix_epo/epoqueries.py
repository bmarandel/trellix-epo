# -*- coding: utf-8 -*-
################################################################################
# Copyright (c) 2026 Benjamin Marandel - All Rights Reserved.
################################################################################

"""
This module defines EPOQueries, the query operations of EPOClient
(epo.queries): run a SQUID query built with squid.Query, list the saved
queries of Queries & Reports and run them, and read the console labels of
the columns (core.executeQuery, core.listQueries, core.listDatabases).

    query = Query('EPOLeafNode').select('NodeName', 'LastUpdate').where(
        older_than('LastUpdate', days=30))
    rows = epo.queries.run(query)                    # [{column: value}...]
    print(rows_to_markdown(rows, epo.queries.labels(query)))
    epo.queries.run('Inactive Agents')               # a saved query, by name or id
    epo.queries.run('Alerts', group='Change Control')  # a name used in two groups
    epo.queries.list(group='Agent Management')       # [SavedQuery...]
    result = epo.queries.run_report(report)          # a ReportDefinition
    result.save_to_file('report.md')                 # or report.json

Server behaviours (checked on ePO 5.10 Update 7):
- a saved query runs by id with its own columns, grouping and sort; an
  unknown id gives "Unable to locate query with ID='99,999'";
- a saved query shown as a chart or a summary table gives its grouped rows,
  not the table view: {"count": 140, "SCOR_EVENTS.HOST_NAME": "SRV01"}
  (a Boolean Pie Chart: {"count": 1, "BooleanPieChart_Alias.ChartColor":
  1}); QueryDefinition.to_query() gives the rows of the table view;
- 11 default queries have the same name in the groups Application Control
  and Change Control ("Alerts", "Top 10 Systems with Most Violations in the
  Last 7 Days"...), with different conditions: give the group;
- the queries of another database (TIE Server: TieServerSchema) fail with
  "The connection attempt failed." when that server is down;
- core.listQueries gives the condition as the console writes it
  (conditionSexp), not the SQUID: a saved query can't be changed or copied
  with the Web API (no export, import or delete command);
- :output=verbose writes each column with its console label ("Label:
  value", a blank line between rows), used by labels().
"""

import copy
import datetime
import re

from .criteria import Criteria, display_type
from .epo import EPOError
from .querydefinitions import table_columns, where_squid
from .reportdefinitions import QUERY_CHART, QUERY_TABLE, ReportResult
from .squid import Condition, Expression, Query, SavedQuery, squid_format, typed_rows

# The column of the system id in a query on EPOLeafNode (returned by
# core.executeQuery although core.listTables doesn't mark it selectable).
ID_COLUMN = 'EPOComputerProperties.ParentID'

# The columns of the system name in the rows of a saved query on the
# systems (Solidcore Agent License Report has ComputerName only).
NAME_COLUMNS = ('EPOLeafNode.NodeName', 'EPOComputerProperties.ComputerName')


class EPOQueries():
    """
    The query operations of an EPOClient (epo.queries).
    """

    def __init__(self, epo):
        """
        :param: epo: The EPOClient.
        """
        self.epo = epo
        self._tables = None

    def __repr__(self):
        """
        Shows the server.
        """
        return '<EPOQueries of {!r}>'.format(self.epo)

    def tables(self, refresh=False):
        """
        Returns the tables of the server (core.listTables, read once):
        {target: {'columns': {column: SQUID column type}, 'related':
        [targets]}}.

        :param: refresh: Read them again (after an extension install).
        """
        if self._tables is None or refresh:
            self._tables = {
                item['target']: {'columns': table_column_types(item.get('columns') or ''),
                                 'related': sorted(table_columns(item.get('relatedTables') or
                                                                 ''))}
                for item in self.epo.call('core.listTables')}
        return self._tables

    def column_types(self):
        """
        Returns the SQUID type of every column of the server: {"Table.Column":
        type} (int, string, timestamp, enum, ipv6...), for typed rows
        (squid.typed_rows()).

        Example: epo.queries.column_types()['EPOLeafNode.LastUpdate'] gives
        'timestamp'.
        """
        return {'{}.{}'.format(target, column): column_type
                for target, table in self.tables().items()
                for column, column_type in table['columns'].items()}

    def list(self, search_text='', group=None):
        """
        Returns the saved queries the user can see (core.listQueries),
        whose name or description contains the text (case insensitive).

        Example: epo.queries.list(group='Agent Management').

        :param: group: Keep a query group (case insensitive).
        """
        text = search_text.lower()
        return [query for query in (SavedQuery.from_json(item)
                                    for item in self.epo.call('core.listQueries'))
                if (text in query.name.lower() or text in query.description.lower()) and
                (group is None or query.group.lower() == group.lower())]

    def get(self, query, group=None):
        """
        Returns a saved query by name (case sensitive) or id, or None.

        Example: epo.queries.get('Inactive Agents'),
        epo.queries.get('Alerts', group='Change Control').

        :param: group: The query group (case insensitive), needed when
                       several groups have a query of that name.
        :raises: ValueError: Several queries of that name and no group.
        """
        queries = self.list(group=group)
        found = [item for item in queries
                 if (item.id == query if isinstance(query, int) else item.name == query)]
        if not found and isinstance(query, str):
            # Some default query names end with blanks on the server (e.g.
            # "Endpoint Security: Client Interface Logon Audit Log   ", ePO 5.10
            # Update 7): a name given without them still finds the query.
            found = [item for item in queries if item.name.strip() == query.strip()]
        if len(found) > 1:
            raise ValueError('Several queries are named "{}" (groups: {}): give the group.'.format(
                query, ', '.join(item.group for item in found)))
        return found[0] if found else None

    def require(self, query, group=None):
        """
        Returns a saved query by name, id or SavedQuery, or raises ValueError.

        Example: epo.queries.require(41).

        :param: group: The query group, see get().
        """
        if isinstance(query, SavedQuery):
            return query
        found = self.get(query, group)
        if found is None:
            raise ValueError('Unknown query: {}{}.'.format(
                query, ' in the group {}'.format(group) if group else ''))
        return found

    def run(self, query, database=None, group=None, typed=False):
        """
        Runs a query and returns its rows ({"Table.Column": value}, plus
        "count" for a grouped query: a saved chart or summary table gives
        its grouped rows). The server sends all the rows at once, without
        a limit (26280 rows of EPOEvents in one answer on the lab): for a
        big table use top() or iter_rows().

        Example: epo.queries.run(Query('EPOLeafNode').select('NodeName')),
        epo.queries.run('Inactive Agents', typed=True).

        :param: query: A Query, or a saved query (name, id or SavedQuery).
        :param: database: The registered database of a saved query of
                          another database type (core.listDatabases).
        :param: group: The group of a saved query, see get().
        :param: typed: The values as Python and the console show them
                       (squid.typed_rows(): dates as datetimes, booleans,
                       IPv4 addresses, the labels of the codes), with the
                       column types of core.listTables (read once).
        """
        if isinstance(query, Query):
            rows = self.epo.call('core.executeQuery', **query.params())
        else:
            saved = self.require(query, group)
            rows = self.epo.call('core.executeQuery', queryId=saved.id, database=database)
        return typed_rows(rows, self.column_types()) if typed else rows

    def iter_rows(self, query, page_size=5000, key=None, typed=False):
        """
        Runs a query on a big table page by page and yields its rows: each
        page is the next page_size rows by the key column ("top" and "gt"
        on the key, sorted by it), so that the server and the client never
        hold the whole table (EPOEvents: 26280 rows in 6 pages of 5000 on
        the lab, faster than one answer).

        Example: for row in epo.queries.iter_rows(Query('EPOEvents').select(
        'DetectedUTC', 'ThreatName')): ...

        :param: query: A Query without order, group, count, top or distinct
                       (the pages are sorted by the key); the key column is
                       added to its columns when missing (and removed from
                       the rows yielded).
        :param: page_size: The rows per page.
        :param: key: The key column of the target ("Table.Column" or a
                     column of the target), unique and increasing; default:
                     the AutoID of the target.
        :param: typed: Typed values, see run().
        :raise: ValueError: A query with an order, a group, a count, a top or
                            distinct, a target without a key column.
        """
        if query.orders or query.groups or query.counted or query.limit is not None or \
                query.unique:
            raise ValueError('iter_rows() sorts the pages by the key: the query must have no '
                             'order, group, count, top or distinct.')
        key = key or '{}.AutoID'.format(query.target)
        key = key if '.' in key else '{}.{}'.format(query.target, key)
        if key not in self.column_types():
            raise ValueError('Unknown key column {}: give the key (a unique, increasing column).'
                             .format(key))
        added = bool(query.columns) and key not in [
            column if '.' in column else '{}.{}'.format(query.target, column)
            for column in query.columns]
        last = None
        while True:
            page = copy.copy(query)
            page.columns = list(query.columns) + ([key] if added else [])
            page.conditions = list(query.conditions)
            page.orders, page.limit = [(key, False)], page_size
            if last is not None:
                page.conditions.append(Condition('gt', key, last))
            rows = self.epo.call('core.executeQuery', **page.params())
            if rows:
                last = rows[-1][key]
            for row in (typed_rows(rows, self.column_types()) if typed else rows):
                if added:
                    # The key was added for the pages only.
                    row = dict(row)
                    row.pop(key, None)
                yield row
            if len(rows) < page_size:
                return

    def labels(self, query, database=None, group=None):
        """
        Returns the console labels of the columns of a query: {"Table.Column":
        label}, read from one row with :output=verbose ({} when the query
        has no row).

        Example: epo.queries.labels(query) gives {'EPOLeafNode.NodeName':
        'System Name', ...}.

        :param: group: The group of a saved query, see get().
        """
        if isinstance(query, Query):
            # One row is enough to read the labels.
            probe = copy.copy(query)
            probe.limit = 1
            params = probe.params()
            rows = self.epo.call('core.executeQuery', **params)
            text = self.epo.call('core.executeQuery', output='verbose', **params)
        else:
            saved = self.require(query, group)
            rows = self.epo.call('core.executeQuery', queryId=saved.id, database=database)[:1]
            text = self.epo.call('core.executeQuery', queryId=saved.id, database=database,
                                 output='verbose')
        return verbose_labels(rows, text)

    def run_report(self, report, labels=True, now=None, parameters=None,
                   tz=datetime.timezone.utc):
        """
        Runs the queries of a report and returns its data (ReportResult, to
        write as JSON or Markdown). The Web API can't run a report: each
        query of the report runs as the saved query of the same name and
        target on the server, by id (core.executeQuery queryId): the rows
        of a table, the grouped rows of a chart, as the server gives them
        (the charts are not drawn; a Boolean Pie Chart gives "count" and
        BooleanPieChart_Alias.ChartColor, 1 for the rows matching its green
        criteria, written under its Markdown table). A query the server
        doesn't have is not run (its item gets an "error"): import the
        report in the console (Import Definitions) imports its queries too,
        then run it again.

        Runtime Parameters (parameters): as the server does for a report
        run, the criteria of a column apply to each query whose target is
        the table of the column or one of its related tables (core
        .listTables), joined to its condition with "and". A query shown as
        a table then runs as the definition of the report with the criteria
        (by id, the server ignores an added condition); another display (a
        chart, a summary table) runs by id, unfiltered, its item listing
        the parameters as not applied (the library doesn't group rows). The Runtime
        Parameters the report declares without a value are listed as not
        applied.

        Calls: core.listQueries, core.listTables with parameters,
        core.listDatabases when a query is of another database, then
        core.executeQuery per query (two with the labels: the console
        labels of the columns, read with :output=verbose, for the Markdown
        table).

        Example: epo.queries.run_report(report, parameters={
        'EPOComputerProperties.OSPlatform': '( where ( eq '
        'EPOComputerProperties.OSPlatform "Server" ) )'}).save_to_file('r.md').

        :param: report: The ReportDefinition.
        :param: labels: Read the console labels of the columns.
        :param: now: The time of the run (datetime), now when None.
        :param: parameters: {column: criteria}, the criteria of a column as
                            a criteria.Criteria, a SQUID text "( where ...
                            )", a squid condition (eq(...)) or the XML of
                            the console criteria builder (the values as the
                            console types them, typed by the column types of
                            core.listTables); its conditions are on that
                            column.
        :param: tz: The time zone of the ePO server (its operating system),
                    for the dates of an XML criteria.
        :raise: ValueError: A criteria the console builder can't show, or a
                            condition on another column.
        """
        saved = self.list()
        databases = None
        tables = self.tables() if parameters else {}
        filters = {column: _runtime_criteria(column, value, tables, tz)
                   for column, value in (parameters or {}).items()}
        run_at = (now or datetime.datetime.now()).strftime('%Y-%m-%d %H:%M')
        items, all_labels, notes = [], {}, {}
        for element in report.flat_elements():
            item = {'type': element.type}
            if element.type in (QUERY_CHART, QUERY_TABLE) and element.query is not None:
                query = element.query
                item['query'] = query.name
                applied = [column for column in filters
                           if _applies_to(column, query.target, tables)]
                # Only a query shown as a table (a new definition has no display).
                filtered = bool(applied) and query.summary.get('orion.query.type', 'table.table') \
                    == 'table.table'
                found = [one for one in saved if one.name == query.name and
                         one.target == query.target]
                database = None
                if len(found) == 1 and found[0].database_type or filtered and '.' in query.target:
                    databases = self.databases() if databases is None else databases
                    kind = found[0].database_type if len(found) == 1 and \
                        found[0].database_type else query.target.split('.')[0]
                    names = [name for name, one_kind in databases.items() if one_kind == kind]
                    database = names[0] if len(names) == 1 else None
                if len(found) == 1:
                    item.update(queryId=found[0].id, group=found[0].group)
                if filtered:
                    # The table view of the report definition, filtered.
                    run = query.to_query()
                    run.database = database
                    run.where(*[Expression(squid_format(filters[column].tree()[1]))
                                for column in applied])
                    item['runtimeParameters'] = {column: filters[column].to_squid()
                                                 for column in applied}
                    try:
                        item['rows'] = self.epo.call('core.executeQuery', **run.params())
                        if labels and item['rows']:
                            all_labels[len(items)] = self.labels(run)
                    except EPOError as error:
                        item.pop('rows', None)
                        item['error'] = str(error)
                elif not found:
                    item['error'] = ('Query not saved on the server: import the queries of the '
                                     'report (Import Definitions) to run it.')
                elif len(found) > 1:
                    item['error'] = 'Several saved queries of that name (groups: {}).'.format(
                        ', '.join(one.group for one in found))
                else:
                    one = found[0]
                    if applied:
                        item['runtimeParametersNotApplied'] = applied
                    try:
                        item['rows'] = self.epo.call('core.executeQuery', queryId=one.id,
                                                     database=database)
                        if labels and item['rows']:
                            all_labels[len(items)] = verbose_labels(item['rows'], self.epo.call(
                                'core.executeQuery', queryId=one.id, database=database,
                                output='verbose'))
                    except EPOError as error:
                        item.pop('rows', None)
                        item['error'] = str(error)
                green = query.summary.get('bool.green.criteria')
                if query.summary.get('orion.query.type') == 'pie.bool' and green:
                    # BooleanPieChart_Alias.ChartColor: no label on the server.
                    notes[len(items)] = ('ChartColor 1: the rows matching the green criteria '
                                         '{}; 0: the others.'.format(where_squid(green)))
            elif element.type == 'staticText':
                item['text'] = (element.get('text') or '').replace('{datetime}', run_at)
                item['fontSize'] = element.get('fontSize')
            items.append(item)
        return ReportResult(report.name, report.description or '', run_at, items, all_labels,
                            notes, [column for column in report.runtime_columns()
                                    if column not in filters],
                            {column: criteria.to_squid() for column, criteria in filters.items()})

    def system_ids(self, query, group=None):
        """
        Returns the ids of the systems of a query, as the system chooser of
        the console (New Deployment > Select Systems > Queries) gives them:
        the query runs once and the list doesn't follow it afterwards.

        - a squid.Query on EPOLeafNode: its system ids (the column
          EPOComputerProperties.ParentID is added), exact;
        - a saved query (name, id or SavedQuery) on EPOLeafNode shown as a
          table (the queries the console offers there): its rows give
          system names (EPOLeafNode.NodeName or
          EPOComputerProperties.ComputerName), resolved with one
          system.find. A name in as many rows as systems of that name gives
          them all ("Duplicate Systems Names"); else the name is ambiguous
          and ValueError is raised rather than a guess.

        Example: epo.deployments.create(NewDeployment('Platform',
        epo.queries.system_ids('Inactive Agents'), ['ENDP_GS_1070'])).

        :param: group: The group of a saved query, see get().
        :raise: ValueError: Not a query on the systems, no system name in its
                            rows, or an ambiguous name.
        """
        if isinstance(query, Query):
            if query.target != 'EPOLeafNode':
                raise ValueError('The query is not on the systems (EPOLeafNode): {}.'.format(
                    query.target))
            probe = copy.copy(query)
            probe.columns = list(query.columns) + [ID_COLUMN]
            rows = self.epo.call('core.executeQuery', **probe.params())
            return sorted({row[ID_COLUMN] for row in rows if row.get(ID_COLUMN) is not None})
        saved = self.require(query, group)
        if saved.target != 'EPOLeafNode':
            raise ValueError('The query "{}" is not on the systems (EPOLeafNode): {}.'.format(
                saved.name, saved.target))
        rows = self.epo.call('core.executeQuery', queryId=saved.id)
        column = next((name for name in NAME_COLUMNS if rows and name in rows[0]), None)
        if rows and column is None:
            raise ValueError('The query "{}" gives no system name ({}): a chart or another '
                             'column.'.format(saved.name, ' or '.join(NAME_COLUMNS)))
        wanted = {}
        for row in rows:
            name = (row.get(column) or '').lower()
            wanted[name] = wanted.get(name, 0) + 1
        systems = {}
        for system in self.epo.systems.find():
            systems.setdefault(system.name.lower(), []).append(system.id)
        ids = []
        for name, count in wanted.items():
            found = systems.get(name, [])
            if not found:
                raise ValueError('Unknown system in the query "{}": {}.'.format(saved.name, name))
            if len(found) != count:
                raise ValueError('The name {} of the query "{}" is used by {} systems (ids {}) '
                                 'for {} row(s): give the systems.'.format(
                                     name, saved.name, len(found),
                                     ', '.join(str(item) for item in found), count))
            ids += found
        return sorted(ids)

    def databases(self):
        """
        Returns the registered databases: {name: database type} ('' for the
        ePO database).

        Example: epo.queries.databases() gives {'ePO': '', 'TIE Server ...':
        'TieServerSchema'}.
        """
        return {item['name']: item.get('databaseType') or ''
                for item in self.epo.call('core.listDatabases')}


def verbose_labels(rows, text):
    """
    Returns the console labels of the columns of a query ({column: label})
    from its :output=verbose answer: the first row is "Label: value" lines,
    the rows separated by a blank line (CRLF line ends); {} when there is no
    row or the labels don't match the columns.

    >>> verbose_labels([{'EPOLeafNode.NodeName': 'PC01'}], 'System Name: PC01\\r\\n\\r\\n')
    {'EPOLeafNode.NodeName': 'System Name'}
    """
    if not rows:
        return {}
    first = text.replace('\r\n', '\n').strip().split('\n\n')[0].splitlines()
    labels = [line.split(':', 1)[0].strip() for line in first if ':' in line]
    return dict(zip(rows[0], labels)) if len(labels) == len(rows[0]) else {}


def table_column_types(text):
    """
    Returns the SQUID column types of a table of core.listTables (its
    "columns" text: a header, a line of dashes, then "name type ..." per
    column).

    >>> table_column_types('Name  Type\\n----  ----\\nAutoID  int\\nNodeName  string\\n')
    {'AutoID': 'int', 'NodeName': 'string'}
    """
    lines = text.splitlines()
    for index, line in enumerate(lines):
        if re.match(r'\s*-+(\s|$)', line):
            return {line.split()[0]: line.split()[1] for line in lines[index + 1:]
                    if len(line.split()) > 1}
    return {}


def _applies_to(column, target, tables):
    """
    Tells whether a Runtime Parameter on a column applies to a query of a
    target, as the server does: the table of the column is the target or a
    related table of it, and has the column.

    >>> tables = {'EPOLeafNode': {'columns': {'NodeName': 'string'},
    ...                           'related': ['EPOComputerProperties']},
    ...           'EPOComputerProperties': {'columns': {'OSType': 'string'}, 'related': []}}
    >>> _applies_to('EPOComputerProperties.OSType', 'EPOLeafNode', tables)
    True
    >>> _applies_to('EPOLeafNode.NodeName', 'EPOComputerProperties', tables)
    False
    """
    table, _, name = column.rpartition('.')
    if table != target and table not in tables.get(target, {}).get('related', []):
        return False
    return name in tables.get(table, {}).get('columns', {})


def _runtime_criteria(column, value, tables, tz):
    """
    Returns the criteria of a Runtime Parameter (criteria.Criteria, SQUID
    text, squid condition or criteria builder XML), checked: conditions on
    that column only.

    >>> _runtime_criteria('A.B', '( where ( eq A.B 1 ) )', {}, None)
    <Criteria ( where ( eq A.B 1  ) )>
    >>> _runtime_criteria('A.B', '( where ( eq A.C 1 ) )', {}, None)
    Traceback (most recent call last):
    ValueError: Runtime Parameter A.B: condition on A.C.
    """
    if isinstance(value, Criteria):
        criteria = value
    elif hasattr(value, 'squid'):
        criteria = Criteria.from_squid('(where {})'.format(value.squid()))
    elif str(value).lstrip().startswith('<'):
        def resolve(key, operator):
            """
            Returns the display type of a column from the server tables.
            """
            table, _, name = key.rpartition('.')
            return display_type(tables.get(table, {}).get('columns', {}).get(name, 'string'),
                                operator)
        criteria = Criteria.from_xml(value, resolve, tz)
    else:
        criteria = Criteria.from_squid(value)
    for condition in criteria:
        if condition.key != column:
            raise ValueError('Runtime Parameter {}: condition on {}.'.format(column, condition.key))
    if not len(criteria):
        raise ValueError('Runtime Parameter {}: no condition.'.format(column))
    return criteria

