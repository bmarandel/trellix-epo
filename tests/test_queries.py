"""
SQUID queries and saved queries (trellix_epo.squid, trellix_epo.epoqueries),
without a server.

Fixtures of the ePO 5.10 Update 7 lab: saved_queries.json is
core.listQueries (361 queries), query_inactive_agents.json and
query_inactive_agents_verbose.txt the run of the saved query 41 "Inactive
Agents" (JSON and :output=verbose), query_databases.json core.listDatabases.
"""

import datetime
import doctest
import json
import urllib.parse
from pathlib import Path

import pytest

from trellix_epo import squid as module
from trellix_epo import epoqueries as operations
from trellix_epo import EPOClient
from trellix_epo.squid import (Query, Condition, Logic, SavedQuery, and_, contains, eq, is_blank, ne,
                               newer_than, not_, older_than, or_, rows_to_markdown,
                               saved_queries_to_markdown, starts_with)

FIXTURES = Path(__file__).parent / 'fixtures'
SAVED = (FIXTURES / 'saved_queries.json').read_text(encoding='utf-8')
INACTIVE = (FIXTURES / 'query_inactive_agents.json').read_text(encoding='utf-8')
VERBOSE = (FIXTURES / 'query_inactive_agents_verbose.txt').read_text(encoding='utf-8')
DATABASES = (FIXTURES / 'query_databases.json').read_text(encoding='utf-8')


def ok(text):
    """
    Returns the answer of the server for a text.
    """
    return 'OK:\r\n' + text


class FakeServer(EPOClient):
    """
    EPOClient whose server is a list of answers; the requests are kept in
    self.requests as (command, form fields).
    """

    def __init__(self, *answers):
        """
        :param: answers: The raw answers of the server, in order.
        """
        super(FakeServer, self).__init__('https://epo.example.com:8443', 'admin', 'secret')
        self.answers = list(answers)
        self.requests = []

    def _send(self, request):
        """
        Records the request (with the :output of the URL) and returns the next answer.
        """
        url = urllib.parse.urlsplit(request.full_url)
        fields = dict(urllib.parse.parse_qsl(request.data.decode('utf-8')))
        fields.update(urllib.parse.parse_qsl(url.query))
        self.requests.append((url.path.split('/remote/')[1], fields))
        return self.answers.pop(0)


def test_docstring_examples():
    result = doctest.testmod(module)
    assert result.attempted >= 30 and result.failed == 0
    assert doctest.testmod(operations).failed == 0


def test_query_builder():
    query = (Query('EPOLeafNode').select('NodeName', 'EPOComputerProperties.OSType')
             .where(eq('ManagedState', 1), or_(contains('EPOComputerProperties.OSType', 'Server'),
                                               starts_with('NodeName', 'W')))
             .where(not_(is_blank('EPOComputerProperties.UserProperty1')))
             .order('NodeName').order('LastUpdate', desc=True).top(5).join('EPOProductProperties'))
    assert query.params() == {
        'target': 'EPOLeafNode',
        'select': '(select (top 5) EPOLeafNode.NodeName EPOComputerProperties.OSType)',
        'where': '(and (eq EPOLeafNode.ManagedState 1) (or (contains EPOComputerProperties.OSType '
                 '"Server") (startsWith EPOLeafNode.NodeName "W")) (not (isBlank '
                 'EPOComputerProperties.UserProperty1)))',
        'order': '(order (asc EPOLeafNode.NodeName) (desc EPOLeafNode.LastUpdate))',
        'joinTables': 'EPOProductProperties'}
    assert Query('EPOLeafNode').params() == {'target': 'EPOLeafNode'}
    assert Query('TieServerSchema.certificate_rep_summary', database='TIE').params() == {
        'target': 'TieServerSchema.certificate_rep_summary', 'database': 'TIE'}
    assert Query('TieServerSchema.x').select('a').params()['select'] == '(select x.a)'


def test_conditions():
    assert ne('A.B', 'x"y').squid() == '(ne A.B "x\\"y")'
    assert newer_than('A.B', days=0.5).squid() == '(newerThan A.B 43200000)'
    assert eq('A.B', False).squid() == '(eq A.B 0)'
    assert Condition('hasTag', 'EPOLeafNode.AppliedTags', 7).squid() == \
        '(hasTag EPOLeafNode.AppliedTags 7)'
    with pytest.raises(ValueError, match='Give days or milliseconds'):
        older_than('A.B')
    with pytest.raises(ValueError, match='not takes one condition'):
        Logic('not', eq('A', 1), eq('B', 2))
    with pytest.raises(ValueError, match='and takes at least one condition'):
        and_()


def test_run_a_query():
    epo = FakeServer(ok('[{"EPOLeafNode.NodeName": "PC01"}]'))
    query = Query('EPOLeafNode').select('NodeName').where(eq('ManagedState', 1))
    assert epo.queries.run(query) == [{'EPOLeafNode.NodeName': 'PC01'}]
    assert epo.requests[0] == ('core.executeQuery', {
        'target': 'EPOLeafNode', 'select': '(select EPOLeafNode.NodeName)',
        'where': '(eq EPOLeafNode.ManagedState 1)', ':output': 'json'})
    # epo.query() takes a Query too.
    epo = FakeServer(ok('[]'))
    assert epo.query(query) == [] and epo.requests[0][1]['target'] == 'EPOLeafNode'


def test_saved_queries():
    epo = FakeServer(*[ok(SAVED)] * 4)
    queries = epo.queries.list()
    assert len(queries) == 361
    inactive = epo.queries.get('Inactive Agents')
    assert (inactive.id, inactive.group, inactive.target) == (41, 'Agent Management', 'EPOLeafNode')
    assert inactive.condition.startswith('(Last Communication Is not within the last 1 Months')
    assert len(epo.queries.list(group='agent management')) == 12
    assert {query.database_type for query in epo.queries.list('TIE')} >= {'TieServerSchema'}
    with pytest.raises(ValueError, match='Unknown query: Nope'):
        FakeServer(ok(SAVED)).queries.require('Nope')


def test_saved_query_name_in_two_groups():
    # "Alerts" exists in Application Control and Change Control.
    name = 'Top 10 Systems with Most Violations in the Last 7 Days'
    with pytest.raises(ValueError, match='Several queries are named .* give the group'):
        FakeServer(ok(SAVED)).queries.get(name)
    epo = FakeServer(ok(SAVED), ok(SAVED))
    application, change = (epo.queries.get(name, group=group)
                           for group in ('Application Control', 'change control'))
    assert (application.group, change.group) == ('Application Control', 'Change Control')
    assert application.id != change.id
    with pytest.raises(ValueError, match='Unknown query: Inactive Agents in the group Change Control'):
        FakeServer(ok(SAVED)).queries.require('Inactive Agents', 'Change Control')
    epo = FakeServer(ok(SAVED), ok('[{"count": 140, "SCOR_EVENTS.HOST_NAME": "PC01"}]'))
    assert epo.queries.run(name, group='Change Control')[0]['count'] == 140
    assert epo.requests[1] == ('core.executeQuery', {'queryId': str(change.id), ':output': 'json'})


def test_run_a_saved_query_and_labels():
    epo = FakeServer(ok(SAVED), ok(INACTIVE))
    rows = epo.queries.run('Inactive Agents')
    assert epo.requests[1] == ('core.executeQuery', {'queryId': '41', ':output': 'json'})
    assert [row['EPOLeafNode.NodeName'] for row in rows] == ['ubuntud01', 'W2022CORE']
    epo = FakeServer(ok(INACTIVE), ok(VERBOSE))
    labels = epo.queries.labels(SavedQuery(41, 'Inactive Agents'))
    assert labels == {'EPOLeafNode.NodeName': 'System Name',
                      'EPOComputerProperties.IPV6': 'IP address',
                      'EPOComputerProperties.UserName': 'User Name',
                      'EPOLeafNode.LastUpdate': 'Last Communication'}
    assert epo.requests[1][1][':output'] == 'verbose'
    text = rows_to_markdown(rows, labels, 'Inactive Agents')
    assert text.splitlines()[2] == '| System Name | IP address | User Name | Last Communication |'
    # A Query is read with (top 1) for its labels; no row gives no label.
    epo = FakeServer(ok('[]'), ok(''))
    assert epo.queries.labels(Query('EPOLeafNode').select('NodeName')) == {}
    assert epo.requests[0][1]['select'] == '(select (top 1) EPOLeafNode.NodeName)'


def test_databases_and_markdown():
    assert FakeServer(ok(DATABASES)).queries.databases() == {
        'ePO': '', 'TIE Server 192.168.100.21': 'TieServerSchema'}
    queries = [SavedQuery.from_json(item) for item in json.loads(SAVED)]
    text = saved_queries_to_markdown(queries)
    assert text.count('\n') == 3 + 361
    assert '| Agent Management | Inactive Agents | 41 | EPOLeafNode |' in text
    assert rows_to_markdown([], title='Empty').endswith('*No rows.*')


def test_run_report():
    # ePO Summary Report: its 4 queries are saved queries of the lab.
    from trellix_epo import ReportDefinitionList
    import datetime
    report = ReportDefinitionList(
        (FIXTURES / 'reports_epo_summary.xml').read_bytes()).reports[0]
    epo = FakeServer(ok(SAVED), ok('[]'), ok('[{"count": 3, "EPOEvents.ReceivedUTC": "2026-10-19"}]'),
                     ok('count: 3\r\nEvent Received Time: 2026-10-19\r\n\r\n'), ok('[]'),
                     ok(INACTIVE), ok(VERBOSE))
    result = epo.queries.run_report(report, now=datetime.datetime(2026, 10, 19, 21, 30))
    commands = [command for command, _ in epo.requests]
    assert commands == ['core.listQueries'] + ['core.executeQuery'] * 6
    assert epo.requests[1][1] == {'queryId': '19', ':output': 'json'}
    assert epo.requests[3][1][':output'] == 'verbose'
    items = result.elements
    assert items[0] == {'type': 'staticText', 'text': 'ePO Summary', 'fontSize': '14'}
    assert items[1] == {'type': 'queryChart', 'query': 'Malware Detection History', 'queryId': 19,
                        'group': 'Detections and Compliance', 'rows': []}
    assert items[2]['rows'] == [{'count': 3, 'EPOEvents.ReceivedUTC': '2026-10-19'}]
    assert items[-1]['query'] == 'Inactive Agents' and len(items[-1]['rows']) == 2
    # JSON: the rows of the server, untouched.
    data = json.loads(result.to_json())
    assert data['report'] == 'ePO Summary Report' and data['runAt'] == '2026-10-19 21:30'
    assert data['elements'][-1]['rows'] == json.loads(INACTIVE)
    # Markdown: a table per query, the console labels as headers.
    text = result.to_markdown()
    assert text.startswith('# ePO Summary Report\n\nA report showing a high-level summary')
    assert '### Malware Detection History\n\nNo data.' in text
    assert '| count | Event Received Time |' in text
    assert '| System Name |' in text and '| ubuntud01 |' in text
    assert '\n---\n' in text
    # Agent Communication Summary is a Boolean Pie Chart: its green criteria under the table.
    assert 'ChartColor 1: the rows matching the green criteria (and (newerThan ' \
        'EPOLeafNode.LastUpdate 86400000) (version\\_ge ' in text
    assert 'ChartColor' not in result.to_json()
    assert repr(result) == "<ReportResult 'ePO Summary Report': 4 query(ies) run, 0 not run>"
    assert 'runtimeParametersNotApplied' not in data and 'not applied' not in text


def test_run_report_runtime_parameters_not_applied():
    from trellix_epo import QueryDefinition, ReportDefinition, ReportElement
    report = ReportDefinition('R', elements=[ReportElement.page_break()],
                              filters=['queryChart:::EPOComputerProperties.OSType'])
    result = FakeServer(ok(SAVED)).queries.run_report(report)
    assert result.to_dict()['runtimeParametersNotApplied'] == ['EPOComputerProperties.OSType']
    assert 'Runtime parameters of the report, not applied: EPOComputerProperties.OSType.' in \
        result.to_markdown()


def test_run_report_runtime_parameters():
    # ePO Summary Report with a parameter on EPOComputerProperties.OSPlatform:
    # a related table of EPOLeafNode (core.listTables), not of EPOEvents.
    from trellix_epo import ReportDefinitionList
    report = ReportDefinitionList(
        (FIXTURES / 'reports_epo_summary.xml').read_bytes()).reports[0]
    tables = (FIXTURES / 'query_tables.json').read_text(encoding='utf-8')
    epo = FakeServer(ok(SAVED), ok(tables), ok('[]'), ok('[]'), ok('[]'),
                     ok(INACTIVE), ok(INACTIVE), ok(VERBOSE))
    result = epo.queries.run_report(report, parameters={
        'EPOComputerProperties.OSPlatform': eq('EPOComputerProperties.OSPlatform', 'Server')})
    commands = [command for command, _ in epo.requests]
    assert commands == ['core.listQueries', 'core.listTables'] + ['core.executeQuery'] * 6
    # The EPOEvents charts run by id, untouched; the Boolean Pie Chart by id,
    # the parameter listed as not applied.
    assert epo.requests[2][1]['queryId'] == '19' and epo.requests[4][1]['queryId'] == '45'
    items = result.elements
    assert 'runtimeParametersNotApplied' not in items[1]
    assert items[4]['runtimeParametersNotApplied'] == ['EPOComputerProperties.OSPlatform']
    # The table: the definition of the report, its condition and the parameter.
    params = epo.requests[5][1]
    assert 'queryId' not in params and params['target'] == 'EPOLeafNode'
    assert params['where'].startswith('(and (') and \
        params['where'].endswith('(eq EPOComputerProperties.OSPlatform "Server"))')
    assert items[-1]['runtimeParameters'] == {
        'EPOComputerProperties.OSPlatform': '( where ( eq EPOComputerProperties.OSPlatform '
                                            '"Server" ) )'}
    assert items[-1]['queryId'] == 41 and len(items[-1]['rows']) == 2
    data = result.to_dict()
    assert data['runtimeParameters'] == items[-1]['runtimeParameters']
    assert 'runtimeParametersNotApplied' not in data
    text = result.to_markdown()
    assert 'Runtime parameter EPOComputerProperties.OSPlatform: `( where ( eq ' in text
    assert '> Runtime parameters not applied (chart or summary, run by id): ' \
        'EPOComputerProperties.OSPlatform.' in text
    assert '| System Name |' in text


def test_run_report_runtime_parameter_forms():
    from trellix_epo import Criteria, QueryDefinition, ReportDefinition, ReportElement
    tables = (FIXTURES / 'query_tables.json').read_text(encoding='utf-8')
    table = QueryDefinition('Claude - Not saved', 'EPOLeafNode', ['NodeName'])
    report = ReportDefinition('R', elements=[ReportElement.query_table(table)],
                              filters=['queryTable:::EPOLeafNode.LastUpdate',
                                       'queryTable:::EPOLeafNode.NodeName'])
    # The XML of the criteria builder, typed by the column types of the
    # server (timestamp: a date in the time zone of the server); a query not
    # saved on the server runs too: the report has its definition.
    xml = ('<conditions><condition grouping=""><prop-key>EPOLeafNode.LastUpdate</prop-key>'
           '<op-key>olderThanAbsolute</op-key><value>2026:0:1:0:0</value></condition>'
           '</conditions>')
    epo = FakeServer(ok(SAVED), ok(tables), ok('[]'))
    result = epo.queries.run_report(report, labels=False, parameters={
        'EPOLeafNode.LastUpdate': xml},
        tz=datetime.timezone(datetime.timedelta(hours=1)))
    assert epo.requests[2][1]['where'] == '(olderThanAbsolute EPOLeafNode.LastUpdate 1767222000000)'
    assert result.elements[0]['rows'] == [] and 'error' not in result.elements[0]
    assert result.runtime_parameters == ['EPOLeafNode.NodeName']
    # A Criteria object, a SQUID text; refused: another column, a criteria
    # the console builder can't show.
    criteria = Criteria().add('EPOLeafNode.NodeName', 'startsWith', [module.SquidString("W")])
    epo = FakeServer(ok(SAVED), ok(tables), ok('[]'))
    epo.queries.run_report(report, labels=False, parameters={'EPOLeafNode.NodeName': criteria})
    assert epo.requests[2][1]['where'] == '(startsWith EPOLeafNode.NodeName "W")'
    with pytest.raises(ValueError, match='condition on EPOLeafNode.NodeName'):
        FakeServer(ok(SAVED), ok(tables)).queries.run_report(report, parameters={
            'EPOLeafNode.LastUpdate': '( where ( eq EPOLeafNode.NodeName "W" ) )'})
    with pytest.raises(ValueError, match='not supported by the console builder'):
        FakeServer(ok(SAVED), ok(tables)).queries.run_report(report, parameters={
            'EPOLeafNode.NodeName': '( where ( not ( eq EPOLeafNode.NodeName "W" ) ) )'})


def test_run_report_queries_not_run():
    from trellix_epo import QueryDefinition, ReportDefinition, ReportElement, ReportGrid
    edr = QueryDefinition('Claude - Not saved', 'EPOLeafNode', ['NodeName'])
    tie = QueryDefinition('TIE Used Malicious Files', 'TieServerSchema.fileJoined', ['x'])
    report = ReportDefinition('R', elements=[
        ReportGrid([ReportElement.query_chart(edr)]), ReportElement.query_table(tie),
        ReportElement.static_text('At {datetime}', font_size=8)])
    epo = FakeServer(ok(SAVED), ok(DATABASES),
                     'Error 0 :\r\nThe connection attempt failed.')
    result = epo.queries.run_report(report, labels=False)
    assert [command for command, _ in epo.requests] == [
        'core.listQueries', 'core.listDatabases', 'core.executeQuery']
    assert epo.requests[2][1]['queryId'] == '269' and epo.requests[2][1]['database'] == \
        'TIE Server 192.168.100.21'
    assert result.elements[0]['error'].startswith('Query not saved on the server')
    assert 'connection attempt failed' in result.elements[1]['error']
    assert result.elements[2]['text'].startswith('At 20')
    assert '> Not run: Query not saved on the server' in result.to_markdown()
    assert '#### ' not in result.to_markdown() and '### At 20' in result.to_markdown()
    # Two saved queries of the same name and target: not run.
    alerts = QueryDefinition('Alerts', 'SCOR_ALERTS', ['x'])
    epo = FakeServer(ok(SAVED))
    item = epo.queries.run_report(ReportDefinition('R', elements=[
        ReportElement.query_table(alerts)])).elements[0]
    assert item['error'].startswith('Several saved queries of that name (groups: ')


def test_system_ids_of_a_query():
    systems = (FIXTURES / 'systems.json').read_text(encoding='utf-8')
    # A SQUID query: the id column is added, the ids are exact.
    epo = FakeServer(ok('[{"EPOLeafNode.NodeName": "PC01", "EPOComputerProperties.ParentID": 7},'
                        ' {"EPOLeafNode.NodeName": "PC02", "EPOComputerProperties.ParentID": 5}]'))
    query = Query('EPOLeafNode').select('NodeName').where(eq('ManagedState', 1))
    assert epo.queries.system_ids(query) == [5, 7]
    assert epo.requests[0][1]['select'] == \
        '(select EPOLeafNode.NodeName EPOComputerProperties.ParentID)'
    assert query.columns == ['NodeName']
    with pytest.raises(ValueError, match='not on the systems'):
        epo.queries.system_ids(Query('EPOEvents'))
    # A saved query (Inactive Agents of the lab): its names resolved by system.find.
    epo = FakeServer(ok(SAVED), ok(INACTIVE), ok(systems))
    assert epo.queries.system_ids('Inactive Agents') == [5, 7]
    assert [command for command, _ in epo.requests] == ['core.listQueries', 'core.executeQuery',
                                                        'system.find']
    # Two systems of the same name: both when both rows are there, else refused.
    twins = json.loads(systems)
    twins.append(dict(twins[1], **{'EPOComputerProperties.ParentID': 99, 'EPOLeafNode.AutoID': 99}))
    name = twins[1]['EPOComputerProperties.ComputerName']
    two = json.dumps([{'EPOLeafNode.NodeName': name}] * 2)
    epo = FakeServer(ok(SAVED), ok(two), ok(json.dumps(twins)))
    assert epo.queries.system_ids('Inactive Agents') == sorted([twins[1].get(
        'EPOComputerProperties.ParentID') or twins[1]['EPOLeafNode.AutoID'], 99])
    one = json.dumps([{'EPOLeafNode.NodeName': name}])
    with pytest.raises(ValueError, match='is used by 2 systems'):
        FakeServer(ok(SAVED), ok(one), ok(json.dumps(twins))).queries.system_ids('Inactive Agents')
    # A chart on the systems gives no name.
    with pytest.raises(ValueError, match='gives no system name'):
        FakeServer(ok(SAVED), ok('[{"count": 5, "EPOLeafNode.AgentVersion": "5.8.7"}]')
                   ).queries.system_ids('Inactive Agents')
    with pytest.raises(ValueError, match='not on the systems'):
        FakeServer(ok(SAVED)).queries.system_ids('TIE Used Malicious Files')


# ------------------------------ Typed rows, pages (2026-10-24) ------------------------------
def test_typed_values():
    from trellix_epo.squid import typed_rows, typed_value, value_label
    from trellix_epo.squidenums import ENUMS
    assert len(ENUMS) == 80 and sum(len(columns) for columns in ENUMS.values()) == 322
    date = typed_value('EPOLeafNode.LastUpdate', '2025-12-19T00:34:39+01:00', 'timestamp')
    assert date.year == 2025 and date.utcoffset().total_seconds() == 3600
    assert typed_value('A.B', 'not a date', 'timestamp') == 'not a date'
    assert typed_value('EPOComputerProperties.IPV6', '0:0:0:0:0:FFFF:C0A8:64F5', 'ipv6') == \
        '192.168.100.245'
    assert typed_value('A.IP', 'FD00:0:0:0:0:0:0:5', 'ipv6') == 'FD00:0:0:0:0:0:0:5'
    assert typed_value('EPOEvents.ThreatHandled', 1, 'boolean') is True
    assert typed_value('EPOComputerProperties.IsPortable', 0, 'enum') == 'No'
    assert typed_value('EPOComputerProperties.IsPortable', 0, 'enum', labels=False) == 0
    assert typed_value('EPOComputerProperties.DefaultLangID', '0409', 'string_enum') == \
        'English (United States)'
    assert typed_value('SCOR_EVENTS.EVT_REPUTATION_SCORE', '0', 'scor_trust_level_enum') == \
        'Not Set'
    assert typed_value('SCOR_EVENTS.EVT_DENY_REASON_ID', '32', 'deny_reason_enum') == \
        'Application Control Policy - File banned by name'
    assert typed_value('EPOEvents.ThreatCategory', 'hip.file', 'threatcategory') == \
        'Access Protection'
    assert typed_value('A.V', '10007000020014066', 'productVersion2') == '10.7.20.14066'
    assert value_label('EPOProductEvents.Error', 999999) == 999999
    rows = typed_rows([{'EPOLeafNode.ManagedState': 1, 'count': 4, 'X.Unknown': 1}],
                      {'EPOLeafNode.ManagedState': 'enum'})
    assert rows == [{'EPOLeafNode.ManagedState': 'Managed', 'count': 4, 'X.Unknown': 1}]


def test_run_typed():
    tables = (FIXTURES / 'query_tables.json').read_text(encoding='utf-8')
    epo = FakeServer(ok(INACTIVE), ok(INACTIVE), ok(tables))
    query = Query('EPOLeafNode').select('NodeName', 'EPOComputerProperties.IPV6', 'LastUpdate')
    raw = epo.queries.run(query)
    typed = epo.queries.run(query, typed=True)
    assert [command for command, _ in epo.requests] == [
        'core.executeQuery', 'core.executeQuery', 'core.listTables']
    assert raw[0]['EPOLeafNode.LastUpdate'] != typed[0]['EPOLeafNode.LastUpdate']
    assert isinstance(typed[0]['EPOLeafNode.LastUpdate'], datetime.datetime)
    # The tables are read once.
    assert epo.queries.column_types()['EPOLeafNode.LastUpdate'] == 'timestamp'
    assert len(epo.requests) == 3
    assert 'EPOComputerProperties' in epo.queries.tables()['EPOLeafNode']['related']


def test_iter_rows():
    tables = (FIXTURES / 'query_tables.json').read_text(encoding='utf-8')
    page1 = json.dumps([{'EPOLeafNode.NodeName': 'PC0{}'.format(i), 'EPOLeafNode.AutoID': i}
                        for i in (1, 2)])
    page2 = json.dumps([{'EPOLeafNode.NodeName': 'PC03', 'EPOLeafNode.AutoID': 7}])
    epo = FakeServer(ok(tables), ok(page1), ok(page2))
    rows = list(epo.queries.iter_rows(Query('EPOLeafNode').select('NodeName')
                                      .where(eq('ManagedState', 1)), page_size=2))
    assert [row['EPOLeafNode.NodeName'] for row in rows] == ['PC01', 'PC02', 'PC03']
    assert all(list(row) == ['EPOLeafNode.NodeName'] for row in rows)   # the key removed
    first, second = epo.requests[1][1], epo.requests[2][1]
    assert first['select'] == '(select (top 2) EPOLeafNode.NodeName EPOLeafNode.AutoID)'
    assert first['order'] == '(order (asc EPOLeafNode.AutoID))'
    assert first['where'] == '(eq EPOLeafNode.ManagedState 1)'
    assert second['where'] == '(and (eq EPOLeafNode.ManagedState 1) (gt EPOLeafNode.AutoID 2))'
    # A full last page: one more call, empty.
    epo = FakeServer(ok(tables), ok(page1), ok('[]'))
    assert len(list(epo.queries.iter_rows(Query('EPOLeafNode').select('NodeName'),
                                          page_size=2))) == 2
    for query in (Query('EPOLeafNode').order('NodeName'), Query('EPOLeafNode').top(5),
                  Query('EPOLeafNode').select('OS').group('OS').count()):
        with pytest.raises(ValueError, match='no order, group, count, top or distinct'):
            next(FakeServer().queries.iter_rows(query))
    with pytest.raises(ValueError, match='Unknown key column EPOComputerProperties.AutoID'):
        next(FakeServer(ok(tables)).queries.iter_rows(Query('EPOComputerProperties')))
    epo = FakeServer(ok(tables), ok('[]'))
    assert list(epo.queries.iter_rows(Query('EPOComputerProperties').select('OSType'),
                                      key='ParentID')) == []
    assert epo.requests[1][1]['order'] == '(order (asc EPOComputerProperties.ParentID))'


def test_saved_query_name_with_trailing_blanks():
    # The server keeps blanks at the end of some default query names
    # (checked on the lab 2026-12-02): the name without them finds the query.
    name = 'Endpoint Security: Client Interface Logon Audit Log'
    found = FakeServer(ok(SAVED)).queries.get(name)
    assert found is not None and found.name.rstrip() == name and found.name != name
