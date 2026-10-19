"""
Saved query definitions of Queries & Reports (trellix_epo.querydefinitions),
without a server.

Fixtures of the ePO 5.10 Update 7 lab (Export Definitions of the console,
extensions of 2026-10-17): queries_agent_management.xml is the export of the
query group "Agent Management", untouched; queries_special.xml gathers 7
default queries of other groups with the special cases of the format (a
tab and trailing spaces in a name, a table URI written twice by Trellix, a
required condition, a summary without orion.sum.query, a condition URI
without parameters, a condition with an unbalanced remainder, a summary of
four aggregations), their ids renumbered. queries_console_l2.xml holds 4
queries created in the console (2026-10-19: empty descriptions, a non-ASCII
name, horizontal bars, explicit sort). query_tables.json is the
core.listTables answer of the lab (2026-10-19) for 3 of its 236 tables.
"""

import doctest
import json
from pathlib import Path

import pytest

from trellix_epo import querydefinitions as module
from trellix_epo import squid
from trellix_epo import EPOClient, QueryDefinition, QueryDefinitionList, QueryURI
from trellix_epo.querydefinitions import first_expression, url_encode, where_sexp, where_squid
from trellix_epo.squid import and_, console_sexp, eq, newer_than, or_, squid_format, squid_parse

FIXTURES = Path(__file__).parent / 'fixtures'
AGENT_MANAGEMENT = (FIXTURES / 'queries_agent_management.xml').read_bytes()
SPECIAL = (FIXTURES / 'queries_special.xml').read_bytes()
CONSOLE = (FIXTURES / 'queries_console_l2.xml').read_bytes()
TABLES = (FIXTURES / 'query_tables.json').read_text(encoding='utf-8')


class FakeServer(EPOClient):
    """
    EPOClient whose server is a list of answers; the commands are kept in
    self.commands.
    """

    def __init__(self, *answers):
        """
        :param: answers: The raw answers of the server, in order.
        """
        super(FakeServer, self).__init__('https://epo.example.com:8443', 'admin', 'secret')
        self.answers = list(answers)
        self.commands = []

    def _send(self, request):
        """
        Records the command and returns the next answer.
        """
        self.commands.append(request.full_url.split('/remote/')[1].split('?')[0])
        return self.answers.pop(0)


def test_docstring_examples():
    result = doctest.testmod(module)
    assert result.attempted >= 40 and result.failed == 0
    assert doctest.testmod(squid).failed == 0


@pytest.mark.parametrize('xml', [AGENT_MANAGEMENT, SPECIAL])
def test_files_written_back_byte_for_byte(xml):
    queries = QueryDefinitionList(xml)
    assert queries.get_xml_content() == xml
    # A copy through the objects (new list, same queries) gives the same file.
    copy = QueryDefinitionList()
    for query in queries:
        copy.add(query)
    assert copy.get_xml_content() == xml


def test_read_a_chart_query():
    queries = QueryDefinitionList(AGENT_MANAGEMENT)
    assert len(queries) == 12
    query = queries.get('Systems per Agent Handler')
    assert repr(query) == "<QueryDefinition 'Systems per Agent Handler' EPOLeafNode Pie Chart>"
    assert query.columns[:2] == ['EPOLeafNode.NodeName', 'EPOAgentHandlers.DNSName']
    assert query.sort == 'az' and query.sort_columns == query.columns
    assert query.condition == '( where ( eq EPOLeafNode.ManagedState 1  ) )'
    assert query.summarized and query.group_by == ['EPOAgentHandlers.DNSName']
    assert query.summary.get('orion.sum.limit.count') == '10'
    assert query.to_query().params() == {
        'target': 'EPOLeafNode',
        'select': '(select EPOLeafNode.NodeName EPOAgentHandlers.DNSName '
                  'EPOAgentHandlers.LastKnownTCPIP EPOLeafNode.LastUpdate '
                  'EPOProdPropsView_EPOAGENT.productversion)',
        'where': '(eq EPOLeafNode.ManagedState 1)',
        'order': '(order (asc EPOLeafNode.NodeName) (asc EPOAgentHandlers.DNSName) '
                 '(asc EPOAgentHandlers.LastKnownTCPIP) (asc EPOLeafNode.LastUpdate) '
                 '(asc EPOProdPropsView_EPOAGENT.productversion))'}
    inactive = queries.get('Inactive Agents')
    assert inactive.display == 'Table' and not inactive.summarized
    assert inactive.where() == ('(and (olderThan EPOLeafNode.LastUpdate 2592000000) '
                                '(eq EPOLeafNode.ManagedState 1))')
    # A boolean pie chart: its green criteria in the summary.
    status = queries.get('Agent Handler Status')
    assert status.display == 'Boolean Pie Chart' and status.condition == ''
    assert status.summary.get('bool.green.criteria') == \
        '( where ( newerThan EPOAgentHandlers.LastUpdate 3600000  ) )'


def test_special_cases():
    queries = QueryDefinitionList(SPECIAL)
    names = [query.name for query in queries]
    # The tab and the trailing space of the name are kept.
    assert names[0] == 'PCI DSS Requirement 10.3.1: \tUser Report Detail  - Rolling 90 Days '
    # The table URI written twice (the second time with "&amp;" in the URI).
    top = queries.get('Endpoint Security: Top Threats in the Last 48 Hours')
    assert 'amp;orion.table.order' in top.table and top.sort == 'az'
    # The required condition (orion.requied.sexp, and orion.required.sexp).
    firewall = queries.get('Endpoint Security Firewall: Events in the last 24 hours')
    assert firewall.required_condition == \
        '( where ( newerThan EPOEvents.DetectedUTC 86400000  ) )'
    assert firewall.where().startswith('(and (newerThan EPOEvents.DetectedUTC 86400000) (and (or ')
    # No orion.sum.query: summarized because of the boolean pie chart.
    assert queries.get('Distributed Repository Status').summarized
    # A condition URI without parameters.
    migration = queries.get('Systems by Migration Status')
    assert migration.conditions.to_text() == 'query:condition' and migration.where() == ''
    # The unbalanced remainder of a TIE query is left out of the SQUID.
    unsigned = queries.get('Unsigned Unknown Files')
    assert first_expression(unsigned.condition)[1] == 'gt fileJoined.ent_count 0  ) ) )'
    assert unsigned.where() == ('(and (newerThan fileJoined.create_date 2592000000) (and (or (eq '
                                'fileJoined.composite_reputation 50) (eq fileJoined.composite_'
                                'reputation 0)) (isBlank fileJoined.cert_sha1)))')
    # Four aggregations, one value per item.
    files = queries.get("Most Active Files' Parents of Unknown Files with priority")
    assert files.summary.values('orion.sum.aggregation') == ['count', 'sum', 'max', 'sum']


def test_new_query_is_written_as_the_console():
    query = QueryDefinition('Claude - Servers', 'EPOLeafNode',
                            ['NodeName', 'EPOComputerProperties.OSType', 'LastUpdate'],
                            and_(eq('ManagedState', 1),
                                 or_(eq('EPOComputerProperties.OSType', 'Windows Server 2022'),
                                     newer_than('LastUpdate', days=1))),
                            description='Managed "servers"', sort='za',
                            sort_columns=['LastUpdate'])
    queries = QueryDefinitionList()
    queries.add(query)
    assert queries.get_xml_content_str() == (
        '<list id="1">\n'
        '  <query id="2">\n'
        '    <dictionary id="3"/>\n'
        '    <name>Claude - Servers</name>\n'
        '    <description>Managed &quot;servers&quot;</description>\n'
        '    <target>EPOLeafNode</target>\n'
        '    <table-uri>query:table?orion.table.columns=EPOLeafNode.NodeName%3A'
        'EPOComputerProperties.OSType%3AEPOLeafNode.LastUpdate&amp;orion.table.order=za&amp;'
        'orion.table.order.by=EPOLeafNode.LastUpdate</table-uri>\n'
        '    <condition-uri>query:condition?orion.condition.sexp=%28+where+%28+and+%28+eq+'
        'EPOLeafNode.ManagedState+1++%29+%28+or+%28+eq+EPOComputerProperties.OSType+'
        '%22Windows+Server+2022%22+%29+%28+newerThan+EPOLeafNode.LastUpdate+86400000++%29+%29+'
        '%29+%29</condition-uri>\n'
        '    <summary-uri>query:summary?orion.query.type=table.table&amp;orion.sum.query=false'
        '</summary-uri>\n'
        '  </query>\n'
        '</list>')
    # Read back: the same query.
    read = QueryDefinitionList(queries.get_xml_content()).get('Claude - Servers')
    assert read.to_query().params() == query.to_query().params()
    assert read.to_query().params()['order'] == '(order (desc EPOLeafNode.LastUpdate))'


def test_ids_follow_the_queries():
    queries = QueryDefinitionList()
    for name in ('A', 'B', 'C'):
        queries.add(QueryDefinition(name, 'EPOLeafNode', ['NodeName']))
    text = queries.get_xml_content_str()
    assert [line.strip() for line in text.splitlines() if 'id=' in line] == [
        '<list id="1">', '<query id="2">', '<dictionary id="3"/>', '<query id="4">',
        '<dictionary id="5"/>', '<query id="6">', '<dictionary id="7"/>']
    queries.remove('B')
    assert [query.name for query in queries] == ['A', 'C']


def test_checks():
    with pytest.raises(ValueError, match='no column'):
        QueryDefinitionList().add(QueryDefinition('Q', 'EPOLeafNode'))
    with pytest.raises(ValueError, match='no target'):
        QueryDefinition('Q', '', ['A.B']).check()
    with pytest.raises(ValueError, match='Unbalanced'):
        QueryDefinition('Q', 'EPOLeafNode', ['NodeName'], '(eq EPOLeafNode.NodeName "x"')
    with pytest.raises(ValueError, match='Not a query definition file'):
        QueryDefinitionList(b'<EPOPolicySchema/>')
    with pytest.raises(ValueError, match='Not a query definition'):
        QueryDefinitionList(b'<list id="1"><OrionReport id="2"/></list>')
    with pytest.raises(ValueError, match='non-empty <dictionary>'):
        QueryDefinitionList(b'<list id="1"><query id="2"><dictionary id="3"><x/></dictionary>'
                            b'<name>Q</name></query></list>')


def test_sexp_text():
    # The console style and the compact SQUID, both ways.
    sexp = '( where ( and ( in EPOEvents.ThreatEventID 35000  35001  ) ( eq A.B "x \\" y" ) ) )'
    assert console_sexp(squid_parse(sexp)) == sexp
    assert squid_format(squid_parse(sexp)) == \
        '(where (and (in EPOEvents.ThreatEventID 35000 35001) (eq A.B "x \\" y")))'
    assert where_sexp(squid_format(squid_parse(sexp))) == sexp
    assert where_squid(sexp) == '(and (in EPOEvents.ThreatEventID 35000 35001) (eq A.B "x \\" y"))'
    # A "where" of several items: joined with and.
    assert where_squid('( where ( eq A.B 1  ) ( eq A.C 2  ) )') == '(and (eq A.B 1) (eq A.C 2))'
    assert url_encode('é') == '%C3%A9'


def test_uri():
    uri = QueryURI.from_text('query:summary?orion.sum.query=true&orion.query.type=pie.pie')
    uri.set('show.percentage', '').set('orion.sum.query', 'false')
    assert uri.to_text() == ('query:summary?orion.sum.query=false&orion.query.type=pie.pie&'
                             'show.percentage=')
    assert uri == QueryURI.from_text(uri.to_text())
    assert 'show.percentage' in uri and uri.values('show.percentage') == []


def test_markdown():
    text = QueryDefinitionList(AGENT_MANAGEMENT).to_markdown('Agent Management')
    lines = text.splitlines()
    assert lines[0] == '# Agent Management' and len(lines) == 4 + 12
    assert lines[4].startswith('| Inactive Agents | EPOLeafNode | Table | EPOLeafNode.NodeName, ')
    assert '| Pie Chart |' in lines[5] and '| EPOAgentHandlers.DNSName |' in lines[5]


def test_check_server():
    queries = QueryDefinitionList(AGENT_MANAGEMENT)
    epo = FakeServer('OK:\r\n' + TABLES)
    problems = queries.check_server(epo)
    assert epo.commands == ['core.listTables']
    # The fixture has 3 tables: the others are reported, once per query.
    assert 'Query "Inactive Agents": column EPOLeafNode.LastUpdate not found.' not in problems
    assert 'Query "Systems per Agent Handler": table EPOProdPropsView_EPOAGENT of the column ' \
        'EPOProdPropsView_EPOAGENT.productversion not found.' in problems
    query = QueryDefinition('Q', 'EPOLeafNode', ['NodeName', 'Unknown'])
    epo = FakeServer('OK:\r\n' + TABLES)
    single = QueryDefinitionList()
    single.add(query)
    assert single.check_server(epo) == ['Query "Q": column EPOLeafNode.Unknown not found.']
    assert 'NodeName' in module.table_columns(json.loads(TABLES)[0]['columns'])


def test_queries_created_in_the_console():
    queries = QueryDefinitionList(CONSOLE)
    assert queries.get_xml_content() == CONSOLE
    table = queries.get('Claude - L2 Tableé')
    assert (table.description, table.sort, table.sort_columns) == \
        ('', 'asc', ['EPOComputerProperties.OSVersion'])
    # An explicit sort: the console writes orion.table.order first.
    assert table.table.to_text().startswith('query:table?orion.table.order=asc&')
    bar = queries.get('Claude - L2 Bar')
    assert (bar.display, bar.summary.get('horizontal'), bar.summary.get('orion.sum.limit.count')) == \
        ('Bar Chart', 'true', '150')
    # A chart: the console puts LastUpdate and NodeName in its table view.
    assert bar.columns == ['EPOLeafNode.LastUpdate', 'EPOLeafNode.NodeName']
    assert queries.get('Claude - L2 Multi').group_by == ['EPOLeafNode.AgentVersion',
                                                         'EPOLeafNode.LastCommSecure']
