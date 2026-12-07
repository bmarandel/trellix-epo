"""
Report definitions of Queries & Reports (trellix_epo.reportdefinitions),
without a server.

Fixtures of the ePO 5.10 Update 7 lab (Export Definitions of the console,
extensions of 2026-10-17), untouched: reports_epo_summary.xml (ePO Summary
Report: no grid, no database, a query table, page breaks),
reports_edr_infrastructure.xml (Trellix EDR Infrastructure Report: each
element in a grid, the ePO database written once then referenced) and
reports_tie_summary.xml (TIE Summary Report: 41 queries, 36 of the TIE
database without Database entry). reports_console_l2.xml is a report created
in the console (2026-10-19: two-column grid, left-aligned text, query table,
page break, A4 size, a filter), its anti-CSRF ajaxNonce replaced by a dummy
value. query_tables.json is the core.listTables answer of the lab for 3
tables.
"""

import doctest
from pathlib import Path

import pytest

from trellix_epo import reportdefinitions as module
from trellix_epo import (EPOClient, QueryDefinition, ReportDatabase, ReportDefinition,
                         ReportDefinitionList, ReportElement, ReportGrid)

FIXTURES = Path(__file__).parent / 'fixtures'
EPO_SUMMARY = (FIXTURES / 'reports_epo_summary.xml').read_bytes()
EDR = (FIXTURES / 'reports_edr_infrastructure.xml').read_bytes()
TIE = (FIXTURES / 'reports_tie_summary.xml').read_bytes()
CONSOLE = (FIXTURES / 'reports_console_l2.xml').read_bytes()
TABLES = (FIXTURES / 'query_tables.json').read_text(encoding='utf-8')
SAVED = (FIXTURES / 'saved_queries.json').read_text(encoding='utf-8')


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
    assert result.attempted >= 25 and result.failed == 0


@pytest.mark.parametrize('xml', [EPO_SUMMARY, EDR, TIE, CONSOLE], ids=['epo', 'edr', 'tie', 'console'])
def test_default_reports_written_back_byte_for_byte(xml):
    assert ReportDefinitionList(xml).get_xml_content() == xml


def test_read_epo_summary():
    reports = ReportDefinitionList(EPO_SUMMARY)
    report = reports.get('ePO Summary Report')
    assert (len(reports), report.orientation) == (1, 'portrait')
    assert report.description == 'A report showing a high-level summary of activity.'
    types = [element.type for element in report.elements]
    assert types[:2] == ['staticText', 'queryChart'] and types[-1] == 'queryTable'
    assert 'pageBreak' in types
    title = report.elements[0]
    assert (title.get('text'), title.get('fontSize')) == ('ePO Summary', '14')
    chart = report.elements[1]
    assert chart.query.name == chart.get('queryName') == 'Malware Detection History'
    assert (chart.query.display, chart.get('showElement'), chart.get('Database')) == \
        ('Single Line Chart', 'chart', None)
    assert [query.name for query in report.queries()][-1] == 'Inactive Agents'


def test_read_grids_and_databases():
    report = ReportDefinitionList(EDR).reports[0]
    assert all(isinstance(element, ReportGrid) for element in report.elements)
    grid = report.elements[0]
    assert (grid.columns, grid.widths, len(grid.elements)) == (1, ['1.0'], 1)
    databases = [grid.elements[0].get('Database') for grid in report.elements]
    # One database object, written once then referenced.
    assert databases[0].key() == ('ePO', '') and all(item is databases[0] for item in databases)
    tie = ReportDefinitionList(TIE)
    assert len(tie.queries()) == 41
    assert sum(query.target.startswith('TieServerSchema.') for query in tie.queries()) == 36


def test_read_report_created_in_the_console():
    report = ReportDefinitionList(CONSOLE).reports[0]
    assert (report.name, report.description, report.size) == ('Claude - L2 Report', '', 'a4')
    assert report.filters == ['queryChart:::EPOComputerProperties.OSType']
    grid = report.elements[0]
    assert (grid.columns, grid.widths) == (2, ['0.5', '0.5'])
    pie, bar = grid.elements
    assert [key for key, _ in pie.entries] == ['ajaxNonce', 'Query', 'Database', 'queryName',
                                               'ReportElementType', 'showElement', 'fontSize',
                                               'placement']
    assert bar.get('Database') is None and bar.query.summary.get('horizontal') == 'true'
    text = report.elements[1].elements[0]
    assert (text.get('text'), text.get('align')) == ('Loren ipsum', '0')
    table = report.elements[2].elements[0]
    assert (table.type, table.query.name, table.get('showElement')) == \
        ('queryTable', 'Claude - L2 Tableé', None)
    # The page size and the filters are written only when set.
    new = ReportDefinition('R', elements=[ReportElement.page_break()], size='a4',
                           filters=['queryChart:::EPOLeafNode.NodeName'])
    reports = ReportDefinitionList()
    reports.add(new)
    text = reports.get_xml_content_str()
    assert '<string>size</string>\n          <string>a4</string>' in text
    assert '<list id="11">\n            <string>queryChart:::EPOLeafNode.NodeName</string>\n' \
        '          </list>' in text
    assert ReportDefinitionList(text).get_xml_content_str() == text
    assert 'ajaxNonce' not in text


def test_new_report():
    query = QueryDefinition('Claude - Inactive', 'EPOLeafNode', ['NodeName', 'LastUpdate'],
                            '(olderThan EPOLeafNode.LastUpdate 2592000000)')
    report = ReportDefinition('Claude - Report', 'Test.')
    report.add(ReportElement.static_text('Inactive - {datetime}', font_size=14))
    report.add(ReportGrid([ReportElement.query_chart(query)]))
    report.add(ReportElement.page_break())
    report.add(ReportElement.query_table(query, show='both'))
    reports = ReportDefinitionList()
    reports.add(report)
    text = reports.get_xml_content_str()
    # Ids as the console numbers them: report objects two ids, lists one.
    assert text.startswith('<list id="1">\n  <OrionReport id="2">\n')
    assert '<report id="4">' in text and '<UnmodifiableRandomAccessList id="6" ' in text
    assert '<c class="list" id="8">' in text and '<list reference="8"/>' in text
    assert '<Grid id="11">' in text and '<query id="16">' in text
    # The second query element references the database of the first.
    assert text.count('<string>ePO</string>') == 1
    assert text.count('DatabaseServiceImpl_-1 reference="') == 1
    # The filters: the last id, an empty list.
    assert text.endswith('<string>filters</string>\n          <list id="27"/>\n        </entry>\n'
                         '      </report>\n    </entry>\n  </OrionReport>\n</list>')
    again = ReportDefinitionList(text)
    assert again.get_xml_content_str() == text
    assert [getattr(element, 'type', 'grid') for element in again.reports[0].elements] == \
        ['staticText', 'grid', 'pageBreak', 'queryTable']
    assert again.reports[0].elements[1].elements[0].query.where() == \
        '(olderThan EPOLeafNode.LastUpdate 2592000000)'


def test_checks():
    with pytest.raises(ValueError, match='no element'):
        ReportDefinitionList().add(ReportDefinition('Empty'))
    with pytest.raises(ValueError, match='needs a name'):
        ReportDefinition(' ', elements=[ReportElement.page_break()]).check()
    with pytest.raises(ValueError, match='has no query'):
        ReportDefinition('R', elements=[ReportElement('queryTable')]).check()
    with pytest.raises(ValueError, match='Unknown report element type'):
        ReportGrid([ReportElement('chart')]).check()
    with pytest.raises(ValueError, match='Not a report definition: <query>'):
        ReportDefinitionList(b'<list id="1"><query id="2"/></list>')
    # A column width must be a number: no XML written into the import file.
    with pytest.raises(ValueError, match='is not a number'):
        ReportDefinitionList(EDR.replace(b'<float>1.0</float>',
                                         b'<float>1.0&lt;/float&gt;&lt;x/&gt;</float>', 1))
    grid = ReportGrid([ReportElement.page_break()])
    grid.widths = ['1.0</float><x/>']
    with pytest.raises(ValueError, match='is not a number'):
        ReportDefinition('R').add(grid)
    with pytest.raises(ValueError, match='Unknown database reference 99'):
        ReportDefinitionList(EDR.replace(b'reference="16"', b'reference="99"', 1))


def test_markdown():
    text = ReportDefinitionList(EPO_SUMMARY).to_markdown()
    lines = text.splitlines()
    assert lines[:3] == ['# Reports', '', '## ePO Summary Report']
    assert '| 1 | Text (size 14) | ePO Summary | Center |' in lines
    assert '| 2 | Query chart | Malware Detection History (EPOEvents, Single Line Chart) | ' \
        'Chart Image Only |' in lines
    assert '### Queries of ePO Summary Report' in lines
    edr = ReportDefinitionList(EDR).to_markdown().splitlines()
    assert any(line.startswith('| 1.1 | Query chart | EDR Clients per Product Version') for line in edr)


def test_check_server():
    epo = FakeServer('OK:\r\n' + TABLES, 'OK:\r\n' + SAVED)
    problems = ReportDefinitionList(EPO_SUMMARY).check_server(epo)
    assert epo.commands == ['core.listTables', 'core.listQueries']
    assert 'Query "Malware Detection History": target table EPOEvents not found.' in problems
    assert not [problem for problem in problems if 'Inactive Agents' in problem and
                'EPOLeafNode.' in problem and 'EPOProdPropsView' not in problem]
    # The 4 queries of the default report are saved queries of the server.
    assert 'Report "ePO Summary Report": a saved query is named "Inactive Agents": the import ' \
        'will create "Inactive Agents (imported)".' in problems
    assert sum('(imported)' in problem for problem in problems) == 4
    assert ReportDatabase('TIE', 'TieServerSchema').key() == ('TIE', 'TieServerSchema')


def test_element_values_as_the_report_builder():
    # Report extension 5.10.0.1698 (StaticText, QueryChart): align 0-2 (iText
    # Left, Center, Right), showElement chart / legend / both, placement 0-3
    # (side by side or stacked, chart or legend first), font size 6 to 48.
    query = QueryDefinition('Q', 'EPOLeafNode', ['NodeName'])
    assert ReportElement.static_text('T', align=2).md_rows('1')[0][3] == 'Right'
    assert ReportElement.query_chart(query, show='legend').md_rows('2')[0][3] == \
        'Legend Table Only'
    assert ReportElement.query_chart(query, placement=3).md_rows('3')[0][3] == \
        'Both Chart Image and Legend Table, legend above the chart'
    for call in (lambda: ReportElement.static_text('T', align=3),
                 lambda: ReportElement.static_text('T', font_size=49),
                 lambda: ReportElement.query_chart(query, show='table'),
                 lambda: ReportElement.query_chart(query, placement=4),
                 lambda: ReportElement.query_table(query, font_size=5)):
        with pytest.raises(ValueError):
            call()


def test_markdown_escapes_the_values_of_a_file():
    """
    A crafted export file: the alignment and font size of a text element
    are read as they are; the Markdown shows them escaped, never as HTML, a
    remote image or a table separator.
    """
    reports = ReportDefinitionList()
    report = ReportDefinition('R')
    report.add(ReportElement.static_text("T"))
    reports.add(report)
    evil = '&lt;img src=https://attacker/p.gif&gt; ![x](https://attacker/t) | evil'
    text = reports.get_xml_content_str().replace('<string>1</string>',
                                                 '<string>{}</string>'.format(evil), 1)
    assert evil in text
    size = '<string>fontSize</string>\n                  <string>12</string>'
    assert size in text
    text = text.replace(size, size.replace('12', '![s](https://attacker/s)'), 1)
    markdown = ReportDefinitionList(text).to_markdown()
    assert '<img' not in markdown and '![x]' not in markdown and '![s]' not in markdown
    assert '&lt;img src=https://attacker/p.gif&gt; !\\[x\\](https://attacker/t) \\| evil' in markdown
