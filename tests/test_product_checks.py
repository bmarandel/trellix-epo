"""
The product export classes refuse the export of another product, and the
Firewall protocol tables translate both ways.
"""

from pathlib import Path

import pytest

from trellix_epo import (ESTPPolicies, ESFWPolicies, ESCommonPolicies, ESSPPolicies,
                         ESWCPolicies, ESATPPolicies, TAPolicies, SCPolicies, SIRPolicies,
                         EDRFPolicies)
from trellix_epo.es.fw.protocols import (InternetProtocols, MessageTypes, MessageTypesv6,
                                         NetworkProtocols)

FIXTURES = Path(__file__).parent / 'fixtures'
EP = (FIXTURES / 'ep_policy.xml').read_bytes()
AGENT = (FIXTURES / 'ma_general.xml').read_bytes()


@pytest.mark.parametrize('policies_class', [
    ESFWPolicies, ESCommonPolicies, ESSPPolicies, ESWCPolicies, ESATPPolicies, TAPolicies,
    SCPolicies, SIRPolicies, EDRFPolicies])
def test_other_product_refused(policies_class):
    with pytest.raises(ValueError):
        policies_class(EP)


def test_threat_prevention_export():
    assert ESTPPolicies(EP).get_product() == 'ENDP_AM_1000'
    with pytest.raises(ValueError, match='ENDP_AM_1000'):
        ESTPPolicies(AGENT)
    assert ESTPPolicies().root is None


@pytest.mark.parametrize('table, attribute', [
    (InternetProtocols(), 'ips'), (MessageTypes(), 'mts'), (MessageTypesv6(), 'mts'),
    (NetworkProtocols(), 'nps')])
def test_protocol_tables(table, attribute):
    values = getattr(table, attribute)
    assert len(values) > 5
    for ref, name in values.items():
        assert table.get_name(ref) == name
        # A name used twice gives its first reference.
        assert values[table.get_ref(name)] == name
    assert table.get_name('no such id') == 'None'
    assert table.get_ref('no such name') == 'None'
