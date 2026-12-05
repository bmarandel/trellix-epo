"""
Policy class of each policy type (trellix_epo.policyclasses): one policy of
a product export read as its trellix_epo object, without a server.
"""

import doctest
from pathlib import Path

import pytest

from trellix_epo import policyclasses as module
from trellix_epo import (EPOClient, POLICY_CLASSES, Policies, ESATPPolicies, ESATPPolicyOptions,
                         ESATPPolicyDAC, SIRPolicies, SIRPolicySetRegistry, TAPolicies,
                         TAPolicyGeneral, TAPolicyTelemetry)

FIXTURES = Path(__file__).parent / 'fixtures'


def export(policies_class, file_name):
    """
    Returns a fixture export as its product class.
    """
    return policies_class((FIXTURES / file_name).read_bytes())


def test_doctests():
    assert doctest.testmod(module).failed == 0


def test_every_product_has_classes():
    # Every product the client exports as its class has a class per type.
    for product_id, policies_class in EPOClient.PRODUCTS.items():
        assert POLICY_CLASSES.get(policies_class), product_id


def test_policy_object():
    atp = export(ESATPPolicies, 'atp_policies.xml')
    options = atp.policy_object('Demo (Monitoring)')
    assert type(options) is ESATPPolicyOptions
    assert options.get_name() == 'Demo (Monitoring)'
    dac = atp.policy_object('My Default', 'TIE_DynamicApplicationContainment_Policies')
    assert type(dac) is ESATPPolicyDAC
    with pytest.raises(ValueError, match='give the typeid'):
        atp.policy_object('My Default')
    with pytest.raises(ValueError, match='No policy "Servers" in the export'):
        atp.policy_object('Servers')

    # SIR: the type is the feature id.
    sir = export(SIRPolicies, 'sir_policies.xml')
    assert type(sir.policy_object('Demo (Run TestKey)')) is SIRPolicySetRegistry

    agent = export(TAPolicies, 'ma_general_587.xml')
    assert type(agent.policy_object('Demo (Systray)')) is TAPolicyGeneral
    assert type(agent.policy_object('My Default', 'Telemetry')) is TAPolicyTelemetry


def test_type_without_class():
    # A product the library doesn't support: Policies, no class.
    unknown = Policies(b'<EPOPolicySchema><EPOPolicyObject featureid="NOPE" name="Mine" '
                       b'typeid="Other"/></EPOPolicySchema>')
    with pytest.raises(ValueError, match='No Markdown for the policy type Other yet'):
        unknown.policy_object('Mine')


class FakeExport(EPOClient):
    """
    EPOClient whose policy.export answers a fixture.
    """

    def __init__(self, xml):
        super(FakeExport, self).__init__('https://epo.example.com:8443', 'admin', 'secret')
        self.xml = xml
        self.commands = []

    def _text(self, command, **params):
        self.commands.append((command, params))
        return self.xml


def test_epo_policy_object():
    epo = FakeExport((FIXTURES / 'atp_policies.xml').read_text(encoding='utf-8'))
    policy = epo.policies.policy_object('TIEClientMETA', 'Claude - ATP DAC Test')
    assert type(policy) is ESATPPolicyDAC
    assert epo.commands == [('policy.export', {'productId': 'TIEClientMETA'})]
