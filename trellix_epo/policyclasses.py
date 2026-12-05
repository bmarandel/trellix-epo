# -*- coding: utf-8 -*-
################################################################################
# Copyright (c) 2026 Benjamin Marandel - All Rights Reserved.
################################################################################

"""
Policy class of each policy type of a product export: reads one policy of
an export (epo.policies.export(), Policies) as its trellix_epo object, to
change it or write its Markdown.

Example: policy = epo.policies.export('ENDP_AM_1000').policy_object(
'Servers', 'EAM_General_Policies'); print(policy.to_markdown()).
"""


from . import (ESTPPolicies, ESFWPolicies, ESTPPolicyOnAccessScan,
              ESTPPolicyOnDemandScan, ESTPPolicyExploitPrevention,
              ESTPPolicyOptions, ESTPPolicyAccessProtection, ESFWPolicyRules,
              ESFWPolicyOptions, TAPolicies, TAPolicyGeneral,
              TAPolicyRepository, TAPolicyTroubleshooting,
              TAPolicyCustomProps, TAPolicyTelemetry,
              ESSPPolicies, ESSPPolicyICAP, ESSPPolicyNetApp, SCPolicies,
              SCGENPolicyConfiguration, SCGENPolicyExceptionRules,
              SCAWLPolicyOptions, SCAWLPolicyRules, SCCCPolicyRules,
              SCFIMPolicyRules, ESATPPolicies, ESATPPolicyOptions,
              ESATPPolicyDAC, ESWCPolicies, ESWCPolicyOptions,
              ESWCPolicyMessaging, ESWCPolicyBlockAllowList,
              ESWCPolicyContentActions, ESWCPolicyBrowserControl,
              SIRPolicies, SIRPolicyCollectData, SIRPolicySetRegistry,
              ESCommonPolicies, ESCommonPolicyOptions, EDRFPolicies,
              EDRFPolicyGeneral, EDRFPolicyStreaming, EDRFPolicyDetection,
              EDRFPolicyInvestigation, EDRFPolicyRemediation)

# Export class of a product -> {typeid of the export: policy class}.
POLICY_CLASSES = {
    ESTPPolicies: {
        'EAM_General_Policies': ESTPPolicyOnAccessScan,
        'EAM_OnDemandScan_Policies': ESTPPolicyOnDemandScan,
        'EAM_BufferOverflow_Policies': ESTPPolicyExploitPrevention,
        'EAM_CommonScan_Policies': ESTPPolicyOptions,
        'EAM_BehaviorBlock_Policies': ESTPPolicyAccessProtection},
    ESFWPolicies: {
        'FireCore_FW_Rules': ESFWPolicyRules,
        'FW_StatusMode': ESFWPolicyOptions},
    TAPolicies: {
        'General': TAPolicyGeneral,
        'Repository': TAPolicyRepository,
        'Troubleshooting': TAPolicyTroubleshooting,
        'CustomProps': TAPolicyCustomProps,
        'Telemetry': TAPolicyTelemetry},
    ESSPPolicies: {
        'VSES1000_Icap_Policies': ESSPPolicyICAP,
        'VSES1000_Netapp_Policies': ESSPPolicyNetApp},
    ESCommonPolicies: {
        'EGS_Product_Configuration_Policies': ESCommonPolicyOptions},
    ESATPPolicies: {
        'General': ESATPPolicyOptions,
        'TIE_DynamicApplicationContainment_Policies': ESATPPolicyDAC},
    ESWCPolicies: {
        'EWC_General': ESWCPolicyOptions,
        'EWC_EnforcementMessaging': ESWCPolicyMessaging,
        'EWC_BlockAndAllowList': ESWCPolicyBlockAllowList,
        'EWC_ContentFiltering': ESWCPolicyContentActions,
        'EWC_BrowserControl': ESWCPolicyBrowserControl},
    SIRPolicies: {
        SIRPolicies.COLLECT_DATA: SIRPolicyCollectData,
        SIRPolicies.SET_REGISTRY: SIRPolicySetRegistry},
    EDRFPolicies: {
        EDRFPolicies.GENERAL: EDRFPolicyGeneral,
        EDRFPolicies.STREAMING: EDRFPolicyStreaming,
        EDRFPolicies.DETECTION: EDRFPolicyDetection,
        EDRFPolicies.INVESTIGATION: EDRFPolicyInvestigation,
        EDRFPolicies.REMEDIATION: EDRFPolicyRemediation},
    SCPolicies: {
        'Lockdown Rules': SCGENPolicyConfiguration,
        'Attr Rules (Windows)': SCGENPolicyExceptionRules,
        'Attr Rules (Unix)': SCGENPolicyExceptionRules,
        'AWL Options (Windows)': SCAWLPolicyOptions,
        'AWL Options (Unix)': SCAWLPolicyOptions,
        'AWL Rules (Windows)': SCAWLPolicyRules,
        'AWL Rules (Unix)': SCAWLPolicyRules,
        'CC Rules (Windows)': SCCCPolicyRules,
        'CC Rules (Unix)': SCCCPolicyRules,
        'Mon Rules (Windows)': SCFIMPolicyRules,
        'Mon Rules (Unix)': SCFIMPolicyRules},
}


def policy_object(export, name, typeid=None):
    """
    Returns one policy of a product export as its trellix_epo object, or
    raises ValueError (unknown name, name used by several types without
    typeid, type without a class).

    >>> from trellix_epo import TAPolicies
    >>> export = TAPolicies('<EPOPolicySchema><EPOPolicyObject featureid="EPOAGENTMETA" '
    ...                     'name="My Default" typeid="General"/></EPOPolicySchema>')
    >>> policy_object(export, 'Servers')
    Traceback (most recent call last):
    ...
    ValueError: No policy "Servers" in the export.
    >>> policy_object(export, 'My Default', 'Repository')
    Traceback (most recent call last):
    ...
    ValueError: No policy "My Default" of type Repository in the export.

    :param: export: The export of a product (epo.policies.export()).
    :param: name: The policy name (case sensitive, as in the console).
    :param: typeid: The typeid of the export, when several policy types
                    of the product have the name (e.g. My Default).
    """
    matches = [item for item in export.list()
               if item['name'] == name and (typeid is None or item['typeid'] == typeid)]
    if not matches:
        raise ValueError('No policy "{}"{} in the export.'.format(
            name, ' of type {}'.format(typeid) if typeid else ''))
    if len(matches) > 1:
        raise ValueError('Several policy types have a policy "{}": give the typeid ({}).'.format(
            name, ', '.join(item['typeid'] for item in matches)))
    item = matches[0]
    policy_class = POLICY_CLASSES.get(type(export), {}).get(item['typeid'])
    if policy_class is None:
        raise ValueError('No Markdown for the policy type {} yet.'.format(item['typeid']))
    return policy_class(export.get_policy(item['typeid'], item['name']))
