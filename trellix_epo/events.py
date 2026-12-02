# -*- coding: utf-8 -*-
################################################################################
# Copyright (c) 2026 Benjamin Marandel - All Rights Reserved.
################################################################################

"""
This module defines the ePO Audit Log entries, threat events, client events,
Solidcore events and compliance records as objects, without a server: one
object per row of the OrionAuditLog, EPOEvents, EPOProductEvents,
SCOR_EVENTS and EpoComplianceHistory tables, as a query returns them (a
saved query of Queries & Reports or a squid.Query, see epo.queries), with
the console labels of the values. A threat event also reads the product
details joined to it: ENS (EPExtendedEvent, ENSEventDetails) and Adaptive
Threat Protection (JTIClientEventInfoView, ATPEventDetails).

>>> event = ThreatEvent.from_row({'EPOEvents.ThreatEventID': 20720,
...     'EPOEvents.ThreatSeverity': 3, 'EPOEvents.TargetHostName': 'PC01',
...     'EPOEvents.ThreatActionTaken': 'execute.deny', 'EPOEvents.ThreatCategory': 'ac.app.block',
...     'EPOEventFilterDesc.Name': 'Execution Denied'})
>>> event, event.severity_label, event.action_label, event.category_label
(<ThreatEvent 20720 Execution Denied on PC01>, 'Error', 'Execute denied', 'Application Blocked')

The library doesn't rebuild the queries of the console: run the queries
Trellix provides (or yours) with epo.queries.run() and read their rows with
events_from_rows(). The purges are in the epoevents module (epo.events).

The labels of the values come from the console query builder (filter step,
ePO 5.10 Update 7 with ENS 26.8, Solidcore 8.4.5, ATP, TIE and EDR) and,
for the product details and the client event Error Codes, from the
extensions of that server (their enumerations and resource bundles, read
by the trellix-epo skill script squid_enums.py): the Web API only gives the
codes. The event descriptions are in the
EPOEventFilterDesc table (a query on EPOEvents or EPOProductEvents with the
column EPOEventFilterDesc.Name gives them in the language of the user).
"""

import datetime

from .es import eventtexts as ens_texts
from .es.atp.rules import RULES as ATP_RULES
from .policies import Policy
from .tie import TRUST_LEVELS

# Threat Severity of the threat events (EPOEvents.ThreatSeverity), syslog
# levels: the lower the number, the more severe (the console labels "lt"
# "Greater than" and "gt" "Less than" for this column).
THREAT_SEVERITIES = {0: 'Emergency', 1: 'Alert', 2: 'Critical', 3: 'Error', 4: 'Warning',
                     5: 'Notice', 6: 'Information', 7: 'Debug'}

# Severity of the client events (EPOProductEvents.TVDSeverity): another scale.
CLIENT_SEVERITIES = {0: 'Informational', 1: 'Warning', 2: 'Minor', 3: 'Major', 4: 'Critical'}

# Priority of the Audit Log entries (OrionAuditLog.Priority); 0 is used by
# the server without a console label.
AUDIT_PRIORITIES = {1: 'High', 2: 'Medium', 3: 'Low'}

# Action Taken of the threat events (EPOEvents.ThreatActionTaken).
ACTIONS = {
    'jticlient.allowed': 'Adaptive Threat Protection Allowed',
    'jticlient.blocked': 'Adaptive Threat Protection Blocked',
    'jticlient.repaired': 'Adaptive Threat Protection Cleaned',
    'jticlient.contain': 'Adaptive Threat Protection Contained',
    'jticlient.uncontain': 'Adaptive Threat Protection Released From Containment',
    'jticlient.would.allowed': 'Adaptive Threat Protection Would Allow',
    'jticlient.would.blocked': 'Adaptive Threat Protection Would Block',
    'jticlient.would.repaired': 'Adaptive Threat Protection Would Clean',
    'jticlient.would.contain': 'Adaptive Threat Protection Would Contain',
    'jticlient.would.uncontain': 'Adaptive Threat Protection Would Release From Containment',
    'IDS_ACTION_ADDED_REQ': 'Added requester', 'IDS_THREAT_ACTION_ALLOW': 'Allow',
    'IDS_ALERT_ACT_TAK_ALLOW': 'Allow access', 'IDS_ALERT_ACT_TAK_BLO': 'Block',
    'blocked': 'Blocked', 'IDS_ALERT_ACT_TAK_CLE': 'Clean', 'cleaned': 'Cleaned',
    'IDS_ACTION_CONTAINED': 'Contained', 'IDS_ALERT_ACT_TAK_CONT': 'Continue scanning',
    'IDS_ALERT_ACT_TAK_DEL': 'Delete', 'IDS_ALERT_ACT_TAK_WBD': 'Delete pending',
    'deleted': 'Deleted', 'IDS_ALERT_ACT_TAK_DEN': 'Deny access', 'deny execute': 'deny execute',
    'deny read': 'deny read', 'deny write': 'deny write', 'execute.deny': 'Execute denied',
    'IDS_ALERT_ACT_TAK_MOV': 'Move', 'moved': 'Moved', 'none': 'None',
    'IDS_THREAT_ACTN_OBSRVD': 'Observed', 'IDS_ALERT_ACT_TAK_PRO': 'Prompt user',
    'read.denied': 'Read denied', 'IDS_ACTION_UNCONTAINED': 'Released from containment',
    'removed': 'Removed', 'IDS_ACTION_REM_REQ': 'Removed requester',
    'IDS_THREAT_ACTION_WARN': 'Warned', 'IDS_ACTION_WOULD_BLOCK': 'Would block',
    'IDS_ACTION_WOULD_CLEAN': 'Would clean', 'IDS_ACTION_WOULD_DELETE': 'Would delete',
    'execute.woulddeny': 'Would deny executing', 'write.denied': 'Write denied',
}

# Event Category of the threat events (EPOEvents.ThreatCategory): the code
# is a path (ac.app.block is under ac.app, under ac); hip.file is shown as
# "Access Protection" by the console.
EVENT_CATEGORIES = {
    'ac': 'Application Control', 'ac.app': 'Application Monitoring',
    'ac.app.block': 'Application Blocked', 'ac.pkg': 'Package Monitoring',
    'ac.pkg.block': 'Package Blocked', 'av': 'Malware', 'av.detect': 'Malware detected',
    'av.detect.heuristics': 'Malware detected using heuristics',
    'av.promptTimeout': 'Prompt - Timed Out', 'av.promptUnavailable': 'Prompt - Unavailable',
    'av.promptUser': 'Prompt - User Response', 'av.reputation': 'Reputation',
    'cc': 'Change Control', 'cc.app': 'Application Change Monitoring',
    'cc.file': 'File Monitoring', 'cc.file.block': 'File Access Blocked',
    'cc.registry': 'Registry Monitoring', 'cc.registry.block': 'Registry Access Blocked',
    'cc.user': 'User Change Monitoring', 'fw': 'Firewall', 'fw.app.hook': 'Firewall application hook',
    'fw.detect': 'Firewall detected', 'fw.intrusion': 'Intrusion detected', 'hip': 'Host intrusion',
    'hip.app': 'Application monitoring', 'hip.app.block': 'Application block',
    'hip.bo': 'Host intrusion buffer overflow', 'hip.file': 'Access Protection',
    'hip.process': "'Process' class or access", 'hip.registry': "'Registry' class or access",
    'mail': 'Email', 'mail.filter': 'Email filtered', 'mail.phish': 'Email phishing detected',
    'mail.spam': 'Email spam', 'mvedr.update.update': 'Update', 'nip': 'Network intrusion',
    'nip.detect': 'Network intrusion detected', 'ops': 'Operational',
    'ops.clilock': 'Client interface lockout', 'ops.fw.detect': 'Traffic detected',
    'ops.fw.timedgroup': 'Timed groups', 'ops.fw.traffic': 'Traffic allowed',
    'ops.informational.event': 'Informational event', 'ops.install': 'Install',
    'ops.quar.restore': 'Quarantined item restored', 'ops.scan': 'Scan',
    'ops.scan.cancel': 'Scan canceled', 'ops.scan.end': 'Scan ended', 'ops.scan.error': 'Scan failed',
    'ops.scan.start': 'Scan started', 'ops.scor': 'Solidcore Operations',
    'ops.scor.error': 'Solidcore Operational Errors', 'ops.service': 'Service',
    'ops.service.cancel': 'Service canceled', 'ops.service.end': 'Service ended',
    'ops.service.error': 'Service failed', 'ops.service.start': 'Service started',
    'ops.task': 'Task', 'ops.task.cancel': 'Task canceled', 'ops.task.deferred': 'Task deferred',
    'ops.task.end': 'Task ended', 'ops.task.error': 'Task failed', 'ops.task.start': 'Task started',
    'ops.uninstall': 'Uninstall', 'ops.update': 'Update', 'ops.update.cancel': 'Update canceled',
    'ops.update.end': 'Update ended', 'ops.update.error': 'Update failed',
    'ops.update.start': 'Update started', 'policy': 'Policy',
    'policy.quarantine': 'Policy quarantine', 'tiem.AccessProtection.info': 'Access Protection',
    'wp.detect.download': 'Malicious file download', 'wp.detect.url': 'Malicious site navigation',
}

# Error Code of the client events (EPOProductEvents.Error): the codes the
# Trellix Agent, ENS and the license extensions declare (type
# ProductEvent.Error); 0 is a success.
CLIENT_ERRORS = {
    -1: 'Deployment/Update process encountered an unknown error',
    0: 'Deployment/Update Successful', 1: 'Product(s) already running the latest version',
    2: 'Update not started', 3: 'Error occurred while getting point product callback',
    4: 'Point Product rejected the current update', 5: 'User cancelled the update',
    6: 'Product has reached end of life', 7: 'Error loading product configuration',
    8: 'Updates failed as script download error occurred', 9: 'Update postponed by the user',
    10: 'Update repository site is under replication. Update will be started from parent site',
    11: 'Unable to stop service', 12: 'Unable to start service',
    13: 'Updates failed due to a file verification error', 14: 'Invalid virus definition files',
    15: 'Unable to backup existing file', 16: 'Error occurred performing rollback',
    17: 'Error occurred copying file. File is locked or missing from package',
    18: 'Not enough disk space on the target machine', 19: 'Unable to set update configuration',
    20: 'License expired', 21: 'Update/Deployment failed as a reboot is pending',
    22: 'Update Options file is in wrong format', 23: 'Script engine terminated unexpectedly',
    24: 'Invalid parameters passed to the updater APIs', 25: 'Unable to de-compress file',
    26: 'Unable to find valid repository', 27: 'Update callback plugin error occurred',
    28: 'This product is not supported on this platform',
    29: 'Stop Update could not fully complete but did initiate the stop process',
    30: 'Generic memory allocation error occurred',
    31: 'Update failed as another update session is running',
    32: 'Update failed due to a directory creation error',
    34: 'Incompatibility detected as dependent product is not installed',
    35: 'Incompatibility detected as incompatible product is installed or it is an '
        'unsupported version',
    36: 'Incompatibility detected as conflict product is installed',
    50: 'Policy retrieval from datastore failed',
    51: 'Agent failed to connect to product manager to start enforcement session',
    52: 'Primary point product plugin verification failed',
    53: 'Point product plugin may not exist or may not be functioning',
    54: 'Unknown policy enforcement failure occured', 55: 'Error occurred while parsing policies',
    56: 'Policy may not exist for the point product', 57: 'Timeout occurred during LPC operation',
    58: 'Generic LPC failure on policy enforcement',
    59: 'Product may not be functioning as expected', 60: 'User-based policy enforcement failed',
    61: 'Generic LPC failure on policy enforcement',
    80: 'Property collection failed due to memory constraint',
    81: 'Product management failure during property collection',
    82: 'Plugin management failure during property collection',
    83: 'Unknown failure occurred on property collection',
    84: 'Point product plugin may not exist', 85: 'Point product plugin may not be valid',
    86: 'Point product may not be installed or may not be functioning',
    87: 'Point product plugin library load failed',
    88: 'Communication time out occurred over LPC',
    89: 'Unknown communication failure occurred over LPC',
    90: 'Point product may not be functioning as expected',
    91: 'Agent failed to retrieve properties via product manager',
    92: 'Error occurred while processing property data',
    93: 'Unknown communication failure occurred over LPC',
    94: 'Unknown communication failure occurred over LPC',
    16038: 'Installation failed due to The TA version installed on the managed endpoint is '
        'lower than the version carried in the ENS installer',
    40000: 'Invalid command line option passed during installation. Please see KB91310.',
    40001: 'Invalid command line option passed during installation. Please see KB88299.',
    40002: '64bit MFEcma 5.6.4-110 or above is required for installation to continue.',
    40003: 'Installation failed. Check log file for more details - /tmp/enslfw-epo-setup.log',
    40004: 'Installation failed. Check log file for more details - /tmp/ensltp-epo-setup.log',
    40005: 'Failed to extract downloaded installation file.',
    40006: 'Product is unsupported on this distribution. Please see KB91326.',
    40007: 'Product is unsupported on this distribution. Please see KB87073.',
    40008: 'Installation was successful. Please reboot the system to complete the installation.',
    40009: 'Installation failed as MUE script could not be downloaded',
    40010: 'Installation failed as product could not be downloaded',
    40011: 'Installation failed as ESP Kernel Module MUE script could not be downloaded',
    40012: 'Installation failed as ESP Kernel Module script could not be downloaded',
    40013: 'Installation failed as MUE script could not be downloaded',
    40014: 'Installation failed as product could not be downloaded',
    40015: 'Installation failed due to insufficient space in temporary directory',
    40016: 'Installation failed due to insufficient space in temporary directory',
    40017: 'Installation failed due to insufficient space in /opt',
    40018: 'Installation failed due to insufficient space in /opt',
    40019: 'You do not have the permission to run the installation script. Use alttmppath to'
        ' specify an alternate directory that has the required permission to run the '
        'script.',
    40020: 'You do not have the permission to run the installation script inside the '
        'alttmppath directory. Specify a different directory that has the required '
        'permission to run the script.',
    40021: 'Installation failed due to insufficient space in /var',
    40100: 'Installation is canceled due to the detection of unsupported Trellix Agent '
        'version. For the list of supported Trellix Agent versions, see Trellix KB84934.',
    40101: 'Installation is canceled on the unsupported operating system version. For the '
        'list of supported operating systems, see Trellix KB84934.',
    40102: 'Installation is canceled due to the detection of competitor software. Uninstall '
        'the competitor software before deploying the software. For more information, see'
        ' Trellix KB78192.',
    40103: 'Installation is canceled as macOS server is configured on the system.  The '
        'product does not co-exist with macOS server.',
    40104: 'Installation is canceled as the installer detected the user name “Virex” in the '
        'system. Remove or change the user name before deploying the software.',
    40105: 'Invalid command-line argument is passed during the installation. For more '
        'information, see KB85505.',
    40106: 'Installation is failed due to insufficient disk space.',
    40107: 'Installation is canceled due to the failure in unloading the '
        'com.McAfee.FMPSysCore kernel extension.',
    40108: 'Installation is canceled due to the failure in unloading the com.McAfee.mfeaac '
        'kernel extension.',
    40109: 'Installation is canceled due to the failure in stopping the Trellix common process.',
    40110: 'Installation is canceled since Threat Prevention is not detected on the system. '
        'Install Threat Prevention first, then deploy the software.',
    40111: 'Installation is canceled due to the detection of unsupported Threat Prevention '
        'version. Install the supported version of Threat Prevention, then deploy the '
        'software.',
    40112: 'Installation is canceled due to the failure in license file creation.',
    40113: 'Installation is canceled due to the presence of temporary files from previous '
        'installation.',
}

# Module Name of the ENS threat events (EPExtendedEvent.BladeName).
ENS_MODULES = {
    'IDS_BLADE_NAME_SPB': 'Threat Prevention', 'IDS_BLADE_NAME_FW': 'Firewall',
    'IDS_BLADE_NAME_WP': 'Web Control', 'IDS_BLADE_NAME_GEN': 'Common',
    'IDS_BLADE_NAME_TIE': 'Adaptive Threat Protection',
    'IDS_BLADE_NAME_DSP': 'Storage Protection',
}

# Attack Vector Type of the ENS threat events
# (EPExtendedEvent.AttackVectorType).
ATTACK_VECTOR_TYPES = {
    0: 'None', 1: 'Web', 2: 'External Device', 3: 'Network', 4: 'Local System', 5: 'File Share',
}

# Direction of the ENS threat events (EPExtendedEvent.Direction).
DIRECTIONS = {
    0: 'Incoming', 1: 'Outgoing',
}

# Balance Security For of the ATP events
# (JTIClientEventInfoView.SecurityPosture): the Rule Group of the ATP policy.
SECURITY_POSTURES = {
    'Low': 'Productivity', 'Medium': 'Balanced', 'High': 'Security',
}

# ML Protect Scanning - Sensitivity level of the ATP events
# (JTIClientEventInfoView.RPSensitivityLevel).
SENSITIVITY_LEVELS = {
    '0': 'Low', '1': 'Medium', '2': 'High',
}

# Event Display Name of the Solidcore events (SCOR_EVENTS.EVT_DISPLAY_KEY).
SC_EVENT_NAMES = {
    'activex_install_allowed': 'ActiveX Installation Allowed',
    'activex_install_prevented': 'ActiveX Installation Prevented',
    'closed_update_mode': 'Closed Update Mode', 'clogged_data_deleted': 'Clogged Data Deleted',
    'command_executed': 'Command Executed',
    'data_congestion_detected': 'Data Congestion Detected',
    'data_stream_created': 'Alternate Data Stream Created',
    'data_stream_deleted': 'Alternate Data Stream Deleted',
    'data_stream_modified': 'Alternate Data Stream Modified',
    'data_stream_renamed': 'Alternate Data Stream Renamed',
    'data_stream_attr_modified': 'Attribute Modified in Data Stream',
    'data_stream_attr_set': 'Attribute Added in Data Stream',
    'data_stream_attr_clear': 'Attribute Cleared in Data Stream',
    'disabled': 'Started Disabled Mode', 'enabled': 'Started Enabled Mode',
    'disabled_on_reboot': 'Disabled Mode deferred', 'enabled_on_reboot': 'Enabled Mode deferred',
    'end_observe': 'End Observe Mode', 'end_observe_on_reboot': 'End Observe Mode deferred',
    'execution_denied': 'Execution Denied', 'vtp_trusted': 'VTP Trusted',
    'booting_inventory_mode': 'Booting Inventory Mode',
    'inventory_mode_deferred': 'Inventory Mode deferred',
    'end_inventory_mode_deferred': 'Closed Inventory Mode ',
    'file_acl_modified': 'File ACL Modified', 'file_attribute_cleared': 'File Attribute Cleared',
    'file_attribute_modified': 'File Attribute Modified',
    'file_attribute_set': 'File Attribute Set', 'file_created': 'File Created',
    'file_deleted': 'File Deleted', 'file_modified': 'File Modified',
    'file_ownership_changed': 'File Ownership Changed', 'file_read_denied': 'File Read Denied',
    'file_read_update': 'File Read in Update mode', 'file_renamed': 'File Renamed',
    'file_solidified': 'File Solidified', 'file_unsolidified': 'File Unsolidified',
    'file_write_denied': 'File Write Denied',
    'initial_scan_task_completed': 'Initial Scan Completed',
    'inventory_corrupted': 'Inventory Corrupted', 'inventory_recovered': 'Recovered Inventory',
    'inventory_recovery_failed': 'Unable to Recover Inventory  ',
    'pull_inventory_ended': 'Pull Inventory Completed',
    'malicious_file_found': 'Malicious File Found',
    'malicious_file_is_trusted': 'Malicious File is Trusted',
    'module_loading_failed': 'Module Loading Failed',
    'nx_violation_detected': 'Nx Violation Detected',
    'begin_observe_on_reboot': 'Observe Mode deferred',
    'opened_update_mode': 'Opened Update Mode',
    'package_modification_allowed': 'Installation Allowed',
    'package_modification_prevented': 'Installation Denied',
    'prevented_unauth_api_call': 'Unauthorized API Call Prevented ',
    'process_exited': 'Process Exited', 'process_hijacked': 'Process Hijack Attempted',
    'process_started': 'Process Started', 'process_terminated': 'Process Terminated',
    'registry_created': 'Registry Created', 'registry_deleted': 'Registry Deleted',
    'registry_modified': 'Registry Modified', 'registry_write_denied': 'Registry Write Denied',
    'begin_observe': 'Start Observe Mode', 'booted_in_update_mode': 'Started Update Mode',
    'booting_observe': 'Started Observe mode', 'throttling_cache_full': 'Data Dropped',
    'throttling_started': 'Data Throttled', 'trial_license_expired': 'Trial license expired',
    'update_mode_on_reboot': 'Update Mode deferred',
    'user_account_created': 'User Account Created',
    'user_account_deleted': 'User Account Deleted',
    'User_account_modified': 'User Account Modified', 'user_logged_off': 'User Logged Off',
    'user_logon_failed': 'User Logon Failed', 'user_logged_on': 'User Logged On',
    'vasr_violation_detected': 'VASR Violation Detected',
    'local_cli_access_disabled': 'Disabled Local CLI Access',
    'local_cli_recover_success': 'Recovered Local CLI',
    'local_cli_recover_failed': 'Unable to Recover Local CLI',
    'prevented_file_execution': 'Prevented File Execution',
    'observed_file_execution': 'Observed File Execution',
    'blocked_process_interactive_mode': 'Blocked Interactive Mode of Process',
}

# Reconciliation Status of the Solidcore events (SCOR_EVENTS.RECON_FLAG).
RECONCILIATION_STATUSES = {
    0: 'Not yet Reconciled', 1: 'Do not Reconcile', 2: 'To be Reconciled', 3: 'Authorized',
    4: 'Multiple Match', 5: 'Unauthorized', 6: 'Unauthorized but Reconciled',
    10: 'Unauthorized Permanently',
}

# Deny Reason of the Solidcore events (SCOR_EVENTS.EVT_DENY_REASON_ID): the
# codes of the Solidcore extension (EventConstants.DENY_REASON); 786432, a
# malicious SHA-1 found by ATD, has the TIE label.
DENY_REASONS = {
    2: 'Local allow list: File not present in allow list',
    4: 'Local allow list: File SHA-1 mismatch',
    32: 'Application Control Policy - File banned by name',
    64: 'Application Control Policy - File banned by SHA-1',
    256: 'Application Control Policy - Network path not trusted',
    512: 'Application Control Policy - Removable media not trusted',
    4096: 'Application Control Policy - File execution denied by user',
    65536: 'TIE - Malicious Certificate', 131072: 'TIE - Malicious process SHA-1',
    262144: 'GTI - Malicious Certificate', 524288: 'GTI - Malicious process SHA-1',
    786432: 'TIE - Malicious process SHA-1',
}

# Generated by an Updater / in an Update Window of the Solidcore events
# (SCOR_EVENTS.IS_UPDATER, IS_WINDOW).
YES_NO = {
    'Y': 'Yes', 'N': 'No',
}

# Threat Type of the threat events (EPOEvents.ThreatType).
THREAT_TYPES = {
    'app': 'Potentially Unwanted Program', 'joke': 'Joke', 'test': 'Test', 'virus': 'Virus',
    'trojan': 'Trojan', 'app_adware': 'Adware', 'app_dialer': 'Dialer', 'app_spyware': 'Spyware',
    'app_keylogger': 'Key Logger', 'app_pwcracker': 'Password Cracker',
    'app_remoteadmin': 'Remote Administration Tool', 'detection.type.na': 'Not Applicable',
    'IDS_ALERT_DET_TYP_NOT': 'Not specified', 'IDS_ALERT_DET_TYP_STE': 'Stealth',
    'IDS_THREAT_TYPE_VALUE_AP': 'Access Protection', 'IDS_THREAT_TYPE_VALUE_SP': 'Self Protection',
    'IDS_THREAT_TYPE_VALUE_BOP': 'Exploit Prevention',
    'IDS_THREAT_TYPE_VALUE_NIPS': 'Network Intrusion Prevention System ',
    'IDS_THREAT_TYPE_VALUE_DACAP': 'Dynamic Application Containment',
}

# Name of the ATP rules by id (the Rule ID of an ATP event, 0 for no rule).
ATP_RULE_NAMES = {rule[0]: rule[-1] for rule in ATP_RULES}

# Column of the event description joined to the event tables.
DESCRIPTION = 'EPOEventFilterDesc.Name'


def _date(text):
    """
    Returns the datetime of a date of the Web API, or None.

    >>> _date('2026-10-17T23:18:29+02:00').hour, _date(None)
    (23, None)
    """
    return datetime.datetime.fromisoformat(text) if text else None


def _text(value):
    """
    Returns a value as Markdown table text: '' for None, the date as
    "YYYY-MM-DD hh:mm:ss".

    >>> _text(None), _text(_date('2026-10-17T23:18:29+02:00'))
    ('', '2026-10-17 23:18:29')
    """
    if value is None:
        return ''
    if isinstance(value, datetime.datetime):
        return value.strftime('%Y-%m-%d %H:%M:%S')
    return str(value)


class _Row():
    """
    Base of the row objects: COLUMNS maps the attributes to the columns of
    the table (TABLE), LABELS gives the console label of the attributes.
    """

    TABLE = ''
    COLUMNS = {}
    DATES = ()
    LABELS = {}

    def __init__(self, **values):
        """
        :param: values: The attributes (keys of COLUMNS).
        """
        unknown = set(values) - set(self.COLUMNS) - {'description'}
        if unknown:
            raise ValueError('Unknown attributes: {}.'.format(', '.join(sorted(unknown))))
        for attribute in self.COLUMNS:
            setattr(self, attribute, values.get(attribute))
        self.description = values.get('description')
        self.raw = {}

    @classmethod
    def from_row(cls, row):
        """
        Returns the object of a query row ({"Table.Column": value}); the
        columns missing from the row are None.
        """
        values = {attribute: row.get('{}.{}'.format(cls.TABLE, column))
                  for attribute, column in cls.COLUMNS.items()}
        for attribute in cls.DATES:
            values[attribute] = _date(values[attribute])
        values['description'] = row.get(DESCRIPTION)
        item = cls(**values)
        item.raw = row
        return item

    def value(self, attribute):
        """
        Returns an attribute as the console shows it (labels of the codes,
        dates as text).
        """
        label = getattr(self, attribute + '_label', None)
        return _text(label if label is not None else getattr(self, attribute))


def _table(items, columns, title):
    """
    Returns row objects as a Markdown table of the attributes given, with
    the console labels.
    """
    if not items:
        return '# {}\n\n*None*\n'.format(Policy.md_heading(title))
    labels = type(items[0]).LABELS
    lines = ['# ' + Policy.md_heading(title), '',
             '| ' + ' | '.join(labels.get(column, column) for column in columns) + ' |',
             '|' + '---|' * len(columns)]
    for item in items:
        lines.append('| ' + ' | '.join(Policy.md_escape(item.value(column))
                                       for column in columns) + ' |')
    return '\n'.join(lines)


class AuditEntry(_Row):
    """
    An entry of the Audit Log (Menu > User Management > Audit Log): who did
    what, when, and whether it succeeded.

    >>> AuditEntry.from_row({'OrionAuditLog.UserName': 'admin', 'OrionAuditLog.Priority': 3,
    ...     'OrionAuditLog.CmdName': 'Logon Attempt', 'OrionAuditLog.Success': True,
    ...     'OrionAuditLog.StartTime': '2026-10-17T23:18:29+02:00'})
    <AuditEntry 2026-10-17 23:18:29 admin: Logon Attempt (Successful)>
    """

    TABLE = 'OrionAuditLog'
    COLUMNS = {'user': 'UserName', 'priority': 'Priority', 'action': 'CmdName',
               'details': 'Message', 'success': 'Success', 'start': 'StartTime',
               'end': 'EndTime'}
    DATES = ('start', 'end')
    LABELS = {'user': 'User Name', 'priority': 'Priority', 'action': 'Action',
              'details': 'Details', 'success': 'Status', 'start': 'Start Time',
              'end': 'Completion Time'}

    def __repr__(self):
        """
        Shows the start, the user, the action and the status.
        """
        return '<AuditEntry {} {}: {} ({})>'.format(_text(self.start), self.user, self.action,
                                                   self.success_label)

    @property
    def priority_label(self):
        """
        The Priority as the console shows it (High, Medium, Low).

        >>> AuditEntry(priority=1).priority_label
        'High'
        """
        return AUDIT_PRIORITIES.get(self.priority, None if self.priority is None
                                    else str(self.priority))

    @property
    def success_label(self):
        """
        The Status as the console shows it (Successful or Failed).

        >>> AuditEntry(success=False).success_label
        'Failed'
        """
        return None if self.success is None else 'Successful' if self.success else 'Failed'


def audit_to_markdown(entries, title='Audit Log',
                      columns=('start', 'user', 'priority', 'action', 'success', 'details')):
    """
    Returns Audit Log entries as a Markdown table (console labels).

    >>> print(audit_to_markdown([AuditEntry(user='admin', action='Logon Attempt', success=True)],
    ...                         columns=('user', 'action', 'success')))
    # Audit Log
    <BLANKLINE>
    | User Name | Action | Status |
    |---|---|---|
    | admin | Logon Attempt | Successful |
    """
    return _table(entries, columns, title)


class ThreatEvent(_Row):
    """
    A threat event (Menu > Reporting > Threat Event Log): what product
    detected what on which system, the event description, severity,
    category and action taken.

    >>> ThreatEvent(event_id=1095, target_host='PC01').event_id
    1095
    """

    TABLE = 'EPOEvents'
    COLUMNS = {
        'server': 'ServerID', 'received': 'ReceivedUTC', 'generated': 'DetectedUTC',
        'event_time': 'EventTimeLocal', 'agent_guid': 'AgentGUID', 'product_id': 'Analyzer',
        'product': 'AnalyzerName', 'product_version': 'AnalyzerVersion',
        'product_host': 'AnalyzerHostName', 'product_ip': 'AnalyzerIPV6',
        'product_mac': 'AnalyzerMAC', 'dat_version': 'AnalyzerDATVersion',
        'engine_version': 'AnalyzerEngineVersion', 'source_host': 'SourceHostName',
        'source_ip': 'SourceIPV6', 'source_mac': 'SourceMAC', 'source_user': 'SourceUserName',
        'source_process': 'SourceProcessName', 'source_url': 'SourceURL',
        'target_host': 'TargetHostName', 'target_ip': 'TargetIPV6', 'target_mac': 'TargetMAC',
        'target_user': 'TargetUserName', 'target_port': 'TargetPort',
        'target_protocol': 'TargetProtocol', 'target_process': 'TargetProcessName',
        'target_file': 'TargetFileName', 'category': 'ThreatCategory', 'event_id': 'ThreatEventID',
        'severity': 'ThreatSeverity', 'threat_name': 'ThreatName', 'threat_type': 'ThreatType',
        'action': 'ThreatActionTaken', 'handled': 'ThreatHandled',
        'detection_method': 'AnalyzerDetectionMethod'}
    DATES = ('received', 'generated', 'event_time')
    LABELS = {
        'server': 'Server ID', 'received': 'Event Received Time', 'generated': 'Event Generated Time',
        'event_time': 'Preferred Event Time', 'agent_guid': 'Trellix Agent GUID',
        'product_id': 'Detecting Prod ID (deprecated)', 'product': 'Detecting Product Name',
        'product_version': 'Detecting Product Version',
        'product_host': 'Detecting Product Host Name', 'product_ip': 'Detecting Product IP address',
        'product_mac': 'Detecting Product MAC Address', 'dat_version': 'DAT Version',
        'engine_version': 'Engine Version', 'source_host': 'Threat Source Host Name',
        'source_ip': 'Threat Source IP address', 'source_mac': 'Threat Source MAC Address',
        'source_user': 'Threat Source User Name', 'source_process': 'Threat Source Process Name',
        'source_url': 'Threat Source URL', 'target_host': 'Threat Target Host Name',
        'target_ip': 'Threat Target IP address', 'target_mac': 'Threat Target MAC Address',
        'target_user': 'Threat Target User Name', 'target_port': 'Threat Target Port Number',
        'target_protocol': 'Threat Target Network Protocol',
        'target_process': 'Threat Target Process Name', 'target_file': 'Threat Target File Path',
        'category': 'Event Category', 'event_id': 'Event ID', 'severity': 'Threat Severity',
        'threat_name': 'Threat Name', 'threat_type': 'Threat Type', 'action': 'Action Taken',
        'handled': 'Threat Handled', 'detection_method': 'Analyzer Detection Method',
        'description': 'Event Description'}

    def __init__(self, **values):
        """
        :param: values: The attributes (keys of COLUMNS); the details of the
                        products are set by from_row().
        """
        super(ThreatEvent, self).__init__(**values)
        self.ens = None
        self.atp = None

    @classmethod
    def from_row(cls, row):
        """
        Returns the event of a query row; the columns of the detail tables
        joined to EPOEvents (one row per event) give the ENS details
        (EPExtendedEvent: event.ens) and the ATP details
        (JTIClientEventInfoView: event.atp), None when the row has none.
        The ENS columns can be selected in a query on EPOEvents; the ATP
        table only joins towards EPOEvents (its foreign key has no inverse:
        from EPOEvents its columns come back empty): query
        JTIClientEventInfoView with EPOEvents columns.

        >>> event = ThreatEvent.from_row({'EPOEvents.ThreatEventID': 1095,
        ...     'EPExtendedEvent.AttackVectorType': 4, 'JTIClientEventInfoView.RuleID': 258})
        >>> event.ens.attack_vector_type_label, event.atp.rule_label[:42]
        ('Local System', 'Detect most likely masqueraded files which')
        """
        event = super(ThreatEvent, cls).from_row(row)
        for attribute, details in (('ens', ENSEventDetails), ('atp', ATPEventDetails)):
            if any(key.startswith(details.TABLE + '.') for key in row):
                setattr(event, attribute, details.from_row(row))
        return event

    def __repr__(self):
        """
        Shows the event ID, its description and the target system.
        """
        return '<ThreatEvent {} {}on {}>'.format(
            self.event_id, self.description + ' ' if self.description else '', self.target_host)

    @property
    def severity_label(self):
        """
        The Threat Severity as the console shows it (Emergency ... Debug).

        >>> ThreatEvent(severity=2).severity_label
        'Critical'
        """
        return THREAT_SEVERITIES.get(self.severity, None if self.severity is None
                                     else str(self.severity))

    @property
    def action_label(self):
        """
        The Action Taken as the console shows it.

        >>> ThreatEvent(action='IDS_ACTION_WOULD_BLOCK').action_label
        'Would block'
        """
        return ACTIONS.get(self.action, self.action)

    @property
    def category_label(self):
        """
        The Event Category as the console shows it.

        >>> ThreatEvent(category='hip.file').category_label
        'Access Protection'
        """
        return EVENT_CATEGORIES.get(self.category, self.category)

    @property
    def threat_type_label(self):
        """
        The Threat Type as the console shows it.

        >>> ThreatEvent(threat_type='IDS_THREAT_TYPE_VALUE_BOP').threat_type_label
        'Exploit Prevention'
        """
        return THREAT_TYPES.get(self.threat_type, self.threat_type)


def threat_events_to_markdown(events, title='Threat Events',
                              columns=('generated', 'target_host', 'product', 'event_id',
                                       'description', 'severity', 'action', 'threat_name')):
    """
    Returns threat events as a Markdown table (console labels).

    >>> print(threat_events_to_markdown([ThreatEvent(event_id=20720, severity=3,
    ...     description='Execution Denied')], columns=('event_id', 'description', 'severity')))
    # Threat Events
    <BLANKLINE>
    | Event ID | Event Description | Threat Severity |
    |---|---|---|
    | 20720 | Execution Denied | Error |
    """
    return _table(events, columns, title)


class ClientEvent(_Row):
    """
    A client event (Client Events queries): updates and deployments of the
    products on the systems, with their result.

    >>> ClientEvent(event_id=2402, severity=4, host='PC01')
    <ClientEvent 2402 on PC01>
    """

    TABLE = 'EPOProductEvents'
    COLUMNS = {'agent_guid': 'AgentGUID', 'event_id': 'TVDEventID', 'severity': 'TVDSeverity',
               'received': 'ReceivedUTC', 'generated': 'DetectedUTC', 'host': 'HostName',
               'user': 'UserName', 'ip': 'IPV6', 'version': 'version', 'hotfix': 'SPHotFix',
               'extra_dats': 'ExtraDATNames', 'event_type': 'Type', 'error': 'Error',
               'locale': 'Locale', 'site': 'SiteName', 'initiator_id': 'InitiatorID',
               'initiator_type': 'InitiatorType'}
    DATES = ('received', 'generated')
    LABELS = {'agent_guid': 'Trellix Agent GUID', 'event_id': 'Event ID', 'severity': 'Severity',
              'received': 'Event Received Time', 'generated': 'Event Generated Time',
              'host': 'Host Name', 'user': 'User Name', 'ip': 'IP address', 'version': 'Version',
              'hotfix': 'SP hotfix', 'extra_dats': 'Extra DAT Names', 'event_type': 'Event Type',
              'error': 'Error Code', 'locale': 'Locale', 'site': 'Site Name',
              'initiator_id': 'Initiator ID', 'initiator_type': 'Initiator Type',
              'description': 'Event Description'}

    def __repr__(self):
        """
        Shows the event ID, its description and the system.
        """
        return '<ClientEvent {} {}on {}>'.format(
            self.event_id, self.description + ' ' if self.description else '', self.host)

    @property
    def severity_label(self):
        """
        The Severity as the console shows it (Informational ... Critical).

        >>> ClientEvent(severity=4).severity_label
        'Critical'
        """
        return CLIENT_SEVERITIES.get(self.severity, None if self.severity is None
                                     else str(self.severity))

    @property
    def error_label(self):
        """
        The Error Code as the Query Builder shows it.

        >>> ClientEvent(error=83).error_label
        'Unknown failure occurred on property collection'
        >>> ClientEvent(error=12345).error_label
        '12345'
        """
        return CLIENT_ERRORS.get(self.error, None if self.error is None else str(self.error))


def client_events_to_markdown(events, title='Client Events',
                              columns=('generated', 'host', 'event_id', 'description', 'severity',
                                       'event_type', 'version', 'error')):
    """
    Returns client events as a Markdown table (console labels).

    >>> print(client_events_to_markdown([ClientEvent(event_id=2401, severity=0)],
    ...                                 columns=('event_id', 'severity')))
    # Client Events
    <BLANKLINE>
    | Event ID | Severity |
    |---|---|
    | 2401 | Informational |
    """
    return _table(events, columns, title)


# ------------------------------ ENS descriptions ------------------------------
def _ens_text(key):
    """
    Returns the console text of a key of the ENS extension (es.eventtexts),
    or the key when the extension has no text for it (as the console
    resources do).

    >>> _ens_text('IDS_AP_RULE_PREVENT_LAUNCHING_PROGRAMFILES')
    'Internet Explorer launching files from the Downloaded Program Files folder'
    """
    return ens_texts.TEXTS.get(key, ens_texts.TEMPLATES.get(key, key))


def _ens_timestamp(value):
    """
    Returns a ThreatTimestamp of a description (UTC, yyyy-MM-ddTHH:mm:ss) as
    "YYYY-MM-DD HH:MM:SS UTC", or the value when it is not a date.

    >>> _ens_timestamp('2026-10-24T08:15:00'), _ens_timestamp('soon')
    ('2026-10-24 08:15:00 UTC', 'soon')
    """
    try:
        date = datetime.datetime.strptime(value.strip(), '%Y-%m-%dT%H:%M:%S')
    except ValueError:
        return value
    return date.strftime('%Y-%m-%d %H:%M:%S UTC')


def ens_description(value):
    """
    Returns an ENS event description (EPExtendedEvent.NaturalLangDescription,
    "<template key>|Name=value|...") as the console shows it, following the
    formatter of the ENS extension (DescriptiveAttackDataDA): the template
    text, each %Name% replaced by its value (%%Name%% by the label of the
    value: action, threat type, category, severity, access requested), then
    each remaining %KEY% replaced by the text of that key (e.g. the analyzer
    rule name), or by KEY itself when it has no text (the console resources
    return the key: "%%TaskName%%" gives the task name). A description whose
    template the extension doesn't know (e.g. the plain texts of the Linux
    clients) is returned as stored.

    >>> text = ens_description('IDS_NATURAL_LANG_DESC_DETECTION_APSP_5|TargetPath=/tmp|'
    ...     'TargetName=x|AnalyzerRuleName=IDS_AP_RULE_PREVENT_LAUNCHING_PROGRAMFILES|'
    ...     'SourceFilePath=/opt|SourceProcessName=edge|SourceUserName=Demo')
    >>> print(text[:60])
    T1562.001 Demo ran /opt\\edge, which accessed the file /tmp\\x
    >>> print(text[62:143])
    violating the rule "Internet Explorer launching files from the Downloaded Program
    >>> ens_description('Custom text'), ens_description(None)
    ('Custom text', None)
    """
    if not value:
        return value
    parts = value.strip().split('|')
    key = ens_texts.ALIASES.get(parts[0], parts[0])
    if key not in ens_texts.TEMPLATES:
        return value
    text = ens_texts.TEMPLATES[key]
    if parts[0] in ens_texts.NO_VALUES:
        return text
    labels = {'ThreatActionTaken': ACTIONS, 'ThreatType': THREAT_TYPES,
              'ThreatCategory': EVENT_CATEGORIES}
    for part in parts[1:]:
        if '=' not in part:
            continue
        # As the console: the value stops at the next "=".
        name, item = part.split('=')[0], part.split('=')[1]
        if name in labels:
            text = text.replace('%%{}%%'.format(name), labels[name].get(item, item))
        elif name == 'ThreatSeverity':
            label = THREAT_SEVERITIES.get(int(item)) if item.strip().isdigit() else None
            text = text.replace('%%ThreatSeverity%%', label or item)
        elif name == 'AccessRequested':
            text = text.replace('%%AccessRequested%%', ', '.join(
                _ens_text(access) for access in item.strip().split('*')))
        elif name == 'ThreatTimestamp':
            text = text.replace('%ThreatTimestamp%', _ens_timestamp(item))
        elif name == 'TaskName':
            task = item.strip()
            text = text.replace('%TaskName%', _ens_text('technologytype.oas')
                                if task == 'IDS_OAS_TASK_NAME' else _ens_text(task))
        elif name in ('TargetReputation', 'TargetType'):
            text = text.replace('%{}%'.format(name), _ens_text(item.strip()))
        else:
            text = text.replace('%{}%'.format(name), item)
    # The remaining %KEY% (the values of %%Name%%): their texts.
    tokens, start = [], 0
    while True:
        first = text.find('%', start)
        second = text.find('%', first + 1) if first >= 0 else -1
        if first < 0 or second < 0:
            break
        tokens.append(text[first + 1:second])
        start = second + 1
    for token in tokens:
        if token.strip():
            text = text.replace('%{}%'.format(token), _ens_text(token))
    return text


class ENSEventDetails(_Row):
    """
    The ENS details of a threat event (EPExtendedEvent, joined to EPOEvents
    by the event id: query EPOEvents with EPExtendedEvent columns): module,
    analyzer rule, source and target process, file, device, URL, actions.
    The analyzer rule name and the description are stored as keys of the
    ENS extension (the description a template with its values:
    "IDS_NATURAL_LANG_DESC_...|TargetPath=...|..."): analyzer_rule_name_label
    and natural_description_label give them as the console shows them (the
    texts of es.eventtexts).

    >>> ENSEventDetails(module='IDS_BLADE_NAME_SPB', attack_vector_type=5).value('module')
    'Threat Prevention'
    """

    TABLE = 'EPExtendedEvent'
    COLUMNS = {
    'location': 'Location', 'module': 'BladeName',
    'analyzer_technology_version': 'AnalyzerTechnologyVersion',
    'analyzer_content_creation_date': 'AnalyzerContentCreationDate',
    'analyzer_content_version': 'AnalyzerContentVersion',
    'amcore_content_version': 'AMCoreContentVersion', 'analyzer_rule_id': 'AnalyzerRuleID',
    'analyzer_rule_name': 'AnalyzerRuleName', 'analyzer_reg_info': 'AnalyzerRegInfo',
    'analyzer_gti_query': 'AnalyzerGTIQuery',
    'threat_detected_on_creation': 'ThreatDetectedOnCreation', 'threat_impact': 'ThreatImpact',
    'source_port': 'SourcePort', 'source_share_name': 'SourceShareName',
    'source_process_hash': 'SourceProcessHash', 'source_process_signed': 'SourceProcessSigned',
    'source_process_signer': 'SourceProcessSigner',
    'source_parent_process_name': 'SourceParentProcessName',
    'source_parent_process_hash': 'SourceParentProcessHash',
    'source_parent_process_signed': 'SourceParentProcessSigned',
    'source_parent_process_signer': 'SourceParentProcessSigner',
    'source_file_path': 'SourceFilePath', 'source_file_size': 'SourceFileSize',
    'source_hash': 'SourceHash', 'source_signed': 'SourceSigned', 'source_signer': 'SourceSigner',
    'source_modify_time': 'SourceModifyTime', 'source_access_time': 'SourceAccessTime',
    'source_create_time': 'SourceCreateTime',
    'source_device_display_name': 'SourceDeviceDisplayName',
    'source_device_serial_number': 'SourceDeviceSerialNumber',
    'source_device_vid': 'SourceDeviceVID', 'source_device_pid': 'SourceDevicePID',
    'source_description': 'SourceDescription', 'source_url_rating_code': 'SourceURLRatingCode',
    'source_url_web_category': 'SourceURLWebCategory', 'target_url': 'TargetURL',
    'target_share_name': 'TargetShareName', 'target_hash': 'TargetHash',
    'target_signed': 'TargetSigned', 'target_signer': 'TargetSigner',
    'target_parent_process_signed': 'TargetParentProcessSigned',
    'target_parent_process_signer': 'TargetParentProcessSigner',
    'target_parent_process_name': 'TargetParentProcessName',
    'target_parent_process_hash': 'TargetParentProcessHash', 'target_name': 'TargetName',
    'target_path': 'TargetPath', 'target_file_size': 'TargetFileSize',
    'target_modify_time': 'TargetModifyTime', 'target_access_time': 'TargetAccessTime',
    'target_create_time': 'TargetCreateTime',
    'target_device_display_name': 'TargetDeviceDisplayName',
    'target_device_serial_number': 'TargetDeviceSerialNumber',
    'target_device_vid': 'TargetDeviceVID', 'target_device_pid': 'TargetDevicePID',
    'target_description': 'TargetDescription', 'cleanable': 'Cleanable', 'task_name': 'TaskName',
    'api_name': 'APIName', 'first_attempted_action': 'FirstAttemptedAction',
    'first_action_status': 'FirstActionStatus',
    'second_attempted_action': 'SecondAttemptedAction',
    'second_action_status': 'SecondActionStatus', 'topic': 'Topic',
    'attack_vector_type': 'AttackVectorType', 'access_requested': 'AccessRequested',
    'duration_before_detection': 'DurationBeforeDetection',
    'natural_description': 'NaturalLangDescription', 'direction': 'Direction',
    # ENS 26.11 and later, on-prem only (absent before: None).
    'detection_message': 'DetectionMessage',}
    DATES = ('analyzer_content_creation_date', 'source_modify_time', 'source_access_time',
             'source_create_time', 'target_modify_time', 'target_access_time',
             'target_create_time')
    LABELS = {
    'location': 'Location', 'module': 'Module Name',
    'analyzer_technology_version': 'Analyzer Technology Version',
    'analyzer_content_creation_date': 'Analyzer Content Creation Date',
    'analyzer_content_version': 'Analyzer Content Version',
    'amcore_content_version': 'AMCore Content Version', 'analyzer_rule_id': 'Analyzer Rule ID',
    'analyzer_rule_name': 'Analyzer Rule Name', 'analyzer_reg_info': 'Analyzer Reg Info',
    'analyzer_gti_query': 'Analyzer Trellix GTI Query',
    'threat_detected_on_creation': 'Threat Detected On Creation',
    'threat_impact': 'Threat Impact', 'source_port': 'Source Port',
    'source_share_name': 'Source Share Name', 'source_process_hash': 'Source Process Hash',
    'source_process_signed': 'Source Process Signed',
    'source_process_signer': 'Source Process Signer',
    'source_parent_process_name': 'Source Parent Process Name',
    'source_parent_process_hash': 'Source Parent Process Hash',
    'source_parent_process_signed': 'Source Parent Process Signed',
    'source_parent_process_signer': 'Source Parent Process Signer',
    'source_file_path': 'Source File Path', 'source_file_size': 'Source File Size (Bytes)',
    'source_hash': 'Source File Hash', 'source_signed': 'Source Signed',
    'source_signer': 'Source Signer', 'source_modify_time': 'Source Modify Time',
    'source_access_time': 'Source Access Time', 'source_create_time': 'Source Create Time',
    'source_device_display_name': 'Source Device Display Name',
    'source_device_serial_number': 'Source Device Serial Number',
    'source_device_vid': 'Source Device VID', 'source_device_pid': 'Source Device PID',
    'source_description': 'Source Description',
    'source_url_rating_code': 'Source URL Rating Code',
    'source_url_web_category': 'Source URL Web Category', 'target_url': 'Target URL',
    'target_share_name': 'Target Share Name', 'target_hash': 'Target Hash',
    'target_signed': 'Target Signed', 'target_signer': 'Target Signer',
    'target_parent_process_signed': 'Target Parent Process Signed',
    'target_parent_process_signer': 'Target Parent Process Signer',
    'target_parent_process_name': 'Target Parent Process Name',
    'target_parent_process_hash': 'Target Parent Process Hash', 'target_name': 'Target Name',
    'target_path': 'Target Path', 'target_file_size': 'Target File Size (Bytes)',
    'target_modify_time': 'Target Modify Time', 'target_access_time': 'Target Access Time',
    'target_create_time': 'Target Create Time',
    'target_device_display_name': 'Target Device Display Name',
    'target_device_serial_number': 'Target Device Serial Number',
    'target_device_vid': 'Target Device VID', 'target_device_pid': 'Target Device PID',
    'target_description': 'Target Description', 'cleanable': 'Cleanable',
    'task_name': 'Task Name', 'api_name': 'API Name',
    'first_attempted_action': 'First Attempted Action',
    'first_action_status': 'First Action Status',
    'second_attempted_action': 'Second Attempted Action',
    'second_action_status': 'Second Action Status', 'topic': 'Topic',
    'attack_vector_type': 'Attack Vector Type', 'access_requested': 'Access Requested',
    'duration_before_detection': 'Duration Before Detection (Days)',
    'natural_description': 'Description', 'direction': 'Direction',
    'detection_message': 'Detection Message',}

    def __repr__(self):
        """
        Shows the module and the analyzer rule.
        """
        return '<ENSEventDetails {}{}>'.format(
            self.module_label,
            ': ' + self.analyzer_rule_name_label if self.analyzer_rule_name else '')

    @property
    def analyzer_rule_name_label(self):
        """
        The Analyzer Rule Name as the console shows it (the text of a key of
        the ENS extension, else as stored).

        >>> ENSEventDetails(analyzer_rule_name='IDS_AP_RULE_PREVENT_LAUNCHING_PROGRAMFILES'
        ...                 ).analyzer_rule_name_label[:17]
        'Internet Explorer'
        """
        name = self.analyzer_rule_name
        return _ens_text(name.strip()) if name and name.strip().startswith('IDS_') else name

    @property
    def detection_message_label(self):
        """
        The Detection Message (ENS 26.11) as the console shows it: the text of
        the key IDS_OAS_DEFAULT_THREAT_MESSAGE, else as stored.

        >>> ENSEventDetails(detection_message='IDS_OAS_DEFAULT_THREAT_MESSAGE'
        ...                 ).detection_message_label
        'Trellix Endpoint Security detected a threat.'
        """
        message = self.detection_message
        if message is not None and message.strip() == 'IDS_OAS_DEFAULT_THREAT_MESSAGE':
            return _ens_text('IDS_OAS_DEFAULT_THREAT_MESSAGE')
        return message

    @property
    def natural_description_label(self):
        """
        The Description as the console shows it (see ens_description()).
        """
        return ens_description(self.natural_description)

    @property
    def module_label(self):
        """
        The Module Name as the console shows it (Threat Prevention...).
        """
        return ENS_MODULES.get(self.module, self.module)

    @property
    def attack_vector_type_label(self):
        """
        The Attack Vector Type as the console shows it.

        >>> ENSEventDetails(attack_vector_type=5).attack_vector_type_label
        'File Share'
        """
        return ATTACK_VECTOR_TYPES.get(self.attack_vector_type, None if
                                       self.attack_vector_type is None
                                       else str(self.attack_vector_type))

    @property
    def direction_label(self):
        """
        The Direction as the console shows it (Incoming, Outgoing).
        """
        return DIRECTIONS.get(self.direction, None if self.direction is None
                              else str(self.direction))


class ATPEventDetails(_Row):
    """
    The Adaptive Threat Protection details of a threat event
    (JTIClientEventInfoView, joined to EPOEvents by the event id: query
    JTIClientEventInfoView with EPOEvents columns, the join has no inverse):
    file and certificate hashes, reputation, ATP rule, Rule Group.

    >>> details = ATPEventDetails(reputation='1', rule_id=154, security_posture='High')
    >>> details.reputation_label, details.security_posture_label
    ('Known Malicious', 'Security')
    """

    TABLE = 'JTIClientEventInfoView'
    COLUMNS = {
    'cert_company': 'CertCompany', 'cert_name': 'CertName',
    'cert_public_key_hash': 'CertPKSHA1Hash', 'cert_sha1_hash': 'CertSHA1Hash',
    'content_version': 'ContentVersion', 'detection_type': 'DetectionType',
    'file_company': 'FileCompany', 'file_md5_hash': 'FileMD5Hash',
    'file_sha1_hash': 'FileSHA1Hash', 'prompt_comments': 'PromptComments',
    'object_type': 'ObjectType', 'reputation': 'Reputation', 'rule_id': 'RuleID',
    'security_posture': 'SecurityPosture', 'sensitivity_level': 'RPSensitivityLevel',}
    DATES = ()
    LABELS = {
    'cert_company': 'Certificate Company Creator', 'cert_name': 'Certificate Name',
    'cert_public_key_hash': 'Certificate Public Key Hash', 'cert_sha1_hash': 'Certificate Hash',
    'content_version': 'Content Version', 'detection_type': 'Detection Type',
    'file_company': 'File Company Creator', 'file_md5_hash': 'File MD5 Hash',
    'file_sha1_hash': 'File SHA1 Hash', 'prompt_comments': 'User Prompt Comments',
    'object_type': 'Object Type', 'reputation': 'File Reputation', 'rule_id': 'Rule ID',
    'security_posture': 'Balance Security For',
    'sensitivity_level': 'ML Protect Scanning - Sensitivity level',}

    def __repr__(self):
        """
        Shows the reputation and the rule.
        """
        return '<ATPEventDetails {}{}>'.format(
            self.reputation_label, ', rule {}'.format(self.rule_id) if self.rule_id else '')

    @property
    def reputation_label(self):
        """
        The File Reputation as the console shows it (the TIE levels).
        """
        if self.reputation in (None, ''):
            return None
        level = int(self.reputation) if str(self.reputation).isdigit() else self.reputation
        return TRUST_LEVELS.get(level, str(self.reputation))

    @property
    def rule_label(self):
        """
        The name of the ATP rule (es.atp.rules, the content of the library),
        None for no rule (0), the id for a rule the content doesn't have.

        >>> ATPEventDetails(rule_id=0).rule_label, ATPEventDetails(rule_id=99999).rule_label
        (None, '99999')
        """
        if not self.rule_id:
            return None
        return ATP_RULE_NAMES.get(self.rule_id, str(self.rule_id))

    @property
    def security_posture_label(self):
        """
        The Balance Security For as the console shows it (the Rule Group:
        Productivity, Balanced, Security).
        """
        return SECURITY_POSTURES.get(self.security_posture, self.security_posture)

    @property
    def sensitivity_level_label(self):
        """
        The ML Protect sensitivity level as the console shows it.
        """
        return SENSITIVITY_LEVELS.get(str(self.sensitivity_level), self.sensitivity_level) \
            if self.sensitivity_level is not None else None


class SolidcoreEvent(_Row):
    """
    A Solidcore event (Menu > Reporting > Solidcore Events, SCOR_EVENTS):
    what Application Control or Change Control did on which system, with
    the deny reason and the reputation at the time of the execution.

    >>> event = SolidcoreEvent.from_row({'SCOR_EVENTS.EVT_DISPLAY_KEY': 'execution_denied',
    ...     'SCOR_EVENTS.HOST_NAME': 'PC01', 'SCOR_EVENTS.EVT_DENY_REASON_ID': '2',
    ...     'SCOR_EVENTS.EVT_REPUTATION_SCORE': '0', 'SCOR_EVENTS.THREATSEVERITY': 3})
    >>> event, event.reputation_label, event.severity_label
    (<SolidcoreEvent Execution Denied on PC01>, 'Not Set', 'Error')
    >>> event.deny_reason_label
    'Local allow list: File not present in allow list'
    """

    TABLE = 'SCOR_EVENTS'
    COLUMNS = {
    'generated': 'DETECTEDUTC', 'received': 'RECEIVEDUTC', 'host': 'HOST_NAME',
    'attribute_name': 'EVT_ATTR_NAME', 'comment': 'EVT_COMMENT', 'error': 'EVT_ERROR',
    'event_name': 'EVT_NAME', 'command_line': 'EVT_CMD_LINE', 'command_user': 'EVT_CMD_USER_NAME',
    'command_status': 'EVT_CMD_STATUS', 'sequence': 'EVT_SEQ_NO', 'agent_guid': 'AGENTGUID',
    'logon_host': 'EVT_LOGON_HOST_NAME', 'logon_process': 'EVT_LOGON_PROCESS',
    'logon_remote_host': 'EVT_LOGON_REMOTE_HOST_NAME', 'new_file_name': 'EVT_NEW_FILE_NAME',
    'value1': 'EVT_VALUE1', 'process_id': 'EVT_PROCESS_ID', 'process_name': 'EVT_PROG_NAME',
    'file': 'EVT_OBJECT', 'event': 'EVT_DISPLAY_KEY', 'file_name': 'EVT_FILE_NAME',
    'registry_key': 'EVT_REG_KEY_NAME', 'registry_value_data': 'EVT_REG_VALUE_DATA',
    'registry_value_name': 'EVT_REG_VALUE_NAME', 'registry_value_type': 'EVT_REG_VALUE_TYPE',
    'modification_type': 'EVT_MODIFICATION_TYPE', 'user': 'EVT_ORIG_USER_NAME',
    'performed_by': 'EVT_USER_NAME', 'user_account': 'EVT_USER_ACCOUNT_NAME',
    'workflow_id': 'EVT_WORKFLOW_ID', 'parent_process': 'EVT_PAR_PROC_NAME',
    'parent_process_id': 'EVT_PAR_PROCESS_ID', 'volume': 'EVT_VOLUME_NAME',
    'faulting_address': 'EVT_FAULTING_ADDR', 'event_id': 'THREATEVENTID',
    'severity': 'THREATSEVERITY', 'reconciliation': 'RECON_FLAG',
    'reconciliation_ticket': 'RECON_TIX', 'updater': 'IS_UPDATER', 'update_window': 'IS_WINDOW',
    'api_called': 'EVT_PROCESS_API_NAME', 'return_address': 'EVT_PROCESS_RETURN_ADDRESS',
    'system_call_number': 'EVT_PROCESS_SYS_CALL_NUMBER', 'file_sha1': 'EVT_FILE_SHA1',
    'file_sha256': 'EVT_FILE_SHA256', 'file_md5': 'EVT_FILE_MD5', 'file_type': 'EVT_FILE_TYPE',
    'process_sha1': 'EVT_PROCESS_SHA1', 'process_sha256': 'EVT_PROCESS_SHA256',
    'process_md5': 'EVT_PROCESS_MD5', 'deny_reason': 'EVT_DENY_REASON_ID',
    'reputation': 'EVT_REPUTATION_SCORE', 'user_comments': 'USER_COMMENT',}
    DATES = ('generated', 'received')
    LABELS = {
    'generated': 'Event Generated Time', 'received': 'Event Received Time', 'host': 'System Name',
    'attribute_name': 'Event Attribute Name', 'comment': 'Event Comment', 'error': 'Event Error',
    'event_name': 'Event Name', 'command_line': 'Event Command Line',
    'command_user': 'Event Command User Name', 'command_status': 'Event Command Status',
    'sequence': 'Event Sequence Number', 'agent_guid': 'Agent GUID',
    'logon_host': 'Event Logon System Name', 'logon_process': 'Event Logon Process',
    'logon_remote_host': 'Event Logon Remote System Name', 'new_file_name': 'Event New File Name',
    'value1': 'Event Value1', 'process_id': 'Process ID', 'process_name': 'Process Name',
    'file': 'Event File Name', 'event': 'Event Display Name', 'file_name': 'Evt File Name',
    'registry_key': 'Registry Key Name', 'registry_value_data': 'Registry Value Data',
    'registry_value_name': 'Registry Value Name', 'registry_value_type': 'Registry Value Type',
    'modification_type': 'Event Modification Type', 'user': 'User Name',
    'performed_by': 'Performed By', 'user_account': 'Event User Account Name',
    'workflow_id': 'Workflow ID', 'parent_process': 'Parent Process Name',
    'parent_process_id': 'Parent Process ID', 'volume': 'Volume Name',
    'faulting_address': 'Faulting Address', 'event_id': 'Event ID', 'severity': 'Severity',
    'reconciliation': 'Reconciliation Status', 'reconciliation_ticket': 'Reconciliation Ticket',
    'updater': 'Generated by an Updater', 'update_window': 'Generated in an Update Window',
    'api_called': 'API Called', 'return_address': 'Return Address',
    'system_call_number': 'System Call Number',
    'file_sha1': 'Event File SHA-1 - Solidcore Events',
    'file_sha256': 'Event File SHA-256 - Solidcore Events', 'file_md5': 'Event File MD5',
    'file_type': 'File Type', 'process_sha1': 'Process SHA-1',
    'process_sha256': 'Process SHA-256', 'process_md5': 'Process MD5',
    'deny_reason': 'Deny Reason', 'reputation': 'Reputation (at Time of Execution)',
    'user_comments': 'User Comments',}

    def __repr__(self):
        """
        Shows the event and the system.
        """
        return '<SolidcoreEvent {} on {}>'.format(self.event_label, self.host)

    @property
    def event_label(self):
        """
        The Event Display Name as the console shows it.

        >>> SolidcoreEvent(event='file_modified').event_label
        'File Modified'
        """
        return SC_EVENT_NAMES.get(self.event, self.event)

    @property
    def severity_label(self):
        """
        The Severity, on the scale of the threat events (Emergency ...
        Debug).
        """
        return THREAT_SEVERITIES.get(self.severity, None if self.severity is None
                                     else str(self.severity))

    @property
    def reconciliation_label(self):
        """
        The Reconciliation Status as the console shows it.

        >>> SolidcoreEvent(reconciliation=0).reconciliation_label
        'Not yet Reconciled'
        """
        return RECONCILIATION_STATUSES.get(self.reconciliation, None if self.reconciliation
                                           is None else str(self.reconciliation))

    @property
    def deny_reason_label(self):
        """
        The Deny Reason as the console shows it (a code of the Solidcore
        extension, given as text by the server).
        """
        if self.deny_reason in (None, ''):
            return None
        code = int(self.deny_reason) if str(self.deny_reason).isdigit() else self.deny_reason
        return DENY_REASONS.get(code, str(self.deny_reason))

    @property
    def reputation_label(self):
        """
        The Reputation (at Time of Execution) as the console shows it (the
        TIE levels, 0 Not Set; Not Available when empty).

        >>> SolidcoreEvent(reputation=None).reputation_label
        'Not Available'
        """
        if self.reputation in (None, ''):
            return 'Not Available'
        level = int(self.reputation) if str(self.reputation).isdigit() else self.reputation
        return TRUST_LEVELS.get(level, str(self.reputation))

    @property
    def updater_label(self):
        """
        Generated by an Updater (Yes, No).
        """
        return YES_NO.get(self.updater, self.updater)

    @property
    def update_window_label(self):
        """
        Generated in an Update Window (Yes, No).
        """
        return YES_NO.get(self.update_window, self.update_window)


def solidcore_events_to_markdown(events, title='Solidcore Events',
                                 columns=('generated', 'host', 'event', 'file', 'process_name',
                                          'user', 'deny_reason', 'reputation')):
    """
    Returns Solidcore events as a Markdown table (console labels).

    >>> print(solidcore_events_to_markdown([SolidcoreEvent(event='execution_denied',
    ...     host='PC01', deny_reason='32')], columns=('host', 'event', 'deny_reason')))
    # Solidcore Events
    <BLANKLINE>
    | System Name | Event Display Name | Deny Reason |
    |---|---|---|
    | PC01 | Execution Denied | Application Control Policy - File banned by name |
    """
    return _table(events, columns, title)


class ComplianceRecord(_Row):
    """
    A record of the Compliance History (counts of compliant and
    noncompliant items found by a compliance query run by a server task).

    >>> ComplianceRecord(query='Trellix Agent Compliance Summary', compliant=2, items=2)
    <ComplianceRecord Trellix Agent Compliance Summary: 2/2 compliant>
    """

    TABLE = 'EpoComplianceHistory'
    COLUMNS = {'query': 'ChartName', 'task': 'TaskName', 'items': 'CountComputers',
               'noncompliant': 'CountNonCompliant', 'percent_noncompliant': 'PercentNonCompliant',
               'percent_compliant': 'PercentCompliant', 'time': 'TheTimestamp',
               'compliant': 'CountCompliant'}
    DATES = ('time',)
    LABELS = {'query': 'Query Used to Generate Compliance', 'task':
              'Server Task Used to Generate Compliance', 'items': 'Count Of Items',
              'noncompliant': 'Count Of Noncompliant Items',
              'percent_noncompliant': 'Percent Noncompliant',
              'percent_compliant': 'Percent Compliant', 'time': 'Compliance Check Time',
              'compliant': 'Count Of Compliant Items'}

    def __repr__(self):
        """
        Shows the query and the compliant items.
        """
        return '<ComplianceRecord {}: {}/{} compliant>'.format(self.query, self.compliant,
                                                              self.items)


# Row classes by table, for events_from_rows().
ROW_CLASSES = {cls.TABLE: cls for cls in (AuditEntry, ThreatEvent, ClientEvent, SolidcoreEvent,
                                          ComplianceRecord)}

# Tables joined one to one to a row table, read as its details.
DETAIL_TABLES = {'EPOEvents': (ENSEventDetails.TABLE, ATPEventDetails.TABLE)}


def events_from_rows(rows):
    """
    Returns the objects of the rows of a query on the Audit Log, threat
    events (with their ENS and ATP details), client events, Solidcore events
    or Compliance History (the table is read from the column names), e.g.
    epo.queries.run('Threat Events in the Last 2 Weeks').
    The rows of a summary query (a "count" column, or aggregated columns as
    "EpoComplianceHistory.PercentCompliant.avg") are not events: ValueError.

    >>> events_from_rows([{'OrionAuditLog.UserName': 'admin',
    ...                    'OrionAuditLog.CmdName': 'Logon Attempt'}])[0].action
    'Logon Attempt'

    >>> events_from_rows([{'OrionAuditLog.UserName': 'admin', 'OrionAuditLog.Success': False}])
    [<AuditEntry  admin: None (Failed)>]
    >>> events_from_rows([])
    []
    """
    if not rows:
        return []
    # A summary query gives a "count" column or aggregated columns
    # ("Table.Column.avg", "Table.Column.week"...).
    if 'count' in rows[0] or any(key.count('.') > 1 for key in rows[0]):
        raise ValueError('The rows of a summary query (counts, aggregates) are not events.')
    tables = {key.split('.', 1)[0] for key in rows[0] if '.' in key} - {'EPOEventFilterDesc'}
    for table, details in DETAIL_TABLES.items():
        if table in tables:
            tables -= set(details)
    found = [ROW_CLASSES[table] for table in tables if table in ROW_CLASSES]
    if len(found) != 1:
        raise ValueError('Not the rows of one of the tables {}: {}.'.format(
            ', '.join(ROW_CLASSES), ', '.join(sorted(tables))))
    return [found[0].from_row(row) for row in rows]
