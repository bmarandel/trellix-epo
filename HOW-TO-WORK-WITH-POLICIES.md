# How to work with policies (trellix-epo)

This guide shows how to read, inspect, change and write the policies of the
Trellix products with the `trellix_epo` library, product by product (Trellix
Agent, System Information Reporter, ENS, EDR with Forensics, Solidcore and
its Rule Groups), and how to document them in Markdown. The policies come from
an export of the Policy Catalog (Export, or `policy.export` of the Web API)
and go back to ePO by an import: exporting, importing and assigning them
from a script is in [How to work with ePO](HOW-TO-WORK-WITH-EPO.md); the
[README](README.md) has the overview, the supported policies and the History.

## Contents

- [Policy objects](#policy-objects)
- [Policy documentation (Markdown)](#policy-documentation-markdown)
- [Trellix Agent](#trellix-agent)
- [System Information Reporter](#system-information-reporter)
- [ENS Common](#ens-common)
- [ENS Threat Prevention](#ens-threat-prevention)
  - [ENS Access Protection](#ens-access-protection)
  - [ENS Exploit Prevention](#ens-exploit-prevention)
- [ENS Adaptive Threat Protection](#ens-adaptive-threat-protection)
- [ENS Firewall rules](#ens-firewall-rules)
- [ENS Web Control](#ens-web-control)
- [ENS Storage Protection](#ens-storage-protection)
- [Trellix EDR with Forensics](#trellix-edr-with-forensics)
- [Solidcore](#solidcore)
  - [Solidcore Rule Groups](#solidcore-rule-groups)
- [Address checks](#address-checks)

## Policy objects

```python
from trellix_epo import TAPolicies, TAPolicyGeneral

# Load a Policies export (XML) from the ePO Policy Catalog
with open('EPOAGENTMETA_policies.xml', 'rb') as f:
    policies = TAPolicies(f.read())

# List the policies contained in the export
print(policies)                 # <TAPolicies: 5 policies>
print(policies.list())

# Extract one policy and wrap it for editing
policy_xml = policies.get_policy('General', 'My Custom Policy')
policy = TAPolicyGeneral(policy_xml)
print(policy)                   # <TAPolicyGeneral 'My Custom Policy'>
policy.get_info()               # name, product, category, typeid, server (+ counts)

# Read and change a setting through a property, instead of raw XML
print(policy.asci)
policy.asci = 15

# Save the edited policy, ready to re-import into ePO
policy.save_to_file('My Custom Policy - edited.xml')
```

Every policy object shows what it holds: its representation gives the name
and, for the policies with lists, their counts (e.g. `<ESFWPolicyRules 'Demo':
10 groups, 56 rules>`, `<ESTPPolicyExploitPrevention 'My Default': 653
signatures, 186 application rules, 0 exclusions>`), and `get_info()` returns
the same as a dictionary (name, product and category as the console shows
them, typeid, featureid, ePO server and the counts), to check a policy right
after a load. The full human view is the Markdown export (`to_markdown()`).

The setters refuse what the ePO console refuses: number ranges and text
lengths of the console fields (e.g. `policy.asci = 3000` raises `ValueError`,
the console accepts 5 to 2880 minutes), and the console rules for paths and
addresses. They are checked against the lab console, product by product
(Trellix Agent: extension 5.8.6 - repository paths with their macros, relay
servers, IP reporting mode; ENS Common: Endpoint Security Platform 26.8 -
log files location, proxy address, Self Protection exclusions; ENS Threat
Prevention 26.8 - scan, exclusion and quarantine paths, file types, Access
Protection rules and executables, Exploit Prevention exclusions with their
IP lists, Application Protection Rules and Expert Rules; ENS Firewall 26.8 -
rule network addresses, ports, executables, locations, Options Defined
Networks, DNS Blocking and Trusted Executables). Whatever the
product, a setting value longer than 3072 characters is refused: the ePO
server keeps 3072 characters per setting and truncates the rest, even on
import (a long Exploit Prevention Expert Rule is split over several
settings, as the console does).

## Policy documentation (Markdown)

Most companies must keep a documentation of the security policies they
enforce (audits, compliance). `to_markdown()` returns a Markdown document of a
policy, as close as possible to the ePO console: a metadata header (product,
policy category, name, ePO server and version, date), a table of contents,
one section per console tab with the console labels, settings as
"Setting | Value" tables, lists (exclusions, signatures, firewall rules...)
as numbered tables, and a document control section (review/approval
sign-off, change history) to fill in. `save_markdown()` writes it to a file.

```python
policy.save_markdown('On-Access Scan - My Custom Policy.md',
                     author='Jane Doe', reviewers=['CISO'])
```

Available for all Trellix (McAfee) Agent policy types (General, Repository,
Troubleshooting, Custom Properties, Product Improvement Program), System
Information Reporter (Collect Data, Set Registry), all ENS policy types:
Common (Options), Threat Prevention (On-Access Scan, On-Demand Scan, Access
Protection, Exploit Prevention, Options), Adaptive Threat Protection
(Options, Dynamic Application Containment), Firewall (Options, and Rules
documented as a firewall review: a rule summary numbered in evaluation
order, then one detail card per group/rule), Web Control (all 5 policy
types) and Storage Protection (ICAP, NetApp), all EDR with Forensics policy
types and all Solidcore policy types (the rules policies list their Rule
Groups, then the tabs of My Rules and of each shared Rule Group). Labels, order and
displayed items were checked against the ePO 5.10 console (e.g. Exploit
Prevention lists the same 486 signatures as the console). See
`examples/policy_documentation.py`.

## Trellix Agent

The Trellix Agent General policy also holds the TLS cipher suites of the
agent 5.8.7 (extension 5.8.7), which no console page shows:
`TAPolicyGeneral.cipher_suites` (TLS 1.2) and `tls13_cipher_suites` read
them, and the Markdown export lists them. They are read only: the ePO
server manages them.

## System Information Reporter

```python
import datetime
from trellix_epo import (SIRPolicies, SIRPolicyCollectData, SIRPolicySetRegistry,
                                 SIRRegistryValue)

policies = SIRPolicies(xml_export)                # policy.export productId=SIR_____1000
collect = SIRPolicyCollectData(policies.get_policy(SIRPolicies.COLLECT_DATA, 'My Default'))
collect.set_collect('software', '1')              # see SIRPolicyCollectData.ITEMS
collect.registry_queries = ['[HKLM]\\SOFTWARE\\Example\\Version']
collect.files = ['[PROGRAMFILES]\\Example\\example.exe']
collect.start_datetime = datetime.datetime(2026, 11, 1, 6, 0)

registry = SIRPolicySetRegistry(policies.get_policy(SIRPolicies.SET_REGISTRY, 'My Default'))
registry.set_values([SIRRegistryValue.create('Enabled', '[HKLM]\\SOFTWARE\\Example\\Enabled',
                                             'REG_DWORD', '1', overwrite=True)],
                    backup_file='Example-1')      # required by the console
```

The two SIR policy categories share the typeid "General": `SIRPolicies` uses
the feature IDs (`SIRPolicies.COLLECT_DATA`, `SIRPolicies.SET_REGISTRY`) as
policy types. Paths are checked as in the console: registry paths start with
a hive (`[HKLM]\\`...), files and folders with `[SYSTEMDRIVE]\\`,
`[SystemRoot]\\`, `[PROGRAMFILES]\\`, `[COMMONPROGRAMFILES]\\` or `{A}\\` to `{Z}\\`.

## ENS Common

```python
from trellix_epo import ESCommonPolicies, ESCommonPolicyOptions, AACExclusion

policies = ESCommonPolicies(xml_export)           # policy.export productId=ENDP_GS_1000
policy = ESCommonPolicyOptions(policies.get_policy(ESCommonPolicyOptions.TYPE, 'My Default'))
policy.interface_language = '040C'                # French (see ESCommonPolicyOptions.LANGUAGES)
policy.set_option('ipv6', '1')                    # see options() and number_options()
policy.set_sp_action('files', '3')                # Self Protection: Block and report
policy.add_aac_exclusion(AACExclusion('C:\\Tools\\agent.exe', md5='0123456789abcdef0123456789abcdef'))
policy.set_event_level('FW', '3')                 # Firewall events: Critical and Alert
policy.set_proxy('2', 'proxy.example.com', 8080, ['*.example.com'])
```

**Passwords are not in the export.** ePO doesn't export the client interface
administrator password, the uninstall password, the HTTP proxy password nor the
time of the time-based password (checked on the ePO 5.10 lab), and importing an
exported Common policy - with this library or with the console Import - erases
the passwords defined in the console. After importing a policy in Standard
access or Lock client interface mode, or with "Require password to uninstall
the client", define its passwords again in the ePO console. The library never
sets them; the Markdown export only says they are defined in the console.

## ENS Threat Prevention

The On-Access Scan, On-Demand Scan and Options policies
are read and changed through their properties (see Policy objects); the
Access Protection rules and the Exploit Prevention signatures, exclusions and
Application Protection Rules have their own classes.

### ENS Access Protection

```python
from trellix_epo import (ESTPPolicyAccessProtection, APRule, APSubRule, APTarget,
                                 APExecutable, APUserName)

rule = APRule('Block ransomware extensions', block=True, report=True)
rule.add_executable(APExecutable('Backup agent', path='**\\backupagent.exe', inclusion='exclude'))
rule.add_user_name(APUserName('Local\\System', inclusion='exclude'))
rule.add_subrule(APSubRule('Ransomware extensions', APSubRule.FILES, ['create', 'rename'],
                           targets=[APTarget('*.locky'), APTarget('*.lockbit')]))
policy.add_rule(rule)                                  # policy: ESTPPolicyAccessProtection
policy.set_rule_block('PREVENT_MIMIKATZ_CREATION', '1')  # Trellix-defined rule
```

Subrule types and operation codes are listed in `APSubRule.OPERATIONS` (Windows)
and `APSubRule.LINUX_OPERATIONS` (Linux rules), with the console labels.

### ENS Exploit Prevention

```python
from trellix_epo import (ESTPPolicyExploitPrevention, EPExclusion, EPExecutable, EPAppRule,
                         APExecutable, SearchFilter, State, Severity)

# policy: ESTPPolicyExploitPrevention
print(policy)          # <ESTPPolicyExploitPrevention 'My Default': 653 signatures, ...>

# Signatures: Block and Report of a Trellix-defined signature, an Expert Rule
policy.set_signatures_block('3841', State.ENABLED)
policy.set_signatures_report('3841', State.ENABLED)
policy.signatures_add('Protect demo file', Severity.MEDIUM, State.DISABLED, State.ENABLED,
                      'Files', expert_rule_text, notes='Demo Expert Rule')
# Threat Prevention 26.11 and later: Linux and macOS Expert Rules (Files, Processes)
policy.signatures_add('Protect launch agents', Severity.HIGH, State.DISABLED, State.ENABLED,
                      'Files', macos_rule_text, os='macOS')

# The signatures of the console filter (Type, Severity, Status, Origin, OS), as text
# for a terminal: tab-separated columns, header=True for the column names
print(policy.signatures_list(SearchFilter(['Files'], ['High'], ['Enabled', 'Disabled'],
                                          ['Trellix-defined'], ['Windows'])))

# Exclusions, as the console "Add" dialog of each Exclusion Type
policy.add_exclusion(EPExclusion.file_process_registry(
    'Backup agent', [EPExecutable('**\\backupagent.exe',
                                  signer='C=US, O=Backup Corp, CN=Backup Corp')]))
policy.add_exclusion(EPExclusion.network_ips(ip_addresses='10.0.0.50',
                                             notes='Vulnerability scanner'))

# Application Protection Rules: a user-defined rule, a Trellix-defined one disabled
rule = EPAppRule('In-house tool')
rule.add_executable(APExecutable('In-house tool', path='**\\inhousetool.exe'))
policy.add_application_rule(rule)
rule = policy.get_application_rule('Microsoft Word Viewer')
rule.enabled = False
policy.update_application_rule(rule)
```

The exclusion types are those of the console: `EPExclusion.illegal_api()`
(Illegal API Use - Buffer Overflow, with a caller module and an API name),
`file_process_registry()`, `service()`, `network_ips()` and `linux()`; each
checks its fields as the console does (at most 10 processes, SIDs, user and
group names, hostnames, registry keys, IP addresses and ranges). The library
writes the exclusions for the current clients and the down-level copies ePO
keeps for older clients. An Expert Rule longer than 3072 characters is split
over several settings, as the console does. Each operating system has its
own Expert Rules (Threat Prevention 26.11 and later for Linux and macOS):
`os='Windows'` (default, all rule types, IDs 20000-29999), `'Linux'` (IDs
60000-69999) or `'macOS'` (IDs 90000-99999), Files and Processes only for
Linux and macOS (ranges of the 26.11 console); `signatures_get()` gives the
`os` of a rule. Threat Prevention 26.11 also adds the Mac exclusion type
(`EPExclusion.mac()`, "Mac File - Process"). For a Trellix-defined
Application Protection Rule only the status, inclusion status, executables
and notes can be changed, as in the console. See `examples/exploit_prevention.py`.

## ENS Adaptive Threat Protection

```python
from trellix_epo import ESATPPolicies, ESATPPolicyOptions, ESATPPolicyDAC, DACExclusion

policies = ESATPPolicies(xml_export)              # policy.export productId=TIEClientMETA
options = ESATPPolicyOptions(policies.get_policy('General', 'My Default'))
options.observe_mode = '1'                        # operationMode 2
options.rule_group = 'High'                       # Security
options.set_action('block', '1', '30')            # Block at Might be Malicious
options.set_notifications('1', '50', default_action='0', timeout=5,
                          message='Contact the service desk.')
options.set_sandboxing('1', '50', size_limit=10)

dac = ESATPPolicyDAC(policies.get_policy(ESATPPolicyDAC.TYPE, 'My Default'))
dac.set_rule('DAC_BLOCK_PROCESS_TERMINATE', block='1')
dac.set_rule('Executing any child process', block='0', report='0')   # disabled
dac.add_exclusion(DACExclusion('Backup agent', path='**\\backup.exe',
                               signer='C=US, O=Example Corp, CN=Example Corp'))
```

As in the console, `set_action()` refuses reputation thresholds of enabled
actions out of order (Clean <= Block <= Contain <= Notify). Containment rules
are given by their RuleID or console label (`ESATPPolicyDAC.RULES`).

The Markdown export of the Options policy lists, under Rule Assignment, the
ATP rules of its rule group with their state (Enabled, Evaluate, Disabled;
"mandatory" when set by Trellix) and the reputation each rule sets: the
policy only holds the rule group, the rules come from a static list of the
ATP content 1807 (`trellix_epo.es.atp.rules`), updated with the library
releases when Trellix changes the content.

## ENS Firewall rules

```python
from trellix_epo import (FWRule, FWGroup, FWNetwork, FWApplication, FWExecutable,
                                 FWLocation, FWAddress)

rule = FWRule('Allow backup server', FWRule.ALLOW, FWRule.OUT, log=True,
              transport_protocol=FWRule.TCP, remote_ports=['443', '8400-8410'],
              remote_networks=[FWNetwork('Backup servers', ['10.10.0.0/24', 'backup.example.com'])],
              applications=[FWApplication('Backup agent', [
                  FWExecutable('agent', path='**\\backupagent.exe', signer='CN=Example Corp')])])
rule.set_schedule(['Monday', 'Friday'], '20:00', '23:59')
group = FWGroup('Office', location=FWLocation('Office LAN', dns_suffixes=['corp.example.com'],
                                             default_gateways=['10.0.0.1']),
                rules=[rule])
policy.add_rule(group, position=1)                    # policy: ESFWPolicyRules
policy.move_rule('Allow SNMP traffic', group, 0)
snmp = policy.get_rule('Allow SNMP traffic')
snmp.enabled = False
policy.update_rule(snmp)
policy.remove_rule('Allow all outbound traffic on high UDP ports')
```

Addresses are written as in the console (single IP, subnet, range, FQDN, IPv6,
or `FWAddress.LOCAL_SUBNET`, `TRUSTED`, `ANY_IPV4`, `ANY_IPV6`, `ANY_LOCAL_IP`). View
only rules and groups (shown with a "View" link only in the console, e.g.
"Trellix core networking") can't be changed, moved or removed, and nothing can be placed
above them, as in the console. An ICMP or ICMPv6 rule takes one message type of
the console list (`FWRule.ICMP_MESSAGE_TYPES`, `ICMPV6_MESSAGE_TYPES`; `None` for
all). See `examples/firewall_rule_editing.py`.

## ENS Web Control

```python
from trellix_epo import (ESWCPolicies, ESWCPolicyOptions, ESWCPolicyBlockAllowList, WCSite,
                                 ESWCPolicyContentActions, ESWCPolicyMessaging, RatingActions)

policies = ESWCPolicies(xml_export)               # policy.export productId=ENDP_WP_1000
options = ESWCPolicyOptions(policies.get_policy('EWC_General', 'My Default'))
options.set_option('bGtiFailClose', '1')          # see ESWCPolicyOptions.options()
options.excluded_ips = ['10.0.0.0/8', '192.168.56-68.1-5']

lists = ESWCPolicyBlockAllowList(policies.get_policy('EWC_BlockAndAllowList', 'My Default'))
lists.add_site(WCSite('example.com', WCSite.BLOCK, 'Not work related'))

content = ESWCPolicyContentActions(policies.get_policy('EWC_ContentFiltering', 'My Default'))
content.set_category('Gambling', '1')             # code or console label
content.site_actions = RatingActions(red=RatingActions.BLOCK, yellow=RatingActions.BLOCK,
                                     unrated=RatingActions.WARN)

messages = ESWCPolicyMessaging(policies.get_policy('EWC_EnforcementMessaging', 'My Default'))
messages.set_message('szBlock', 'Ce site est interdit.', 'fr')
messages.md_languages = ['en', 'fr']              # languages of the Markdown export
```

`ESWCPolicyBrowserControl` blocks browsers by ID (`set_block('OPERA', '1')`).
The Web Reporter password is encrypted by the ePO server: it must be defined
in the console, the library keeps it and never writes it in the Markdown export.

## ENS Storage Protection

```python
from trellix_epo import ESSPPolicies, ESSPPolicyNetApp, SPExclusion

policies = ESSPPolicies(xml_export)               # policy.export productId=VSESTOMD1300
policy = ESSPPolicyNetApp(policies.get_policy('VSES1000_Netapp_Policies', 'My Default'))
policy.overwrite_filer_list = '1'
policy.filer_list = ['nas01.example.com', '10.0.0.20']
policy.set_file_types_to_scan(ESSPPolicyNetApp.SPECIFIED_ONLY, ['doc', 'pdf'], no_extension=True)
policy.add_exclusion(SPExclusion.pattern('D:\\Backup\\', subfolders=True))
policy.add_exclusion(SPExclusion.file_age(30, SPExclusion.CREATED))
policy.set_threat_actions(ESSPPolicyNetApp.CLEAN, ESSPPolicyNetApp.DELETE)
```

`ESSPPolicyICAP` handles the ICAP Policies (connection list, ICAP server bind
address and port) with the same Scan Items, Performance, Actions and Reports
methods.

## Trellix EDR with Forensics

```python
from trellix_epo import (EDRFPolicies, EDRFPolicyGeneral, EDRFPolicyStreaming,
                                 EDRFEventLog, EDRFSyslogServer, EDRFPolicyDetection,
                                 EDRFRegistryExclusion, EDRFPolicyInvestigation,
                                 EDRFPolicyRemediation, EDRFAllowedIP)

policies = EDRFPolicies(xml_export)               # policy.export productId=XCLIENT_META
general = EDRFPolicyGeneral(policies.get_policy(EDRFPolicies.GENERAL, 'My Default'))
general.set_option('self_protection', '1')        # see EDRFPolicyGeneral.options()
general.set_option('health_interval', 15)         # "Show Advanced" settings too (minutes)
general.set_option('storage_mode', 'mmapio')      # also sets the SQLite settings
general.set_log_storage('days', 30)
general.set_proxy('manual', host='proxy.example.com', port=8080, exclude_hosts=['*.example.com'])

streaming = EDRFPolicyStreaming(policies.get_policy(EDRFPolicies.STREAMING, 'My Default'))
streaming.add_to_list('windows_process_exclusions', ['FOLDERID_ProgramFiles\\Example\\agent.exe'])
streaming.set_option('logon_tracker', '1')
streaming.set_option('event_streamer', '1')       # Event streamer (extension 50.3)
streaming.add_to_table('event_logs', EDRFEventLog('Sysmon', 'Microsoft-Windows-Sysmon/Operational',
                                                  '1, 3, 11'))
streaming.set_option('events_to_syslog', '1')
streaming.set_table('syslog_servers', [EDRFSyslogServer('SIEM', 'siem.example.com', 6514,
                                                        tls=True)])

detection = EDRFPolicyDetection(policies.get_policy(EDRFPolicies.DETECTION, 'My Default'))
detection.add_registry_exclusion(EDRFRegistryExclusion('LocalMachine', 'SOFTWARE\\Example',
                                                       ['Version']))
investigation = EDRFPolicyInvestigation(policies.get_policy(EDRFPolicies.INVESTIGATION,
                                                            'My Default'))
investigation.set_option('hash_strategy', 'low')
investigation.add_to_list('windows_hashing_extensions', ['.iso', '.vhdx'])

remediation = EDRFPolicyRemediation(policies.get_policy(EDRFPolicies.REMEDIATION, 'My Default'))
remediation.set_option('containment_title', 'Security alert')      # containment page "by hand"
remediation.set_option('containment_message', 'Contained by the SOC.\nCall the help desk.')
remediation.set_containment_image('logo.png', open('logo.png', 'rb').read())
remediation.add_allowed_ip(EDRFAllowedIP('vpn.example.com', 'VPN gateway'))
```

Each class lists its settings in `options()` (name -> console label, all of
them or one kind: `CHECK`, `NUMBER`, `SELECT`, `TEXT`, `LIST`); `get_option()` /
`set_option()` read and write them with the console checks (number ranges,
drop-down values), checkboxes as `'1'` / `'0'`, numbers in the console unit
(minutes where the console shows minutes, even when ePO stores seconds), lists
as Python lists (`get_list()`, `set_list()`, `add_to_list()`,
`remove_from_list()`); the Event streamer tables are lists of objects
(`get_table()`, `set_table()`, `add_to_table()`, `remove_from_table()`). The
classes encode the text values as the console does (semicolon separated lists,
doubled backslashes and escaped double quotes where the console stores them
so), checked against the ePO 5.10 lab with the extension XCLIENT_META 50.3.
Notes:

- **Field lengths**: the classes refuse what the console fields refuse
  (maxlength read on the console pages: 100 characters for most text fields,
  e.g. proxy name, containment title and URL, allowed IP address and
  description; 128 for the Helix settings; 260 for the registry key paths and
  value names; 256 for the Event streamer dialog fields; 200000 for the
  exclusion lists, 3072 for the General proxy exclusions). The ePO server
  keeps 3072 characters per setting: since the extension 50.3 it splits the
  exclusion lists and the containment page settings in parts (`name`,
  `name_1`, `name_2`...), as the library does, and the library refuses any
  other value longer than that once stored. The console only shows an Event
  streamer table whose JSON is shorter than 2820 characters (it drops the
  last rows of a longer one): the library refuses it.
- **Double quotes (extension 50.3)**: the server no longer escapes them in
  the split settings, and the Investigation and Remediation pages cannot
  open a policy with such a `"` (a bug of the extension, seen on the lab after
  typing one in a containment message): the library refuses `"` in their
  lists and messages. In the Streaming text fields (Helix, S3) the console
  shows a `"` as `\"` and adds a backslash at each save: refused too.

- **Passwords and keys are not set by the library**: the uninstall and
  uncontainment passwords are hashed with a random salt and the S3 bucket keys
  are encrypted by the ePO server. Enabling "Enable password to uninstall",
  "Enable password to uncontain the endpoint" or "Send traces to S3 bucket"
  is refused until they are defined in the console; unchecking "Send traces to
  S3 bucket" clears the S3 settings, as the console does.
- **Forensics(HX) server**: selecting a server in the console copies its
  configuration (certificates, private key, server names) from the ePO server
  settings into the policy. Use `copy_hx_server(policy)` to copy it from a
  policy where the server was selected in the console, or `clear_hx_server()`
  for "No HX server".
- The console cannot open a General policy with `\`, `"`, `` ` `` or `${` in a
  text setting (proxy user name...) nor a Remediation policy with `"` or `\`
  in an allowed IP description: the library refuses them.
- **Containment page** (extension 50.3): "Enter by hand" stores the title,
  message, logo (JPG, PNG or GIF, 1000 KB max) and the HTML page built from
  them, as the console does (`get_containment_page()`); "From URL"
  (`set_option('message_source', 'url')`) resets the title and message and
  clears the logo and page. The console also stores its favicon: the library
  keeps the one of the policy.
- The console saves the hidden setting `mxa/EventStreamer/dxl/compression` as
  `dxl/compressioned` (a bug of the extension 50.3): the library leaves both
  untouched.
- Policies are saved with the characters out of ASCII as XML character
  references (`&#233;`): the policy import of the ePO Web API
  (`policy.importPolicy`) reads a UTF-8 file as ISO-8859-1 whatever the
  charset sent (`é` imported as `Ã©`); the Policy Catalog import of the
  console reads both forms right.

## Solidcore

Solidcore policies are exported all together, for every Solidcore feature
(`policy.export productId=SOLIDCORE_META` with the ePO API). Unlike the other
products, a Solidcore policy is a list of rules, plus references to shared Rule
Groups: each tab of the ePO console has its own list methods.

```python
from trellix_epo import SCPolicies, SCAWLPolicyRules, SCException

with open('SOLIDCORE_META_policies.xml', 'rb') as f:
    policies = SCPolicies(f.read())

# Copy an Application Control Rules policy (shared Rule Groups are kept)
policy = SCAWLPolicyRules(policies.new_policy('AWL Rules (Windows)', 'My Copy',
                                              template='My Rules Policy'))
print(policy.get_rule_group_names())

policy.add_updater('C:\\Program Files\\MyApp\\updater.exe', 'MyApp updater')
policy.add_exclusion(SCException.CASP, 'legacy.exe')
policy.add_execution_control_rule('powershell.exe', 'block',
                                  [('command_line', 'matches', '.*-enc.*')])
policy.save_to_file('My Copy.xml')
```

### Solidcore Rule Groups

Rule Groups (Menu > Configuration > Solidcore Rules) are exported and imported
with their own ePO API commands, `scor.rulegroup.export` and
`scor.rulegroup.import` (without a Rule Group name, the export only contains
the user defined Rule Groups). `SCRuleGroups` reads and writes those files, and
each Rule Group is edited with the same methods as the matching policy tabs.

```python
from trellix_epo import SCRuleGroups, SCAWLPolicyRules

rule_groups = SCRuleGroups()   # or SCRuleGroups(<scor.rulegroup.export output>)
group = rule_groups.new_rule_group('My Apps', SCRuleGroups.APPLICATION_CONTROL,
                                   SCRuleGroups.WINDOWS)
group.add_updater('C:\\Program Files\\MyApp\\updater.exe', 'MyApp updater')
rule_groups.save_to_file('rule_group.xml')   # scor.rulegroup.import file=rule_group.xml

policy = SCAWLPolicyRules(policies.get_policy('AWL Rules (Windows)', 'My Policy'))
policy.add_rule_group(group)                 # policy.importPolicy, after the Rule Group
```

ePO links a policy to a Rule Group by its name: import the Rule Group before
the policy that uses it. An existing Rule Group is only replaced by
`scor.rulegroup.import` with `override=true` (otherwise the import fails, even
though the API answers success - check the "Import Solidcore Rule Groups"
server task).

Not tested: the Users tab of Application Control and Change Control was only
checked with single users (`add_trusted_user()`); the Active Directory groups
imported with "AD Import" (and their "Include Subgroups" column) are kept as
they are but were not tested.

The Rule Groups have their Markdown documents too, laid out as the policy
documents and with the same tables as the policy tabs: one Rule Group
(`to_markdown()` / `save_markdown()`), or all the Rule Groups of an export
with a summary table (`SCRuleGroups.to_markdown()`). Given the Solidcore
policies (`policy.export productId=SOLIDCORE_META`), they also list the
policies using each Rule Group:

```python
from trellix_epo import EPOClient, SCRuleGroups

epo = EPOClient.from_environment()
policies = epo.export_policies('SOLIDCORE_META')
docker = epo.export_rule_group(SCRuleGroups.WINDOWS, SCRuleGroups.APPLICATION_CONTROL, 'Docker')
print(docker)                     # <SCAWLRuleGroup 'Docker' (Application Control, Windows): 12 rules>
docker.save_markdown('docker.md', policies)   # properties, policies using it, rules by tab
```

The export of `scor.rulegroup.export` without a name holds the user defined
Rule Groups only; `examples/solidcore_rule_groups_report.py` documents every
Rule Group of a type and platform, the ones predefined by Trellix included.

To rename a Rule Group in ePO, use `scor.rulegroup.rename <WIN|UNIX>
<APPLICATION_CONTROL|CHANGE_CONTROL|INTEGRITY_MONITOR> <old name> <new name>`:
ePO renames it in the policies using it too. `SCRuleGroups.rename_rule_group()`
renames a user defined Rule Group in an export file (importing it creates a new
Rule Group), and `SCPolicy.rename_rule_group()` updates a policy export taken
before the rename.

Note: ePO stores some Solidcore policies under an internal type name, used as
`type_id` (e.g. `Lockdown Rules` for Configuration (Client), `Attr Rules
(Windows)` for Exception Rules (Windows), `Mon Rules (Unix)` for Integrity
Monitoring Rules (Unix)); `SCPolicies.list()` shows them.

## Address checks

`trellix_epo.validators` holds address checks shared by the policy
classes, written as the regular expressions of the ePO console extensions so
that a class refuses exactly what its console refuses: `is_ipv4()`,
`is_ipv6()` (every short form, link-local zone, IPv4 mapped), `is_hostname()`
(a DNS name with a domain) and `is_ip_or_hostname()`.

```python
from trellix_epo.validators import is_ip_or_hostname

is_ip_or_hostname('fd00::10')       # True
is_ip_or_hostname('localhost')      # False: the console wants a domain
```
