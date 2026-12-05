# How to work with ePO (trellix-epo)

This guide shows how to work with an ePolicy Orchestrator server with the
`trellix_epo` library: the Web API client (`EPOClient`) and the objects and
operations of each domain of the server (systems and groups, tags, policy
assignments and assignment rules, client and server tasks, Main Repository,
users and permission sets, events, queries and reports, agents, product
deployments, DXL and TIE, Solidcore server side, issues), and the files the
console imports when the Web API has no command (assignment rules, query and
report definitions). The content of the policies themselves (read, change,
Markdown) is in [How to work with policies](HOW-TO-WORK-WITH-POLICIES.md);
the [README](README.md) has the overview, the installation and the History.

## Contents

- [ePO Web API](#epo-web-api)
- [ePO tags](#epo-tags)
- [Policy Assignment Rules](#policy-assignment-rules)
- [Client tasks](#client-tasks)
- [Main Repository](#main-repository)
- [Policy assignments](#policy-assignments)
- [Users and permission sets](#users-and-permission-sets)
- [Audit Log, events and purges](#audit-log-events-and-purges)
- [Queries](#queries)
  - [Saved query definitions](#saved-query-definitions)
  - [Report definitions](#report-definitions)
- [Server tasks](#server-tasks)
- [System Tree](#system-tree)
- [Agents and server settings](#agents-and-server-settings)
- [Product deployments](#product-deployments)
- [DXL and TIE](#dxl-and-tie)
- [Solidcore server side](#solidcore-server-side)
- [Issues](#issues)

## ePO Web API

`EPOClient` connects to the ePO Web API (`https://<server>:8443/remote/...`)
with the Python standard library only, so that policies can be exported,
edited and imported back from the same script. The password stays in
memory: the library never writes it.

```python
from trellix_epo import EPOClient, EPOError

epo = EPOClient('https://epo.example.com:8443', 'admin', password)
# or EPOClient.from_environment() with EPO_URL, EPO_USER and EPO_PASSWORD;
# verify=False skips the certificate check (lab servers only), verify='ca.pem'
# uses a CA file.

# Export all the policies of a product: the policy class of the product comes
# back (ESTPPolicies for ENDP_AM_1000, SCPolicies for SOLIDCORE_META...)
policies = epo.export_policies('ENDP_AM_1000')
policy = ESTPPolicyOnAccessScan(policies.get_policy('EAM_General_Policies', 'My Default'))
# the same, the class picked from the policy type
policy = policies.policy_object('My Default', 'EAM_General_Policies')
# ... edit it, then import it back (force=True replaces a policy with the same name)
print(epo.import_policies(policies, force=True))

# Any Web API command, the JSON answers decoded; an ePO error raises EPOError
epo.find_policies('Threat Prevention')
epo.query('EPOLeafNode', '(select EPOLeafNode.NodeName)', '(eq EPOLeafNode.ManagedState 1)')
epo.call('system.find', 'W2022', searchNameOnly=True)
print(epo.help('policy.find'))

# Solidcore Rule Groups (scor.rulegroup.* commands)
group = epo.export_rule_group(SCRuleGroups.WINDOWS, SCRuleGroups.APPLICATION_CONTROL, 'Docker')
```

The client handles the ePO answers: the status line (`OK:` / `Error <n> :`),
the commands that ignore `:output=json` (`policy.export`, `scor.*`), the
`scor.*` errors sent in an `OK:` answer, and the file uploads of
`policy.importPolicy` and `scor.rulegroup.import`.

## ePO tags

The ePO Web API spreads the tags over many commands (`system.findTag`,
`system.exportTag`, `system.importTag`, `system.applyTag`,
`ComputerMgmt.createTagGroup`...) and has no command to create or edit a
tag. `epo.tags` gives one method per task, by tag and group names:

```python
from trellix_epo import EPOClient, Tag, TagCriteria, TagList

epo = EPOClient.from_environment()

# A manual tag, in a tag group (created with its parents if missing)
epo.tags.groups.create('Policy Management')
epo.tags.create(Tag('OFF', 'Systems that get the OFF policies', group='Policy Management'))
epo.tags.apply('OFF', ['W10ENTB01', 'W2022CORE'])     # names, IP addresses or ids
epo.tags.systems('OFF')                 # {'tagged': [...], 'excluded': [...]}
epo.tags.clear('OFF', 'W2022CORE')

# A criteria tag, written as in the console builder: the conditions on
# different properties are all required, the ones on the same property are
# joined with "and" or "or"
criteria = TagCriteria()
criteria.add('OS Platform', 'eq', 'Server').add('OS Platform', 'eq', 'Workstation')
criteria.set_grouping('OS Platform', 'or')
criteria.add('Free Disk Space', 'Greater than', '10 GB')
criteria.add('Last System Boot Time', 'olderThan', '2 weeks')
criteria.add('IP address', 'match_any', ['192.168.100.0/24', '10.0.0.1-10.0.0.9'])
criteria.add('Is 64-bit OS', 'eq', 'Yes')
epo.tags.save(Tag('Old servers', 'Not rebooted for 2 weeks', criteria,
                  evaluate_on_asci=True))
epo.tags.run_criteria('Old servers')    # number of systems affected

for tag in epo.tags.list():             # name, notes, criteria, group path, type...
    print(tag.name, tag.group, tag.tag_type, tag.criteria)

# Markdown report of the Tag Catalog: summary table, then each tag with its
# notes, group, evaluation and criteria as the console builder shows them
TagList(tags=epo.tags.list()).save_markdown('tags.md', author='IT Security')
```

- **Criteria**: prefer the properties of the "Computer Properties" category
  (`EPOComputerProperties.*`): the product properties depend on the
  extensions installed on the server. The 120 system properties of the
  console builder are available (by key, by label, or "category: label"
  when several products share a label) with the operators of each
  property (`eq` or `Equals`...). The values are
  given as in the console and converted as the server does: sizes (`'10
  GB'`), durations (`'2 weeks'`, a month is 30 days), dates (`datetime`),
  IPv4/IPv6 addresses, ranges, subnets and lists, versions, languages and
  Yes/No lists by their label. `TagCriteria.from_squid()` reads the criteria
  of an existing tag back.
- **Checks** as in the console: tag name of 50 characters (unique, case
  ignored), text values of 100 or 255 characters, number of digits per
  size unit, durations from 1 to 9999, address lists of 2048 characters,
  tag group names without ``\/"[]:|<>+=;?*@`` and 5 levels at most.
- **Server pitfalls handled**: `save()` imports the tag, places it with the
  group id (the import file only has a group name, and an update without it
  moves the tag back to "My Tags") and reads it back, since the import
  answers "true" even when it ignored the tag. A tag can't be renamed (ePO
  has no command for it). `run_criteria(name, reset=True)` also removes the
  manual additions and exclusions.
- **Markdown report** (`TagList.to_markdown()` / `save_markdown()`): the
  tags in the Tag Catalog order (group, then name) with the labels of the
  console ("Evaluate each system against the tag's criteria", "No criteria
  are selected..." for a manual tag), the criteria as a Property / Join /
  Comparison / Value table plus their SQUID text, the number of systems and
  who changed the tag when read from the server. A `TagList` read from a
  `system.exportTag` file works without a server (group name only).

## Policy Assignment Rules

The ePO Web API has no command for the Policy Assignment Rules: the console
only imports and exports them as an XML file (Policy > Policy Assignment
Rules > Actions > Import / Export). `trellix_epo.assignmentrules` reads that
file and writes it, byte for byte as the console exports it, so that a rule
can be written in code and imported by hand:

```python
from trellix_epo import AssignmentRule, AssignmentRuleList, PolicyAssignment, EPOClient

# Every system with the "Suspicious" tag (set by the helpdesk) gets harder policies
rule = AssignmentRule('Suspicious systems', 'My Organization',     # and its subgroups
                      tags=['Suspicious'],               # or [('OFF', False)], joiner 'and'/'or'
                      notes='Harder policies for the systems tagged by the helpdesk.')
rule.add_policy(PolicyAssignment.from_console('Endpoint Security Threat Prevention',
                                              'On-Access Scan', 'Suspicious'))
rule.add_policy('Suspicious EP', 'EAM_BufferOverflow_Policies', 'ENDP_AM_1000')
# or rule.add_policy(policy): a Policy of the library (typeid and featureid of the export)

rules = AssignmentRuleList()
rules.add(rule)
print(rules.check_server(EPOClient.from_environment()))   # [] or the problems found
rules.save_to_file('suspicious_rule.xml')                 # to import in the console

rules = AssignmentRuleList.load_from_file('Policy_Assignment_Rules.xml')   # console export
print(rules.to_markdown())
```

- **System Based rules**: System Tree groups by path (`'Workstations'`,
  `'My Organization\\Lost and Found\\(none)'`), with their subgroups or not
  (`subgroups=False`), any of the groups; tags "Has tag" / "Does not have
  tag" (by name, without the tag group), all of them or any. The rule name
  (128 characters), the notes (1024) and the policies are checked as in the
  wizard: one policy per category, several for the "Multi-slot" categories
  (Exploit Prevention, Web Control Block and Allow List and Content Actions,
  Solidcore rules, Configuration and Exception Rules).
- **Import behavior** (ePO 5.10 Update 7): a rule is matched by name; a new
  rule is added at the end (lowest priority) and enabled, an existing one is
  replaced and keeps its priority and its enabled or disabled state (the
  file has neither). Move a new rule with Actions > Edit Priority. A file
  with an unknown group or policy is refused as a whole; **a rule with an
  unknown tag is imported without its tag criteria** and then applies to
  every system of its groups: `check_server()` reads the groups, tags and
  policies of the server (read only) before the import.
- **User Based rules** (LDAP users and groups, ENS Firewall and Web Control
  only) are read and written back unchanged, not created: they need an LDAP
  server registered in ePO, not available on the test server.

## Client tasks

`epo.client_tasks` finds, exports, imports and runs the tasks of the Client
Task Catalog (`clienttask.*` commands). Each supported task type is an
object with the options of its console page and the console checks:

```python
from trellix_epo import (EPOClient, ClientTaskList, DeploymentItem, TADeploymentTask,
                         TAUpdateTask, SCBeginUpdateTask, SCRunCommandsTask)

epo = EPOClient.from_environment()

# Install the current System Information Reporter package of the repository
sir = epo.repository.get('SIR_____1000')         # Package of the Current branch
deploy = TADeploymentTask('Install SIR', [DeploymentItem.from_package(sir)],
                          platforms=['Windows'], allow_postpone=True, max_postpones=3)
update = TAUpdateTask('Update DAT', ['VSCANDAT1000', 'AMCORDAT2000'])     # None: all packages
window = SCBeginUpdateTask('SC: Begin Update Mode CHG0012345', workflow_id='CHG0012345')
status = SCRunCommandsTask('SC: Status', ['status'], requires_response=True)

tasks = ClientTaskList()
for task in (deploy, update, window, status):
    tasks.add(task)                       # checked as in the console
print(tasks.check_server(epo))            # [] or the problems found (read only)
epo.client_tasks.import_tasks(tasks)      # 4: a task of the same name is replaced
epo.client_tasks.run(window, ['W10ENTB01', 'W2022CORE'])     # "Run Client Task Now"

epo.client_tasks.applied('W10ENTB01')     # tasks applied to a system (up to date or not)
print(epo.client_tasks.export('SOLIDCORE_META').to_markdown())
```

- **Task types**: Trellix Agent Product Deployment (`TADeploymentTask`:
  target platforms, Install/Remove lines with language, branch and command
  line, automatic update, postpone) and Product Update (`TAUpdateTask`: all
  or selected packages, "Update in Progress" dialog, postpone), System
  Information Reporter File Assembly (`SIRFileRetrievalTask`), and the 11
  Solidcore tasks (`SCEnableTask` with the Windows, NT/2000 and Unix pages,
  `SCDisableTask`, `SCBeginUpdateTask` / `SCEndUpdateTask`,
  `SCBeginInventoryTask` / `SCEndInventoryTask`, `SCObserveModeTask`,
  `SCPullInventoryTask`, `SCCLIAccessTask`, `SCDebugInfoTask`,
  `SCRunCommandsTask`). Another task type is read and written back
  unchanged (`ClientTask`, sections and settings).
- **Checks** as in the console: task name of 149 characters, description of
  250, command line of 254, 1 to 999 postpones and seconds, postpone text of
  2047, the Engine with the DAT only, automatic update without Remove line
  and on the Current branch only, Workflow ID and comments of 100 characters
  (no comment without Workflow ID), Solidcore commands of 3000 characters,
  and the options of the Solidcore Enable page that need Application
  Control (scan priority, MP/SAU, limited activation, Inventory and Observe
  Mode, Pull Inventory).
- **Server behaviours handled** (ePO 5.10 Update 7): the Web API has no
  command to create, delete, assign or schedule a task: a task is created
  or replaced by an import (it keeps its id and assignments), assigned and
  scheduled in the console. The import skips without an error a task of an
  unknown type and a task whose name differs by case only: `import_tasks()`
  raises `EPOError` when fewer tasks were imported than sent, and
  `check_server()` finds the names that differ by case and the deployment
  packages missing from the repository or not made for the target
  platforms. The export keeps the sections of the deleted deployment lines:
  the library reads the counts and writes the lines again from scratch.
  `export()` gives the file byte for byte (Markdown with `to_markdown()`).

## Main Repository

`epo.repository` works on the packages of Software > Main Repository and on
the repositories (`repository.*` and `RepositoryMgmt.*` commands). The
packages are `Package` objects with the columns of the page (name, type,
version, minor version, check-in date, distribution type, branch), plus the
product id, language, platforms and the package they depend on.

```python
from trellix_epo import EPOClient, packages_to_markdown

epo = EPOClient.from_environment()

epo.repository.packages(branch='Current', package_type='DAT')   # [Package...]
platform = epo.repository.get('ENDP_GS_1070')     # Package of the Current branch, or None
platform.build_version                            # '26.8.022584' (Product Deployment tasks)
platform.dependency, platform.platform_labels     # None, ['Windows']
print(packages_to_markdown(epo.repository.packages()))

epo.repository.check_in('Stinger64-ePO.zip', branch='Evaluation')   # True
stinger = epo.repository.get('STIN_W649001', branch='Evaluation')
epo.repository.change_branch(stinger, 'Current', move=True)          # copy without move
epo.repository.delete(epo.repository.get('STIN_W649001'))
epo.repository.pull('Trellix HTTPS', ['AMCORDAT2000'])               # ['Current\\AMCORDAT2000\\...']
epo.repository.repositories(kind='mirror')        # source sites (Repository objects)
```

- `packages()` leaves out the ExtraDAT and SuperDAT entries of the Web API
  (no branch: they are not packages of the page); `get()` asks for the
  language when a package has several in the branch.
- `check_in()` uploads a ZIP (or takes a path on the server), replaces the
  package of the branch unless `force=False` (then EPOError); `pull()` is
  synchronous and returns the packages updated (`[]` for an unknown product
  id); `replicate()` needs a distributed repository.
- `repository.changeBranch` doesn't check the version it is given: the
  package of the source branch is copied or moved.
- `export_sites()` / `import_sites()` read and write the site list (a site
  of the same name is skipped without `overwrite`);
  `create_http_repository()` / `create_unc_repository()` create a
  distributed repository with its download and replication accounts.

## Policy assignments

`epo.policies` finds the policies of the Policy Catalog (`PolicyRef`: id,
name, product, category, the typeid of the export), exports and imports
them (`epo.export_policies()` / `epo.import_policies()` are shortcuts),
assigns them to System Tree groups and systems and reads the assignments,
as the Assigned Policies page of the System Tree.

```python
from trellix_epo import EPOClient, assignments_to_markdown, applied_to_markdown

epo = EPOClient.from_environment()

epo.policies.find(product_id='ENDP_AM_1000', category='Exploit Prevention')   # [PolicyRef...]
policy = epo.policies.get('Demo (Ransomware)')          # by name; give the category
                                                        # for "My Default"
epo.policies.assign(policy, group='My Organization\\Workstations')
epo.policies.assign(policy, systems=['PC01', 'PC02'])
epo.policies.reset('On-Access Scan', 'ENDP_AM_1000', group='Workstations')   # inherit again
print(assignments_to_markdown(epo.policies.assignments()))   # groups and systems that
                                                             # don't inherit a category
print(applied_to_markdown(epo.policies.applied('PC01')))     # policies the system has
```

- Assigning a policy breaks the inheritance of its category; in a
  multi-slot category (Exploit Prevention, Solidcore rules...) it adds a
  policy to the ones already assigned. `reset()` inherits the whole
  category again (every policy of a multi-slot one), and refuses a
  category the group or system already inherits (the server would answer
  "Invalid product ID").
- The Web API can't lock the inheritance, remove one policy of a
  multi-slot category, or read the policies of My Organization: use the
  console for these.
- `applied()` is empty for a system that never connected to the server.
- The policy categories (`policycatalog.CATEGORIES`, `MULTI_SLOT`) are the
  reference shared with the Policy Assignment Rules.

## Users and permission sets

`epo.users` lists, adds, changes and removes the ePO users (`User`: ePO
password, Windows account or certificate, administrator, disabled, allowed
IPs) and gives or takes their permission sets; `epo.permission_sets`
exports the permission sets with their roles (`PermissionSetList`, written
back as the server writes it) and imports new or changed sets.

```python
from trellix_epo import EPOClient, users_to_markdown

epo = EPOClient.from_environment()

epo.users.add('helpdesk', windows=('LAB', 'helpdesk'), full_name='Helpdesk',
              allowed_ips=['192.168.100.0/24'])
epo.users.add_permission_sets('helpdesk', ['Global Reviewer'])
epo.users.update('helpdesk', disabled=True, email='')      # '' clears a field
print(users_to_markdown(epo.users.list(with_permission_sets=True)))

sets = epo.permission_sets.export()
helpdesk = sets.get('Global Reviewer').copy('Helpdesk')
helpdesk.remove_role('role:softman.viewOnly')
epo.permission_sets.import_sets([helpdesk])                # checked in a new export
print(helpdesk.to_markdown())                               # rights as in the console
# Report of every set (document with contents and document control), with
# the users of each set and the administrators
sets.save_markdown('permission_sets.md', author='IT Security',
                   users=epo.users.list(with_permission_sets=True))
```

- A role is kept as its URI (`role:<product>.<category>.<right>`; the System
  Tree access `role:epo.dir.access` with its groups). The Web API doesn't
  give the console labels of the rights: `Role.section` and `Role.label`
  take them from a catalog of the Permission Sets page of ePO 5.10 Update 7
  (184 rights of 50 sections, checked against the console), and the
  Markdown export lists the rights in the order of the console sections
  (`| Endpoint Security Firewall | View firewall settings |`). A right of an
  extension the catalog doesn't know shows its URI.
- The Web API can't delete a permission set (console only).
  `import_sets()` refuses a set whose name exists unless `overwrite=True`
  (the server would import it as "<name> (imported)").
- The server saves any text as allowed IPs: the library checks them
  (addresses or CIDR subnets). `remove_permission_sets()` refuses a set the
  user doesn't have (the server answers true).

## Audit Log, events and purges

The rows of a query on the Audit Log, the threat events, the client events
or the Compliance History are read as objects (`AuditEntry`,
`ThreatEvent`, `ClientEvent`, `ComplianceRecord`) with the console labels
of their values (Threat Severity, Action Taken, Event Category, event
description...): run the queries Trellix provides (or a `squid.Query`),
the library doesn't rebuild them. `epo.events` purges these logs and the
Server Task Log, with a dry run first.

```python
from trellix_epo import EPOClient, threat_events_to_markdown

epo = EPOClient.from_environment()

events = epo.events.read('Threat Events in the Last 2 Weeks')     # [ThreatEvent...]
print(threat_events_to_markdown(events))       # time, system, product, event, severity...

epo.events.purge_audit_log(6, 'months', dry_run=True)    # 40116: rows it would delete
epo.events.purge_audit_log(6, 'months')                  # rows deleted
epo.events.purge_threat_events(query='My old detections')  # a saved table query
```

- Every purge takes an explicit age (1 or more) and unit: the Web API
  purges the whole Audit Log or Server Task Log without one.
- `dry_run=True` counts the rows older than the age (the server measures
  the age to the second as the library does: the counts were exact on the
  lab); a purge returns the rows deleted.
- The age is a number of days, weeks, months or years: a purge can't
  target "the 500 oldest" rows when one day holds more.
- `examples/purge_logs.py` applies the retention of the Trellix best
  practices (dry run unless `--apply`).

Product details and Solidcore events:

```python
from trellix_epo import Query, solidcore_events_to_markdown
from trellix_epo.squid import ne

# ENS details: EPExtendedEvent columns in a query on EPOEvents
ens = epo.events.read(Query('EPOEvents').select(
    'ThreatEventID', 'TargetHostName', 'EPExtendedEvent.BladeName',
    'EPExtendedEvent.AttackVectorType', 'EPExtendedEvent.AnalyzerRuleName').top(50))
ens[0].ens.module_label, ens[0].ens.attack_vector_type_label   # ('Threat Prevention', 'Local System')

# ATP details: a query on JTIClientEventInfoView with EPOEvents columns
# (the join has no inverse: from EPOEvents the ATP columns come back empty)
atp = epo.events.read(Query('JTIClientEventInfoView').select(
    'Reputation', 'RuleID', 'SecurityPosture', 'EPOEvents.ThreatEventID',
    'EPOEvents.TargetHostName').where(ne('JTIClientEventInfoView.RuleID', 0)))
atp[0].atp.reputation_label, atp[0].atp.rule_label   # ('Known Malicious', 'Use GTI URL ...')

# Solidcore events (SCOR_EVENTS): event name, deny reason, reputation
sc = epo.events.read(Query('SCOR_EVENTS').select(
    'DETECTEDUTC', 'HOST_NAME', 'EVT_DISPLAY_KEY', 'EVT_OBJECT', 'EVT_DENY_REASON_ID').top(100))
print(solidcore_events_to_markdown(sc))
```

- A client event gives its Error Code label (`event.error_label`, the 101
  codes of the agent, ENS and the license extensions).
- The ENS analyzer rule name and description are stored as keys of the ENS
  extension (`IDS_NATURAL_LANG_DESC_...|TargetPath=...`): `event.ens
  .natural_description_label` and `analyzer_rule_name_label` give them as
  the console shows them (`T1562.001 PC01\Demo ran ... violating the rule
  "Protect Endpoint Security logs folder"...`), with the texts of ENS
  26.8 (`trellix_epo.es.eventtexts`); the plain descriptions of the Linux
  clients are kept as they are.

## Queries

`squid.Query` builds the SQUID queries of `core.executeQuery` step by step
(a column without a table name is a column of the target), and
`epo.queries` runs them, runs the saved queries of Queries & Reports by name
or id, and reads the console labels of the columns.

```python
from trellix_epo import EPOClient, Query, rows_to_markdown
from trellix_epo.squid import eq, older_than, contains

epo = EPOClient.from_environment()

query = (Query('EPOLeafNode').select('NodeName', 'EPOComputerProperties.OSType', 'LastUpdate')
         .where(eq('ManagedState', 1), older_than('LastUpdate', days=30)).order('NodeName'))
rows = epo.queries.run(query)                          # or epo.query(query)
print(rows_to_markdown(rows, epo.queries.labels(query), 'Inactive systems'))

by_os = Query('EPOLeafNode').select('EPOComputerProperties.OSType') \
    .group('EPOComputerProperties.OSType').count()     # [{..., 'count': 2}, ...]
epo.queries.list(group='Agent Management')             # [SavedQuery...]
epo.queries.run('Inactive Agents')                     # a saved query, its own columns
epo.queries.run('Alerts', group='Change Control')      # a name used in two groups
```

- The Web API runs a saved query but doesn't give its SQUID (only the
  condition as the console writes it), and can't export, import or delete
  saved queries.
- The queries of another database (TIE Server) fail while that server is
  down ("The connection attempt failed.").
- A saved chart or summary table gives its grouped rows (`count` and the
  grouping columns), not the rows of its table view.
- 11 default queries have the same name in Application Control and Change
  Control: `get()`, `run()` and `labels()` then need the group.
- `run(query, typed=True)` gives the values as the console shows them,
  from the column types of `core.listTables` (read once): dates as
  `datetime` (with the offset of the server), booleans, IPv4 addresses
  instead of their IPv6 form (`0:0:0:0:0:FFFF:C0A8:641E` is
  `192.168.100.30`), and the labels of the codes (`ManagedState` 1 is
  `Managed`, a client event Error 83 `Unknown failure occurred on property
  collection`: 322 columns of 80 tables, `trellix_epo.squidenums`). A code
  without a label (e.g. the `ioc.match` category, stored in the database)
  is kept.
- The Web API sends all the rows of a query at once, without a limit (the
  26280 rows of `EPOEvents` of the lab in one 9 MB answer): read a big
  table with `epo.queries.iter_rows(query)`, page by page on its `AutoID`
  (or `key=`); `examples/query_export.py` exports a saved query or a table
  to CSV or Markdown that way.

  ```python
  for row in epo.queries.iter_rows(Query('EPOEvents').select(
          'DetectedUTC', 'TargetHostName', 'ThreatName'), page_size=5000, typed=True):
      ...
  ```
- The syntax, the operators of each column type and the traps are in the
  ePO Web API guide; only the common
  operators have a helper (`eq`, `ne`, `contains`, `starts_with`,
  `is_blank`, `newer_than`, `older_than`, `and_`, `or_`, `not_`), the others
  are written with `Condition(operator, column, *values)`.

### Saved query definitions

`QueryDefinitionList` reads the file of the console export (Queries &
Reports > Actions > Export Definitions) and writes a file for its import
(Actions > Import Definitions): a read file is written back byte for byte.
A `QueryDefinition` gives its columns, sort, condition, display and
grouping, and its table view as a `Query` to run with the Web API.

```python
from trellix_epo import EPOClient, QueryDefinition, QueryDefinitionList
from trellix_epo.squid import older_than

epo = EPOClient.from_environment()
queries = QueryDefinitionList.load_from_file('Agent_Management_Queries.xml')
query = queries.get('Systems per Agent Handler')
query.display, query.group_by        # ('Pie Chart', ['EPOAgentHandlers.DNSName'])
epo.queries.run(query.to_query())    # the rows of its table view
print(queries.to_markdown('Agent Management'))

new = QueryDefinitionList()
new.add(QueryDefinition('Inactive servers', 'EPOLeafNode',
                        ['NodeName', 'EPOComputerProperties.OSType', 'LastUpdate'],
                        older_than('LastUpdate', days=30), sort_columns=['NodeName']))
new.check_server(epo)                # unknown tables or columns (core.listTables)
new.save_to_file('inactive_servers.xml')
```

- The file has no query group and no sharing: the console asks for them at
  the import.
- A condition is written as the console does (`( where ( eq
  EPOLeafNode.ManagedState 1  ) )`); `where()` gives the compact SQUID of
  `core.executeQuery`, the condition the console doesn't let change
  (`orion.requied.sexp`) included.
- New queries are displayed as a table; the chart parameters of a read
  query are kept (`query.summary`).

### Conditions of the console criteria builder

The criteria builder of the console (Query Builder, Tag Catalog, Policy
Assignment Rules, Automatic Responses, report Runtime Parameters) only
shows some SQUID conditions: the conditions on one property can be joined
with "and" or "or" when they follow each other, the groups are always
joined with "and". `trellix_epo.criteria` follows the rules of the server:
`Criteria.from_squid()` refuses a condition the console would show
differently (an "or" between two properties, a "not", a deeper nesting),
and `to_xml()` / `from_xml()` give the XML the browser and the server
exchange, with the values as the console types them.

```python
from trellix_epo import Criteria

criteria = Criteria.from_squid(query.condition)    # ValueError if the builder can't show it
for condition in criteria:
    print(condition.key, condition.operator, condition.values)
criteria.to_xml({'EPOComputerProperties.FreeDiskSpace': 'megabytes'})
# <conditions><condition grouping="and">...<value>10-giga</value></condition></conditions>
tag.criteria.to_xml()                              # a tag criteria, typed by its properties
```

- The server stores the SQUID condition, never this XML; the value of a
  report Runtime Parameter is this XML.
- The value texts are the ones of the server display types: `10-giga`,
  `2-week`, and dates as `year:month:day:hour:minute` with the **month from
  0** (`2026:9:24:14:30` is 24 October 2026) in the time zone of the server
  (`tz=`): the time zone of the server's operating system, with its
  daylight saving time (`ZoneInfo('Europe/Paris')`), visible in the dates
  of the Web API (`+02:00`); not the personal time zone of a user.
- A System Tree group is given by its id (`descendsFrom` /
  `childOf EPOLeafNode.ParentID "9"`); the `id_path` the server writes for
  the console is read back as the id (`"9_/My Organization/..."` fails in
  SQUID).
- 307 of the 312 conditions of the default queries of ePO 5.10 Update 7 fit
  the builder; the other 5 are the unbalanced TIE conditions (their first
  expression fits).

### Report definitions

`ReportDefinitionList` reads the file of the console export (Queries &
Reports > Reports > Actions > Export Definitions) and writes a file for its
import: a read file is written back byte for byte. A `ReportDefinition` has
its elements: static texts, queries (chart or table, the whole
`QueryDefinition` embedded), page breaks, and grids laying out elements in
columns.

```python
from trellix_epo import (QueryDefinitionList, ReportDefinition, ReportDefinitionList,
                         ReportElement)

reports = ReportDefinitionList.load_from_file('ePO Summary Report.xml')
report = reports.get('ePO Summary Report')
[element.type for element in report.elements]   # ['staticText', 'queryChart', ...]
report.queries()                                 # [QueryDefinition...]
print(reports.to_markdown())

query = QueryDefinitionList.load_from_file('Agent_Management_Queries.xml').get('Inactive Agents')
new = ReportDefinition('Inactive systems', 'Systems not seen for 30 days.')
new.add(ReportElement.static_text('Inactive systems - {datetime}', font_size=14))
new.add(ReportElement.query_table(query))
new_reports = ReportDefinitionList()
new_reports.add(new)
new_reports.check_server(epo)                    # tables, columns, query names taken
new_reports.save_to_file('inactive_systems_report.xml')
```

- Importing a report also imports its queries as saved queries; a query
  whose name exists is created as "<name> (imported)" ("(imported 2)"...)
  and the report uses it: import the report alone, not its queries first
  (`check_server()` lists these names). Importing a query file renames the
  same way.
- `{datetime}` in a static text is replaced by the date when the report
  runs.
- The page size and the Runtime Parameters (report filters, texts such as
  `queryChart:::EPOComputerProperties.OSType`: the column whose condition
  the console asks at each run) are kept as read; `run_report()` applies
  the ones given in `parameters` (below) and lists the others as not
  applied.
- The Web API can't run a report. `epo.queries.run_report(report)` runs
  each of its queries as the saved query of the same name and target on
  the server (by id: the rows of a table, the grouped rows of a chart, as
  the server gives them; charts are not drawn) and returns a
  `ReportResult`, written as JSON (the server rows untouched) or Markdown
  (a table per query, with the console labels):

  ```python
  result = epo.queries.run_report(report)
  result.save_to_file('summary.md')       # or 'summary.json'
  ```

  A query the server doesn't have is not run (its item says so): import
  `report.queries()` in the console first.

  Runtime Parameters: `parameters={column: criteria}`, the criteria as a
  `Criteria`, a SQUID text `( where ... )`, a condition (`eq(...)`) or the
  XML of the console criteria builder. As on the server, the criteria of a
  column apply to each query whose target is the table of the column or a
  related table of it (`core.listTables`). A query shown as a **table**
  runs as the definition of the report with the criteria; a chart or a
  summary table runs by id, unfiltered (the Web API ignores a condition
  added to a saved query, and the library doesn't group rows), and its
  item lists the parameter as not applied.

  ```python
  from zoneinfo import ZoneInfo
  from trellix_epo.squid import eq

  result = epo.queries.run_report(report, parameters={
      'EPOComputerProperties.OSPlatform': eq('EPOComputerProperties.OSPlatform', 'Server'),
      'EPOLeafNode.ParentID': '( where ( descendsFrom EPOLeafNode.ParentID "9" ) )'})
  # A criteria XML: dates as typed in the console, in the time zone of the
  # ePO server's operating system (not the personal time zone of the user)
  xml = ('<conditions><condition grouping=""><prop-key>EPOLeafNode.LastUpdate</prop-key>'
         '<op-key>olderThanAbsolute</op-key><value>2026:0:1:0:0</value></condition></conditions>')
  epo.queries.run_report(report, parameters={'EPOLeafNode.LastUpdate': xml},
                         tz=ZoneInfo('Europe/Paris'))
  ```

## Server tasks

`epo.server_tasks` lists the server tasks (`ServerTask`: name, schedule
status, next run), runs one and waits for its end, enables or disables its
schedule, cancels a run and reads the Server Task Log (`TaskLogEntry` with
its subtasks and messages), the latest entries first.

```python
from trellix_epo import EPOClient, server_tasks_to_markdown, task_log_to_markdown

epo = EPOClient.from_environment()

print(server_tasks_to_markdown(epo.server_tasks.list()))
entry = epo.server_tasks.run('Update Main Repository', wait=True, timeout=1800)
entry.succeeded, entry.status_label, [message.text for message in entry.messages]
epo.server_tasks.disable('Inactive Agent Cleanup Task')       # the task read back
epo.server_tasks.cancel(entry.id)                             # a running task
print(task_log_to_markdown(epo.server_tasks.log(status='Failed', days=7)))
```

- The Web API can't create, change, import or delete a server task: the
  schedule and the actions are set in the console. A disabled task can
  still be run.
- `log()` reads the latest entries (`tasklog.listTaskHistory` gives the
  50 oldest of the period). A cancelled task ends with the status "Ended",
  after "Pending Termination" (from a few seconds to about half a minute on
  the lab, depending on what the task is doing).
- The library doesn't purge the Server Task Log (`tasklog.purge` without
  an age purges all of it).

## System Tree

`epo.systems` and `epo.groups` work on the System Tree (`system.*`,
`epogroup.findSystems` commands). A `System` has the 56 properties of
`system.find` under readable names (`name`, `description`, `custom1` to
`custom8`, `ip_address`, `os_type`, `tags`, `last_communication`,
`agent_version`, `group_id`...), each with its console label; a `Group` has
its id, path from My Organization, parent, type and notes.
`systemtree.PROPERTIES` is the reference for the system properties (SQUID
key, console label, kind, drop-down values): the Computer Properties of the
tag criteria are built from it, and `criteria_property('custom1')` gives the
`TagProperty` to tag the systems on that field.

```python
from trellix_epo import EPOClient, systems_to_markdown, groups_to_markdown

epo = EPOClient.from_environment()

epo.systems.find('W2022')                         # [System...], name, IP, MAC, user, tag...
system = epo.systems.get('PC01')                  # by name or id, or None
system.tags, system.managed, system.last_communication
print(systems_to_markdown(epo.systems.find()))    # the columns of the Systems page
for system in epo.systems.all():                  # every system, by batches (fewer fields)
    print(system.name, system.os_type)

servers = epo.groups.create('My Organization\\Servers\\Paris')     # Group, parents too
epo.systems.add(['SRV01', 'SRV02'], servers)      # unmanaged until an agent connects
epo.systems.set_properties('SRV01', description='SQL Server', custom1='PROD')
epo.systems.move('SRV02', 'My Organization\\Servers')
epo.systems.delete('SRV02')

epo.groups.systems('Workstations', subgroups=True)                 # [System...]
print(groups_to_markdown(epo.groups.list()))
```

- Nothing is added to or moved into Lost and Found (or its subgroups):
  the server fills it with the systems deployed outside the console at
  their first connection; `add()`, `move()` and `groups.create()` refuse it.
- The Web API has no command to create, rename or delete a group:
  `groups.create()` imports a text file as New Systems > Import systems and
  System Tree structure does (a line ending with a backslash creates the
  group without a system); rename and delete groups in the console.
- `add()` refuses a name already in the System Tree (the server would
  ignore it without a message) and checks the systems are in the group
  after the import; it doesn't deploy the agent.
- `set_properties()` sets the Description and Custom 1 to 4: the Web API
  can't clear a field (the server ignores an empty value).
- A system id and a group id are two separate numbers: system 13 and group
  13 can both exist.
- `resort()` sends a system whose sorting is enabled (`move(...,
  auto_sort=True)`) and that matches no sorting criteria to Lost and Found:
  sort only the systems the criteria of the groups cover.

## Agents and server settings

The agent operations are on the systems and groups they apply to
(`epo.systems`, `epo.groups`); the server settings they use are on
`epo.server` (Agent Handlers, Virtual MAC Vendors, registered servers,
custom install package).

```python
epo.systems.wakeup('PC01', full_props=True, force_full_policy_update=True)
epo.groups.wakeup('Workstations', subgroups=True, random_minutes=10)
epo.systems.deploy_agent(['PC01', '10.0.0.12'], 'admin', password, domain='CORP')
epo.groups.deploy_agent('Linux Servers', 'root', password, package='Linux', ssh=True)
epo.systems.transfer('PC01', 'EPO-PARIS')         # a registered ePO server

url = epo.groups.deployment_url('Workstations', 'Workstations agent')
epo.server.custom_install_package('Windows')      # path of the ZIP on the server

epo.server.agent_handlers()                       # [AgentHandler...]
epo.server.add_mac_vendor('00059A', 'Cisco VPN')  # MacVendor, read back
epo.server.edit_mac_vendor('00059A', note='Cisco AnyConnect')
epo.server.remove_mac_vendor('00059A')
epo.repository.agent_package('Linux').deployment_path   # 'Current/EPOAGENT3700LYNX/Install/0409'
```

- The agent package is given by platform (`'Windows'`, `'Linux'`,
  `'Mac'`: the agent Install package of the Current branch), by repository
  path or as a `Package`: the commands take the path of the package in the
  repository (`deploymentPath` of `repository.findPackages`, the "Agent
  version" lists of the console), not a System Tree path.
- `deployment_url()` returns the URL to give the IT administrators: a
  system installed from it lands in the group by itself, not in Lost and
  Found. Anyone with the URL can download the agent: share it with care.
  The Web API can't list, change or delete these URLs: use the Agent
  Deployment tab of the group.
- `custom_install_package()` isn't tied to a group (as in the console);
  the Web API can't delete it.
- `wakeup()` waits for the agents and returns the counts of the server
  (`{'completed': 1, 'failed': 0, 'expired': 0}`, about 20 seconds for an
  agent that answers): give the client a timeout longer than
  `abort_after` (20 minutes by default), or a short `abort_after`, when
  some agents may be off.
- `deploy_agent()` sends the password to the ePO server only; the library
  doesn't keep it.
- `epo.server` also wraps the thin server commands: `version()`,
  `sync_shared_policies()`, `sync_shared_client_tasks()`,
  `sync_directory(groups, entra_id=False)` (the synchronization points
  are required, although the server help says otherwise),
  `populate_ldap_cache()`, `download_support_center_product_info()`,
  `purge_support_center()`, `update_crl(file)`. The last three and the
  directory synchronizations were not run on the lab (no Active
  Directory; they change the server).

## Product deployments

`epo.deployments` lists the deployments of the Product Deployment page,
creates a deployment of packages of the Main Repository to systems, stops,
resumes, marks finished or uninstalls it, and deletes deployments.

```python
import datetime
from trellix_epo import EPOClient, NewDeployment, DeploymentPackage, deployments_to_markdown

epo = EPOClient.from_environment()

new = NewDeployment('Platform 26.8', ['PC01', 'PC02'],
                    [DeploymentPackage('ENDP_GS_1070'),
                     DeploymentPackage('ENDP_AM_1070', command_line='/l')],
                    description='ENS 26.8 rollout', auto_update=True,
                    start=datetime.datetime(2026, 12, 31, 23, 30), utc=True,
                    randomization_minutes=30, postpone=(3, 600, 'Install ENS now?'))
deployment = epo.deployments.create(new)          # ProductDeployment, as the server gives it
epo.deployments.stop(deployment)                  # resume(), finish(), uninstall()
print(deployments_to_markdown(epo.deployments.list()))
epo.deployments.delete([deployment])              # also its client task and tag
```

- The Web API creates "Fixed" deployments (a list of systems); the
  "Continuous" deployments to groups or tags are made in the console.
- `epo.queries.system_ids(query)` gives the systems of a query, as the
  Queries tab of the console system chooser (saved queries on the systems
  shown as a table, e.g. 'Inactive Agents', or a `squid.Query` on
  `EPOLeafNode`): `NewDeployment('Platform', epo.queries.system_ids(
  'Inactive Agents'), ['ENDP_GS_1070'])`. The query runs once: the
  deployment keeps that list of systems.
- A deployment also creates a client task (Trellix Agent: Product
  Deployment) and a tag of its name, applied to the systems: marking it
  finished or deleting it removes them. `create()` refuses a name used by a
  deployment, a client task or a tag, unknown systems and packages that
  are not in the Main Repository (the server accepts the first two).
- The settings are checked as the server checks them (postpones 0-999,
  expiry 0-9999 seconds, randomization 1-1440 minutes, no comma in a
  command line); the server refusals, answered as text, are raised as
  `EPOError`.
- `every_policy_enforcement` ("Run at every policy enforcement") is stored
  by the server but neither shown nor editable on the console 5.10 page.

## DXL and TIE

`epo.dxl` reads the Data Exchange Layer fabric (brokers, registered
services, a client, the DXL client of the ePO server, the fabric health);
`epo.tie` sets enterprise reputations of files and certificates in Threat
Intelligence Exchange and the System Health Indicator of systems.

```python
from trellix_epo import EPOClient, FileReputation, CertReputation, brokers_to_markdown
from trellix_epo.tie import KNOWN_MALICIOUS, KNOWN_TRUSTED, COMPROMISED

epo = EPOClient.from_environment()

print(brokers_to_markdown(epo.dxl.brokers()))
epo.dxl.services('/mcafee/service/tie/management')   # [DXLService...]
epo.dxl.client('{6666...}')                      # None when not connected

epo.tie.set_reputations(
    [FileReputation(KNOWN_MALICIOUS, sha256='39d1...', name='bad.exe', comment='IR 42')],
    [CertReputation(KNOWN_TRUSTED, sha1='de2f...', public_key_sha1='7e1a...')])
epo.tie.set_health(['PC01'], COMPROMISED)            # System Health Indicator
epo.tie.health()                                     # [{system, state, label, modified}]
```

- A hash is given in hexadecimal or Base64 (the Web API takes Base64) and
  the level is one of the TIE levels (`TRUST_LEVELS`): the server answers
  the same "Error processing Reputation" for any invalid input, the
  library checks them first.
- The commands that change the fabric (certificate authorities, topology,
  hubs, DXL policies) are left out. The `tie.remove*Reputations` commands
  can't be used through the Web API (their parameter is a Java set): reset
  a reputation in the TIE console.
- The reputations are read with SQUID on the TIE database (the
  `TieServerSchema` tables of the default "Threat Intelligence Exchange"
  queries, `epo.queries.run(...)` with `database=`).

## Solidcore server side

`epo.solidcore` schedules the update windows of Application and Change
Control on systems (the SC: Begin / End Update Mode client tasks), reads
the CPE values, imports the inventory of a system and runs the content
update (the Rule Groups are read and written with the `sc` package and
`EPOClient.find_rule_groups()`).

```python
import datetime
from trellix_epo import EPOClient

epo = EPOClient.from_environment()

begin = epo.solidcore.begin_update(['PC01'], 'CHG-1234', datetime.datetime(2026, 12, 31, 23, 0))
end = epo.solidcore.end_update(['PC01'], 'CHG-1234', datetime.datetime(2026, 12, 31, 23, 30))
epo.solidcore.delete_update_tasks([begin, end])     # Begin/End Update tasks only
epo.solidcore.import_inventory('PC01', 'PC01_inventory.xml')   # sadmin ls -rax > ...
epo.solidcore.cpe(found_method='canonical')         # [] when there is none
```

- The workflow id (change ticket) is required, the time is the local time
  of the systems; each window is an "Auto: Begin/End Update Mode ..."
  client task assigned to the systems.
- The refusals of the server ("success": false in an OK answer) are raised
  as `EPOError`.

## Issues

`epo.issues` lists, creates, updates and deletes the issues of ePO (Menu >
Automation > Issues) and purges the closed issues before a date.

```python
import datetime
from trellix_epo import EPOClient, issues_to_markdown

epo = EPOClient.from_environment()

issue = epo.issues.create('Patch PC01', 'KB123 missing', priority='HIGH', severity='MEDIUM',
                          due=datetime.datetime(2026, 12, 31, 18, 0), assignee='admin')
epo.issues.update(issue, state='CLOSED', resolution='FIXED')   # the other fields are kept
print(issue.to_markdown())                                      # with its activity log
print(issues_to_markdown(epo.issues.list()))
epo.issues.purge_closed(datetime.datetime(2026, 1, 1))          # closed issues before the date
```

- The values are checked here (the server answers Java exceptions); an
  unknown type becomes Basic and an unknown assignee is kept as a text by
  the server.
- The due date can't be cleared; an empty assignee clears it.
- `purge_closed()` requires a date: with an age the server ignores it and
  deletes every closed issue.
