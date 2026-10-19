# -*- coding: utf-8 -*-
################################################################################
# Copyright (c) 2026 Benjamin Marandel - All Rights Reserved.
################################################################################

"""
This module defines the product deployments of the Product Deployment page
(Menu > Software > Product Deployment) as objects, without a server:
ProductDeployment (a deployment of ProductDeployment.listAllDeploymentTasks),
DeploymentPackage (a package of a deployment) and NewDeployment (the
settings of a deployment to create, checked as the server checks them).

>>> new = NewDeployment('Platform', [22, 23], [DeploymentPackage('ENDP_GS_1070')])
>>> new.params()['productCodes'], new.params()['packageBranches'], new.params()['systemIds']
('ENDP_GS_1070', 'Current', '22,23')
>>> deployment = ProductDeployment.from_json({'deploymentID': 1, 'name': 'Platform',
...     'type': 'Fixed', 'packages': [{'autoID': 1, 'deploymentID': 1, 'actionChosen': 'Install',
...     'installCommandLine': '', 'packageName': 'Endpoint Security Platform 26.8.0',
...     'packageID': 'ENDP_GS_1070_Current_Install_0000_26.8.0_WVSTS:6:1:0|WNT7W_22584'}]})
>>> deployment, deployment.packages[0].product_id, deployment.packages[0].branch
(<ProductDeployment 1 Platform (Fixed, 1 package(s))>, 'ENDP_GS_1070', 'Current')

The Web API creates "Fixed" deployments only (a list of systems; the
"Continuous" deployments to groups or tags are made in the console).
Creating a deployment also creates a client task of the same name (Trellix
Agent: Product Deployment) and a tag of the same name (its notes are the
description, "No Description" when none) applied to the systems: the task
reaches them through that tag. Marking a deployment finished or deleting
it removes the task and the tag. The operations on a server
(epo.deployments) are in the epodeployments module.
"""

import datetime
import re

from .policies import Policy
from .repository import BRANCHES

# Actions of a package.
INSTALL = 'Install'
UNINSTALL = 'Uninstall'
PACKAGE_ACTIONS = (INSTALL, UNINSTALL)

# Actions on a deployment (ProductDeployment.actionsProductDeploymentTask,
# exact case).
STOP = 'Stop'
RESUME = 'Resume'
MARK_FINISHED = 'Mark Finished'
DEPLOYMENT_ACTIONS = (STOP, RESUME, MARK_FINISHED, UNINSTALL)

# Limits checked by the server (ePO 5.10 Update 7).
MAX_POSTPONES = 999
MAX_POSTPONE_EXPIRY = 9999
RANDOMIZATION_MINUTES = (1, 1440)

# The product id and the branch at the start of a packageID:
# "<product id>_<branch>_<type>_<language>_<version>_<platforms>_<n>".
_PACKAGE_ID = re.compile(r'^(.+?)_({})_'.format('|'.join(BRANCHES)))


class DeploymentPackage():
    """
    A package of a deployment: product id, branch, action (Install or
    Uninstall) and command line. A package read from the server also has
    its package id, name and auto id.

    >>> DeploymentPackage('ENDP_AM_1070', command_line='/l')
    <DeploymentPackage Install ENDP_AM_1070 (Current)>
    """

    def __init__(self, product_id, branch='Current', action=INSTALL, command_line='',
                 package_id=None, name=None, auto_id=None):
        """
        :param: product_id: The product id of the package in the Main
                            Repository, e.g. ENDP_GS_1070 (a Package of
                            epo.repository is accepted, see of()).
        :param: branch: Current, Previous or Evaluation.
        :param: action: Install or Uninstall (None for a deployment marked
                        finished).
        :param: command_line: The command line parameters of the package
                              (no comma: the Web API separates them with
                              commas).
        :param: package_id: The packageID the server gives.
        :param: name: The package name the server gives, e.g. Endpoint
                      Security Platform 26.8.0.
        :param: auto_id: The autoID the server gives.
        """
        self.product_id = product_id
        self.branch = branch
        self.action = action
        self.command_line = command_line or ''
        self.package_id = package_id
        self.name = name
        self.auto_id = auto_id

    def __repr__(self):
        """
        Shows the action, the product id and the branch.
        """
        return '<DeploymentPackage {} {} ({})>'.format(self.action, self.product_id, self.branch)

    @classmethod
    def of(cls, package, action=INSTALL, command_line=''):
        """
        Returns the deployment package of a package of the Main Repository
        (repository.Package), of a product id, or the DeploymentPackage
        itself.

        >>> from trellix_epo.repository import Package
        >>> DeploymentPackage.of(Package('ENDP_FW_1070', branch='Evaluation'))
        <DeploymentPackage Install ENDP_FW_1070 (Evaluation)>
        """
        if isinstance(package, DeploymentPackage):
            return package
        if isinstance(package, str):
            return cls(package, action=action, command_line=command_line)
        return cls(package.product_id, package.branch or 'Current', action, command_line)

    @classmethod
    def from_json(cls, data):
        """
        Returns the package of a deployment answered by the server (its
        product id and branch read from the packageID).

        >>> DeploymentPackage.from_json({
        ...     'packageID': 'ENDP_GS_1070_Previous_Install_0000_26.8.0_X_1',
        ...     'actionChosen': 'Uninstall'})
        <DeploymentPackage Uninstall ENDP_GS_1070 (Previous)>
        """
        package_id = data.get('packageID') or ''
        match = _PACKAGE_ID.match(package_id)
        product_id, branch = match.groups() if match else (package_id, None)
        return cls(product_id, branch, data.get('actionChosen'), data.get('installCommandLine'),
                   package_id or None, data.get('packageName'), data.get('autoID'))

    def check(self):
        """
        Checks the package as the server does: a product id, a branch, an
        action Install or Uninstall, a command line without comma.

        >>> DeploymentPackage('ENDP_GS_1070', action='Remove').check()
        Traceback (most recent call last):
        ValueError: The action of a package is Install or Uninstall: 'Remove'.
        >>> DeploymentPackage('ENDP_GS_1070', command_line='/a,/b').check()
        Traceback (most recent call last):
        ValueError: The command line of ENDP_GS_1070 can't hold a comma (separator).
        """
        if not self.product_id or not str(self.product_id).strip():
            raise ValueError('A package needs a product id.')
        if self.branch not in BRANCHES:
            raise ValueError('Branch must be one of {}: {!r}.'.format(', '.join(BRANCHES),
                                                                      self.branch))
        if self.action not in PACKAGE_ACTIONS:
            raise ValueError('The action of a package is Install or Uninstall: {!r}.'.format(
                self.action))
        if ',' in self.command_line:
            # The Web API separates the command lines of the packages with commas.
            raise ValueError("The command line of {} can't hold a comma (separator).".format(
                self.product_id))


class ProductDeployment():
    """
    A deployment of the Product Deployment page, as
    ProductDeployment.listAllDeploymentTasks gives it: id, name, type (Fixed
    with the Web API) and packages.

    >>> ProductDeployment(1, 'Platform', packages=[DeploymentPackage('ENDP_GS_1070')])
    <ProductDeployment 1 Platform (Fixed, 1 package(s))>
    """

    def __init__(self, id, name, deployment_type='Fixed', packages=None):
        """
        :param: id: The deployment id (deploymentID).
        :param: name: The deployment name (also the name of its client task
                      and of its tag).
        :param: deployment_type: Fixed or Continuous.
        :param: packages: The packages (DeploymentPackage).
        """
        self.id = id
        self.name = name
        self.deployment_type = deployment_type
        self.packages = list(packages or [])

    @classmethod
    def from_json(cls, data):
        """
        Returns the deployment of createProductDeploymentTask or of a line of
        listAllDeploymentTasks.
        """
        return cls(data.get('deploymentID'), data.get('name'), data.get('type'),
                   [DeploymentPackage.from_json(item) for item in data.get('packages') or []])

    def __repr__(self):
        """
        Shows the id, the name, the type and the number of packages.
        """
        return '<ProductDeployment {} {} ({}, {} package(s))>'.format(
            self.id, self.name, self.deployment_type, len(self.packages))

    @property
    def finished(self):
        """
        Tells whether the deployment is marked finished (the server then
        gives its packages without action, and has removed its client task
        and its tag).

        >>> ProductDeployment(1, 'P', packages=[DeploymentPackage('X', action=None)]).finished
        True
        """
        return bool(self.packages) and all(package.action is None for package in self.packages)

    @property
    def uninstall(self):
        """
        Tells whether the deployment uninstalls its packages.

        >>> ProductDeployment(1, 'P', packages=[DeploymentPackage('X', action=UNINSTALL)]).uninstall
        True
        """
        return bool(self.packages) and all(package.action == UNINSTALL for package in self.packages)

    def md_rows(self):
        """
        Returns the rows of the Markdown table: one per package (id, name,
        type, action, package, branch, command line).

        >>> ProductDeployment(1, 'P', packages=[DeploymentPackage('X', name='X 1.0')]).md_rows()
        [['1', 'P', 'Fixed', 'Install', 'X 1.0', 'Current', '']]
        """
        packages = self.packages or [DeploymentPackage('', branch='', action='')]
        return [[Policy.md_escape(str(value)) for value in (
            self.id, self.name, self.deployment_type,
            'Finished' if package.action is None else package.action,
            package.name or package.product_id, package.branch or '', package.command_line)]
            for package in packages]


def deployments_to_markdown(deployments, title='Product Deployments'):
    """
    Returns the deployments as a Markdown table, one row per package,
    sorted by name.

    >>> print(deployments_to_markdown([ProductDeployment(1, 'P', packages=[
    ...     DeploymentPackage('ENDP_GS_1070', name='Endpoint Security Platform 26.8.0')])]))
    # Product Deployments
    <BLANKLINE>
    | Id | Deployment | Type | Action | Package | Branch | Command Line |
    |---|---|---|---|---|---|---|
    | 1 | P | Fixed | Install | Endpoint Security Platform 26.8.0 | Current |  |
    """
    lines = ['# ' + Policy.md_heading(title), '',
             '| Id | Deployment | Type | Action | Package | Branch | Command Line |',
             '|---|---|---|---|---|---|---|']
    for deployment in sorted(deployments, key=lambda item: (item.name or '').lower()):
        lines += ['| ' + ' | '.join(row) + ' |' for row in deployment.md_rows()]
    return '\n'.join(lines)


class NewDeployment():
    """
    The settings of a deployment to create (epo.deployments.create()), as
    the New Deployment page: name, description, systems, packages, auto
    update, start (Run Immediately, or Once at a date, local or UTC time,
    with a randomization) and the postpone options of the users.

    >>> package = DeploymentPackage('ENDP_GS_1070', command_line='/qn')
    >>> new = NewDeployment('Claude - PD', [22], [package],
    ...                     start=datetime.datetime(2026, 12, 31, 23, 30), utc=True,
    ...                     randomization_minutes=30, postpone=(3, 600, 'Later?'))
    >>> params = new.params()
    >>> params['startType'], params['startDate'], params['startTime'], params['timeZone']
    ('Once', '31/12/2026', '23:30', 'utc')
    >>> params['canPostpone'], params['numPostpones'], params['postponeExpiresAfter']
    ('true', '3', '600')
    """

    def __init__(self, name, systems, packages, description='', auto_update=False, start=None,
                 utc=False, randomization_minutes=None, postpone=None,
                 every_policy_enforcement=False):
        """
        :param: name: The deployment name (also the name of its client task
                      and of its tag: it must not be used by any of them).
        :param: systems: The systems: ids (int) or System objects (names are
                         resolved by epo.deployments.create()).
        :param: packages: The packages: DeploymentPackage, Package of
                          epo.repository or product ids (Install, Current).
        :param: description: The description (also the notes of its tag).
        :param: auto_update: Automatically deploy the latest version of the
                             products (Auto Update).
        :param: start: None to run immediately, or the date and time of a
                       single run (datetime, minutes kept).
        :param: utc: The start time is UTC (else the local time of the
                     systems).
        :param: randomization_minutes: Spread the start over these minutes
                                       (1 to 1440), None for none.
        :param: postpone: None, or (maximum number of postpones 0-999,
                          expiry in seconds 0-9999, text shown to the user)
                          to let the users postpone the deployment.
        :param: every_policy_enforcement: "Run at every policy enforcement
                                          (Windows only)": stored by the
                                          server but not shown nor editable
                                          in the console 5.10 page.
        """
        self.name = name
        self.systems = [systems] if isinstance(systems, (int, str)) else list(systems)
        self.packages = [DeploymentPackage.of(item) for item in (
            [packages] if isinstance(packages, str) else packages)]
        self.description = description
        self.auto_update = auto_update
        self.start = start
        self.utc = utc
        self.randomization_minutes = randomization_minutes
        self.postpone = postpone
        self.every_policy_enforcement = every_policy_enforcement

    def __repr__(self):
        """
        Shows the name and the numbers of systems and packages.
        """
        return '<NewDeployment {} ({} system(s), {} package(s))>'.format(
            self.name, len(self.systems), len(self.packages))

    def system_ids(self):
        """
        Returns the system ids (System objects and ids; a name raises
        ValueError: epo.deployments.create() resolves the names).

        >>> NewDeployment('P', ['22', 23], ['X']).system_ids()
        [22, 23]
        """
        ids = []
        for system in self.systems:
            value = getattr(system, 'id', system)
            if isinstance(value, bool) or not str(value).isdigit():
                raise ValueError('System ids are numbers: {!r} (give the System or its id).'.format(
                    system))
            ids.append(int(value))
        return ids

    def check(self):
        """
        Checks the settings as the server does, before any call: a name,
        systems, packages, the ranges of the postpone and randomization
        options, a start date for the randomization.

        >>> NewDeployment(' ', [22], ['X']).check()
        Traceback (most recent call last):
        ValueError: The deployment needs a name.
        >>> NewDeployment('P', [22], ['X'], postpone=(1000, 0, '')).check()
        Traceback (most recent call last):
        ValueError: The maximum number of postpones is 0 to 999: 1000.
        >>> NewDeployment('P', [22], ['X'], randomization_minutes=30).check()
        Traceback (most recent call last):
        ValueError: A randomization needs a start date (start).
        """
        if not self.name or not self.name.strip():
            raise ValueError('The deployment needs a name.')
        if not self.systems:
            raise ValueError('The deployment needs at least one system.')
        self.system_ids()
        if not self.packages:
            raise ValueError('The deployment needs at least one package.')
        for package in self.packages:
            package.check()
        if self.start is not None and not isinstance(self.start, datetime.datetime):
            raise ValueError('The start is a datetime: {!r}.'.format(self.start))
        if self.randomization_minutes is not None:
            low, high = RANDOMIZATION_MINUTES
            if self.start is None:
                raise ValueError('A randomization needs a start date (start).')
            if isinstance(self.randomization_minutes, bool) or \
                    not isinstance(self.randomization_minutes, int) or \
                    not low <= self.randomization_minutes <= high:
                raise ValueError('The randomization is {} to {} minutes: {!r}.'.format(
                    low, high, self.randomization_minutes))
        if self.postpone is not None:
            count, expiry, _ = self.postpone
            if not isinstance(count, int) or not 0 <= count <= MAX_POSTPONES:
                raise ValueError('The maximum number of postpones is 0 to {}: {!r}.'.format(
                    MAX_POSTPONES, count))
            if not isinstance(expiry, int) or not 0 <= expiry <= MAX_POSTPONE_EXPIRY:
                raise ValueError('The postpone expiry is 0 to {} seconds: {!r}.'.format(
                    MAX_POSTPONE_EXPIRY, expiry))

    def params(self):
        """
        Returns the parameters of ProductDeployment.createProductDeploymentTask
        (checked first).

        >>> sorted(NewDeployment('P', [22], ['X']).params())   # doctest: +NORMALIZE_WHITESPACE
        ['actionsChosen', 'deploymentName', 'packageBranches', 'productCodes', 'startType',
         'systemIds']
        """
        self.check()
        params = {
            'systemIds': ','.join(str(item) for item in self.system_ids()),
            'deploymentName': self.name,
            'productCodes': ','.join(package.product_id for package in self.packages),
            'packageBranches': ','.join(package.branch for package in self.packages),
            'actionsChosen': ','.join(package.action for package in self.packages),
            'startType': 'Run Immediately' if self.start is None else 'Once',
        }
        if self.description:
            params['deploymentDescription'] = self.description
        if any(package.command_line for package in self.packages):
            params['commandLineParams'] = ','.join(package.command_line
                                                   for package in self.packages)
        if self.auto_update:
            params['autoUpdate'] = 'true'
        if self.every_policy_enforcement:
            params['everyPolicyEnforcement'] = 'true'
        if self.postpone is not None:
            count, expiry, text = self.postpone
            params.update(canPostpone='true', numPostpones=str(count),
                          postponeExpiresAfter=str(expiry))
            if text:
                params['displayText'] = text
        if self.start is not None:
            params.update(startDate=self.start.strftime('%d/%m/%Y'),
                          startTime=self.start.strftime('%H:%M'),
                          timeZone='utc' if self.utc else 'local')
            if self.randomization_minutes is not None:
                params.update(enableRandomization='true',
                              randomizationMinutes=str(self.randomization_minutes))
        return params
