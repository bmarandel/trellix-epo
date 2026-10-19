# -*- coding: utf-8 -*-
################################################################################
# Copyright (c) 2026 Benjamin Marandel - All Rights Reserved.
################################################################################

"""
This module defines EPODeployments, the product deployment operations of
EPOClient (epo.deployments): list the deployments of the Product
Deployment page, create a deployment of packages of the Main Repository to
systems, stop, resume, mark finished or uninstall it, and delete
deployments (ProductDeployment.* commands; list, actions and delete are
hidden commands of the extension ProductDeployment 5.10.0.4098).

    new = NewDeployment('Platform 26.8', ['PC01', 'PC02'],
                        [DeploymentPackage('ENDP_GS_1070', command_line='/qn')],
                        start=datetime.datetime(2026, 12, 31, 23, 30), utc=True)
    deployment = epo.deployments.create(new)           # ProductDeployment
    epo.deployments.list()                             # [ProductDeployment...]
    epo.deployments.stop(deployment)                   # then resume(), finish(), uninstall()
    epo.deployments.delete([deployment])               # also its client task and tag

Server behaviours handled here (checked on ePO 5.10 Update 7 with dummy
systems without agent):
- the server answers "OK" for a refusal too, with its messages as text
  (one per line, after a line end); a created deployment is JSON, an
  action or a deletion a sentence ('"Stop" action performed successfully
  on deployment "..."', 'Successfully deleted "2" deployment tasks.'):
  the refusals are raised as EPOError;
- the server accepts the name of an existing client task and unknown
  system ids, although its help says otherwise: create() refuses a name
  used by a deployment, a client task or a tag (the deployment creates a
  client task and a tag of its name) and checks that the systems and the
  packages exist;
- an unknown deployment id gives the untranslated key
  "ProductDeployment.errMsg.deploymentIDNotExist" for an action and
  'deleted "0"' for a deletion: both are raised as EPOError here;
- "No deployment task exists." is the answer of an empty list.
"""

import re

from .deployments import (DEPLOYMENT_ACTIONS, MARK_FINISHED, RESUME, STOP, UNINSTALL,
                          ProductDeployment)
from .epo import EPOError

CREATE = 'ProductDeployment.createProductDeploymentTask'
LIST = 'ProductDeployment.listAllDeploymentTasks'
ACTIONS = 'ProductDeployment.actionsProductDeploymentTask'
DELETE = 'ProductDeployment.deleteProductDeploymentTask'

# The answer of an empty list.
NO_DEPLOYMENT = 'No deployment task exists.'


def refusal(command, answer):
    """
    Raises the messages of a text answer of a refusal as EPOError.

    >>> refusal('ProductDeployment.x', '\\nDate format is invalid.\\nBad time.')
    Traceback (most recent call last):
    trellix_epo.epo.EPOError: ProductDeployment.x: Date format is invalid. Bad time.
    """
    message = ' '.join(line.strip() for line in str(answer).splitlines() if line.strip())
    if message.endswith('errMsg.deploymentIDNotExist'):
        message = 'Unknown deployment id.'
    raise EPOError(command, message or 'Unexpected empty answer.')


class EPODeployments():
    """
    The product deployment operations of an EPOClient (epo.deployments).
    """

    def __init__(self, epo):
        """
        :param: epo: The EPOClient.
        """
        self.epo = epo

    def __repr__(self):
        """
        Shows the server.
        """
        return '<EPODeployments of {!r}>'.format(self.epo)

    def list(self):
        """
        Returns the deployments (listAllDeploymentTasks), [] when there is
        none.

        Example: [item.name for item in epo.deployments.list()].
        """
        answer = self.epo.call(LIST)
        if isinstance(answer, str):
            if answer.strip() == NO_DEPLOYMENT:
                return []
            refusal(LIST, answer)
        return [ProductDeployment.from_json(item) for item in answer]

    def get(self, deployment):
        """
        Returns a deployment by name (case sensitive), id or
        ProductDeployment, or None.

        Example: epo.deployments.get('Platform 26.8'), epo.deployments.get(5).
        """
        key = deployment.id if isinstance(deployment, ProductDeployment) else deployment
        for item in self.list():
            if (item.id == key if isinstance(key, int) else item.name == key):
                return item
        return None

    def require(self, deployment):
        """
        Returns a deployment by name, id or ProductDeployment, or raises
        ValueError.

        Example: epo.deployments.require('Platform 26.8').
        """
        found = self.get(deployment)
        if found is None:
            raise ValueError('Unknown deployment: {}.'.format(deployment))
        return found

    def create(self, deployment):
        """
        Creates a deployment (createProductDeploymentTask) and returns it as
        the server gives it. Before the call: the settings are checked
        (NewDeployment.check()), the system names are resolved, and the
        name must not be used by a deployment, a client task or a tag, the
        systems must exist and each package must be in the Main Repository
        (its branch, type Install).

        Example: epo.deployments.create(NewDeployment('Platform', ['PC01'],
        ['ENDP_GS_1070'])).

        :param: deployment: The NewDeployment (deployments module).
        :raise: ValueError: A check before the call failed.
        :raise: EPOError: The server refused the deployment.
        """
        deployment.systems = [self._system_id(system) for system in deployment.systems]
        deployment.check()
        self._check_name(deployment.name)
        known = {system.id for system in self.epo.systems.find()}
        unknown = [str(item) for item in deployment.system_ids() if item not in known]
        if unknown:
            raise ValueError('Unknown system id(s): {}.'.format(', '.join(unknown)))
        packages = {(package.product_id, package.branch)
                    for package in self.epo.repository.packages(package_type='Install')}
        missing = ['{} ({})'.format(item.product_id, item.branch) for item in deployment.packages
                   if (item.product_id, item.branch) not in packages]
        if missing:
            raise ValueError('No Install package in the Main Repository for: {}.'.format(
                ', '.join(missing)))
        answer = self.epo.call(CREATE, **deployment.params())
        if not isinstance(answer, dict):
            refusal(CREATE, answer)
        return ProductDeployment.from_json(answer)

    def _system_id(self, system):
        """
        Returns the id of a system given by id, System or name.
        """
        value = getattr(system, 'id', system)
        if isinstance(value, int) or (isinstance(value, str) and value.isdigit()):
            return int(value)
        found = self.epo.systems.get(system)
        if found is None:
            raise ValueError('Unknown system: {}.'.format(system))
        return found.id

    def _check_name(self, name):
        """
        Refuses a name used by a deployment, a client task or a tag (the
        server checks the deployments only).
        """
        if self.get(name) is not None:
            raise ValueError('A deployment is already named "{}".'.format(name))
        tasks = self.epo.call('clienttask.find', searchText=name)
        if any(task.get('objectName') == name for task in tasks or []):
            raise ValueError('A client task is already named "{}": the deployment would create '
                             'another one.'.format(name))
        tags = self.epo.call('system.findTag', searchText=name)
        if any(tag.get('tagName') == name for tag in tags or []):
            raise ValueError('A tag is already named "{}": the deployment creates a tag of its '
                             'name.'.format(name))

    def _action(self, deployment, action):
        """
        Runs an action on a deployment (actionsProductDeploymentTask) and
        returns the message of the server.

        :raise: EPOError: The server refused the action.
        """
        if action not in DEPLOYMENT_ACTIONS:
            raise ValueError('The action is one of {}: {!r}.'.format(
                ', '.join(DEPLOYMENT_ACTIONS), action))
        answer = str(self.epo.call(ACTIONS, deploymentID=self._id(deployment), action=action))
        if 'action performed successfully' not in answer:
            refusal(ACTIONS, answer)
        return answer.strip()

    def stop(self, deployment):
        """
        Stops (suspends) a deployment.

        Example: epo.deployments.stop('Platform 26.8').
        """
        return self._action(deployment, STOP)

    def resume(self, deployment):
        """
        Resumes a stopped deployment.

        Example: epo.deployments.resume('Platform 26.8').
        """
        return self._action(deployment, RESUME)

    def finish(self, deployment):
        """
        Marks a deployment finished: the server removes its client task and
        its tag, the deployment stays listed.

        Example: epo.deployments.finish('Platform 26.8').
        """
        return self._action(deployment, MARK_FINISHED)

    def uninstall(self, deployment):
        """
        Turns an installation deployment into the uninstallation of its
        packages (same deployment, client task and systems); refused for a
        deployment of the agent.

        Example: epo.deployments.uninstall('Platform 26.8').
        """
        return self._action(deployment, UNINSTALL)

    def delete(self, deployments):
        """
        Deletes deployments (deleteProductDeploymentTask), with their client
        task and their tag, and returns the number deleted.

        Example: epo.deployments.delete(['Platform 26.8', 7]).

        :param: deployments: A deployment or a list of deployments (name,
                             id or ProductDeployment).
        :raise: EPOError: The server deleted fewer deployments than given
                          (an unknown id).
        """
        items = deployments if isinstance(deployments, (list, tuple, set)) else [deployments]
        ids = [self._id(item) for item in items]
        if not ids:
            raise ValueError('At least one deployment is required.')
        answer = str(self.epo.call(DELETE, deploymentIDs=','.join(str(item) for item in ids)))
        match = re.search(r'Successfully deleted "(\d+)"', answer)
        if not match:
            refusal(DELETE, answer)
        count = int(match.group(1))
        if count != len(set(ids)):
            raise EPOError(DELETE, 'Deleted {} of the {} deployment(s) {}.'.format(
                count, len(set(ids)), ', '.join(str(item) for item in ids)))
        return count

    def _id(self, deployment):
        """
        Returns the id of a deployment given by id, ProductDeployment or
        name (looked up).
        """
        if isinstance(deployment, ProductDeployment):
            return deployment.id
        if isinstance(deployment, int):
            return deployment
        return self.require(deployment).id

