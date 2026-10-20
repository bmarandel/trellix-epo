# -*- coding: utf-8 -*-
################################################################################
# Copyright (c) 2026 Benjamin Marandel - All Rights Reserved.
################################################################################

"""
This module defines EPODXL, the read operations on the Data Exchange Layer
fabric of EPOClient (epo.dxl): brokers, registered services, a client by
GUID, the DXL client of the ePO server, the fabric health and the direct
topic overrides (DxlClient.* and the hidden DxlClientMgmt.* commands of the
extensions DXL 6.1.3.55).

    epo.dxl.brokers()                     # [DXLBroker...]
    epo.dxl.services()                    # [DXLService...] of every broker
    epo.dxl.client('{8a3f...}')           # {...} or None when not connected
    epo.dxl.status()                      # DXLClientStatus of the ePO server

The commands that change the fabric (certificate authorities, topology,
hubs, policies, messages sent to the agents) are left out on purpose.

Server behaviours handled here (checked on ePO 5.10 Update 7, one broker):
- queryRegisteredServices requires a service GUID, a type (exact) or a
  broker GUID: services() asks every broker;
- queryRegisteredClient of a client that is not connected (or unknown)
  waits for its timeout (15 s by default) and answers "Timeout waiting for
  response to message": client() gives None;
- fabricHealthCommand without expectedBrokersAsString answers "Error 0"
  with no message; with it: {"brokersHealth": [], "allBrokersRespond": true}
  for one healthy broker;
- getBrokerList (hidden) answers JSON whatever the output asked.
"""

import json

from .dxl import DXLBroker, DXLClientStatus, DXLService
from .epo import EPOError


class EPODXL():
    """
    The DXL read operations of an EPOClient (epo.dxl).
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
        return '<EPODXL of {!r}>'.format(self.epo)

    def brokers(self):
        """
        Returns the brokers of the fabric (DxlClient.queryBrokerRegistry).

        Example: [(broker.hostname, broker.status) for broker in epo.dxl.brokers()].
        """
        return [DXLBroker.from_json(item)
                for item in self.epo.call('DxlClient.queryBrokerRegistry')]

    def broker_list(self):
        """
        Returns the broker list given to the DXL clients (hidden
        DxlClientMgmt.getBrokerList): {"brokers": [{guid, hostName,
        ipAddress, port}], "webSocketBrokers": [...], "certVersion": n}.
        """
        answer = self.epo.call('DxlClientMgmt.getBrokerList')
        return json.loads(answer) if isinstance(answer, str) else answer

    def services(self, service_type=None, broker=None, service_id=None):
        """
        Returns the registered services (DxlClient.queryRegisteredServices),
        of every broker when no filter is given.

        Example: epo.dxl.services('/mcafee/service/tie/management').

        :param: service_type: The exact service type.
        :param: broker: A broker GUID or DXLBroker.
        :param: service_id: A service GUID.
        """
        broker = broker.id if isinstance(broker, DXLBroker) else broker
        if service_type is None and broker is None and service_id is None:
            found = {}
            for item in self.brokers():
                for service in self.services(broker=item.id):
                    found.setdefault(service.id, service)
            return list(found.values())
        answer = self.epo.call('DxlClient.queryRegisteredServices', serviceType=service_type,
                               brokerGuid=broker, serviceGuid=service_id)
        return [DXLService.from_json(item) for item in answer or []]

    def client(self, client_id, timeout=None):
        """
        Returns the registration of a DXL client by GUID ({uniqueId,
        currentBroker}), or None when it is not connected (the server
        answers after its timeout).

        :param: client_id: The client GUID.
        :param: timeout: The timeout of the server in milliseconds (15000
                         by default on the server).
        """
        try:
            return self.epo.call('DxlClient.queryRegisteredClient', clientGuid=client_id,
                                 timeout=timeout)
        except EPOError as error:
            if 'Timeout waiting for response' in str(error):
                return None
            raise

    def status(self):
        """
        Returns the DXL client of the ePO server (DxlClient.getStatusReport).
        """
        return DXLClientStatus.from_json(self.epo.call('DxlClient.getStatusReport'))

    def fabric_health(self, expected_brokers=None):
        """
        Returns the fabric health (DxlClient.fabricHealthCommand):
        {"brokersHealth": [...], "allBrokersRespond": bool}.

        :param: expected_brokers: The number of brokers expected (the number
                                  of brokers of the registry when None: the
                                  server answers an empty error without it).
        """
        if expected_brokers is None:
            expected_brokers = len(self.brokers())
        return self.epo.call('DxlClient.fabricHealthCommand',
                             expectedBrokersAsString=str(expected_brokers))

    def topic_overrides(self):
        """
        Returns the direct topic overrides (hidden
        DxlClientMgmt.GetDirectTopicOverrides), [] when there is none.
        """
        return self.epo.call('DxlClientMgmt.GetDirectTopicOverrides') or []
