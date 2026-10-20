# -*- coding: utf-8 -*-
################################################################################
# Copyright (c) 2026 Benjamin Marandel - All Rights Reserved.
################################################################################

"""
This module defines the Data Exchange Layer (DXL) fabric as objects,
without a server: DXLBroker (DxlClient.queryBrokerRegistry), DXLService
(DxlClient.queryRegisteredServices) and DXLClientStatus (the DXL client of
the ePO server, DxlClient.getStatusReport).

>>> broker = DXLBroker.from_json({'id': '{1111}', 'hostname': 'SRV01',
...     'ipAddress': '10.0.0.20', 'port': 8883, 'dxlBrokerVersion': '6.1.3.55',
...     'status': 'CONNECTED', 'hubName': '', 'incomingBridges': [], 'outgoingBridges': []})
>>> broker, broker.connected
(<DXLBroker SRV01 6.1.3.55 (CONNECTED)>, True)

The operations on a server (epo.dxl) are in the epodxl module.
"""

import datetime

from .policies import Policy


def _date(seconds):
    """
    Returns the datetime (UTC) of a time in seconds since 1970, or None.

    >>> _date(1792424898).isoformat()
    '2026-10-19T15:48:18+00:00'
    """
    if seconds in (None, ''):
        return None
    return datetime.datetime.fromtimestamp(int(seconds), datetime.timezone.utc)


class DXLBroker():
    """
    A broker of the DXL fabric (Server Settings > DXL Topology): id (GUID),
    host name, IP address, port, version, status, hub and bridges.
    """

    def __init__(self, id, hostname, ip_address='', port=None, version='', status='', hub='',
                 incoming_bridges=(), outgoing_bridges=(), epo_name='', start_time=None,
                 connection_limit=None):
        """
        :param: id: The broker GUID, e.g. {1111...}.
        :param: hostname: The host name.
        :param: ip_address: The IP address.
        :param: port: The port of the clients (8883).
        :param: version: The broker version.
        :param: status: CONNECTED or another status of the registry.
        :param: hub: The hub of the broker ('' for none).
        :param: incoming_bridges: The ids of the incoming bridges.
        :param: outgoing_bridges: The ids of the outgoing bridges.
        :param: epo_name: The ePO server that manages it.
        :param: start_time: The start of the broker (datetime UTC).
        :param: connection_limit: The maximum number of connections.
        """
        self.id = id
        self.hostname = hostname
        self.ip_address = ip_address
        self.port = port
        self.version = version
        self.status = status
        self.hub = hub
        self.incoming_bridges = list(incoming_bridges)
        self.outgoing_bridges = list(outgoing_bridges)
        self.epo_name = epo_name
        self.start_time = start_time
        self.connection_limit = connection_limit

    @classmethod
    def from_json(cls, data):
        """
        Returns the broker of a line of DxlClient.queryBrokerRegistry.
        """
        return cls(data.get('id'), data.get('hostname') or data.get('publishedHostname') or '',
                   data.get('ipAddress') or '', data.get('port'),
                   data.get('dxlBrokerVersion') or '',
                   data.get('status') or '', data.get('hubName') or '',
                   data.get('incomingBridges') or [], data.get('outgoingBridges') or [],
                   data.get('epoName') or '', _date(data.get('startTime')),
                   data.get('connectionLimit'))

    def __repr__(self):
        """
        Shows the host name, the version and the status.
        """
        return '<DXLBroker {} {} ({})>'.format(self.hostname, self.version, self.status)

    @property
    def connected(self):
        """
        Tells whether the registry gives the broker as connected.
        """
        return self.status == 'CONNECTED'

    def md_row(self):
        """
        Returns the columns of the brokers table: host name, IP address,
        port, version, status, hub, id.

        >>> DXLBroker('{1}', 'SRV01', '10.0.0.20', 8883, '6.1.3.55', 'CONNECTED').md_row()
        ['SRV01', '10.0.0.20', '8883', '6.1.3.55', 'CONNECTED', '', '{1}']
        """
        return [Policy.md_escape(str(value if value is not None else '')) for value in (
            self.hostname, self.ip_address, self.port, self.version, self.status, self.hub,
            self.id)]


def brokers_to_markdown(brokers, title='DXL Brokers'):
    """
    Returns the brokers as a Markdown table sorted by host name.

    >>> print(brokers_to_markdown([DXLBroker('{1}', 'SRV01', status='CONNECTED')]))
    # DXL Brokers
    <BLANKLINE>
    | Host Name | IP Address | Port | Version | Status | Hub | Id |
    |---|---|---|---|---|---|---|
    | SRV01 |  |  |  | CONNECTED |  | {1} |
    """
    lines = ['# ' + Policy.md_heading(title), '',
             '| Host Name | IP Address | Port | Version | Status | Hub | Id |',
             '|---|---|---|---|---|---|---|']
    for broker in sorted(brokers, key=lambda item: (item.hostname or '').lower()):
        lines.append('| ' + ' | '.join(broker.md_row()) + ' |')
    return '\n'.join(lines)


class DXLService():
    """
    A service registered on the DXL fabric: type (e.g.
    /mcafee/service/tie/management), id, client and broker, request topics.

    >>> DXLService('/mcafee/service/epo/commands', '{9}', '{8a3f}', '{d86d}')
    <DXLService /mcafee/service/epo/commands ({9})>
    """

    def __init__(self, service_type, id, client_id='', broker_id='', topics=(), metadata=None,
                 registered=None, local=None, ttl_minutes=None):
        """
        :param: service_type: The service type.
        :param: id: The service GUID.
        :param: client_id: The GUID of the DXL client that registered it.
        :param: broker_id: The GUID of its broker.
        :param: topics: The request topics.
        :param: metadata: The metadata of the service ({name: value}).
        :param: registered: The registration time (datetime UTC).
        :param: local: The service is local to the broker.
        :param: ttl_minutes: The time to live of the registration.
        """
        self.service_type = service_type
        self.id = id
        self.client_id = client_id
        self.broker_id = broker_id
        self.topics = list(topics)
        self.metadata = dict(metadata or {})
        self.registered = registered
        self.local = local
        self.ttl_minutes = ttl_minutes

    @classmethod
    def from_json(cls, data):
        """
        Returns the service of a line of DxlClient.queryRegisteredServices.
        """
        return cls(data.get('serviceType'), data.get('serviceGuid') or data.get('serviceId'),
                   data.get('clientGuid') or data.get('clientId') or '',
                   data.get('brokerGuid') or data.get('brokerId') or '',
                   data.get('requestTopics') or data.get('requestChannels') or [],
                   data.get('metadata'), _date(data.get('registrationTime')), data.get('local'),
                   data.get('ttlMins'))

    def __repr__(self):
        """
        Shows the type and the id.
        """
        return '<DXLService {} ({})>'.format(self.service_type, self.id)

    def md_row(self):
        """
        Returns the columns of the services table: type, topics, client, id.

        >>> DXLService('/a', '{9}', '{8}', topics=['/a/x', '/a/y']).md_row()
        ['/a', '/a/x<br>/a/y', '{8}', '{9}']
        """
        return [Policy.md_escape(self.service_type or ''),
                '<br>'.join(Policy.md_escape(topic) for topic in self.topics),
                Policy.md_escape(self.client_id), Policy.md_escape(self.id or '')]


def services_to_markdown(services, title='DXL Services'):
    """
    Returns the services as a Markdown table sorted by type.

    >>> print(services_to_markdown([DXLService('/a', '{9}', '{8}', topics=['/a/x'])]))
    # DXL Services
    <BLANKLINE>
    | Service Type | Request Topics | Client | Id |
    |---|---|---|---|
    | /a | /a/x | {8} | {9} |
    """
    lines = ['# ' + Policy.md_heading(title), '', '| Service Type | Request Topics | Client | Id |',
             '|---|---|---|---|']
    for service in sorted(services, key=lambda item: item.service_type or ''):
        lines.append('| ' + ' | '.join(service.md_row()) + ' |')
    return '\n'.join(lines)


class DXLClientStatus():
    """
    The DXL client of the ePO server (DxlClient.getStatusReport): connected,
    its GUID, its broker, version, subscriptions and services.

    >>> DXLClientStatus(True, '{8a3f}', '{d86d}', 'SRV01', '6.1.3.55')
    <DXLClientStatus {8a3f} connected to SRV01>
    """

    def __init__(self, connected, id, broker_id='', broker_host='', version='', subscriptions=(),
                 services=(), keep_alive=None, raw=None):
        """
        :param: connected: The client is connected to a broker.
        :param: id: The GUID of the ePO DXL client.
        :param: broker_id: The GUID of its current broker.
        :param: broker_host: The host name of its current broker.
        :param: version: The DXL client version.
        :param: subscriptions: The topics it subscribes to.
        :param: services: The services it registered (as given).
        :param: keep_alive: The keep alive interval (seconds).
        :param: raw: The whole answer.
        """
        self.connected = connected
        self.id = id
        self.broker_id = broker_id
        self.broker_host = broker_host
        self.version = version
        self.subscriptions = list(subscriptions)
        self.services = list(services)
        self.keep_alive = keep_alive
        self.raw = raw or {}

    @classmethod
    def from_json(cls, data):
        """
        Returns the status of DxlClient.getStatusReport.
        """
        broker = data.get('currentBroker') or {}
        return cls(bool(data.get('connected')), data.get('uniqueId'), broker.get('uniqueId') or '',
                   broker.get('hostName') or '', data.get('productVersion') or '',
                   data.get('subscriptions') or [], data.get('registeredServices') or [],
                   data.get('keepAliveInterval'), data)

    def __repr__(self):
        """
        Shows the GUID and the broker.
        """
        if not self.connected:
            return '<DXLClientStatus {} not connected>'.format(self.id)
        return '<DXLClientStatus {} connected to {}>'.format(self.id, self.broker_host)
