Communications
==============

Messages, topology, and delivery providers define the communication boundary. The ns3 provider is ns-3-informed and in-process, with a live ns-3 link left as future work. See :doc:`../tutorials/comms`.

quam.comms
----------

.. automodule:: quam.comms
   :members: AnalyticCommsProvider, LayeredCommsProvider, ProtocolRunner, MsgType, DeliveryStatus, GridMode, ActionType, ControlAction, ActionDecision, Message, parse_action_from_message, should_ignore_as_stale, LinkParams, Topology, build_topology, build_mgcc_topology, link_key
   :undoc-members:
   :imported-members:

quam.comms.ns3_provider
-----------------------

.. automodule:: quam.comms.ns3_provider
   :members: Ns3CommsProvider
   :undoc-members:
   :imported-members:

