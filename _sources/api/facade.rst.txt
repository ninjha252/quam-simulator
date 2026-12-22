Scenario facade and registry
============================

Construct scenarios and inspect results through the facade. Component specifications and registry functions define extension points. See :doc:`../scenarios` and :doc:`../extending`.

quam.api
--------

.. automodule:: quam.api
   :members: Scenario, Result, Issue, ValidationError, run, describe_attack, describe_defense, list_attacks, list_defenses, list_qkd_protocols
   :undoc-members:
   :imported-members:

quam.catalog
------------

.. automodule:: quam.catalog
   :members: Option, Requirement, ComponentSpec, attack_spec, defense_spec, attack_names, defense_names, armed_components
   :undoc-members:
   :imported-members:

quam.registry
-------------

.. automodule:: quam.registry
   :members: ProviderRegistration, register_attack, register_defense, register_provider, register_qkd_protocol, get_attack, get_defense, get_provider, attacks, defenses, providers, qkd_protocols, load_plugins, reset, ComponentSpec, Option, Requirement
   :undoc-members:
   :imported-members:

