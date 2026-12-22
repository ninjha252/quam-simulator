Deployment configuration reference
==================================

Deployment YAML is loaded by ``DeploymentSpec.from_yaml`` and validated by
``validate_or_raise`` or ``run_deployment``. YAML support requires PyYAML.
The tables below enumerate dataclass fields from ``quam.deploy.spec``. A
required constructor field has no dataclass default. The dictionary loaders
may coerce values and use their own fallback values; validation is still needed.
Unknown mapping keys are ignored rather than rejected, so review spelling.

Top-level fields
----------------

Backend choices are ``analytic`` or ``solver`` for power, ``analytic`` or
``sequence`` for quantum, and ``layered`` or ``ns3`` for communications.
The horizon and step must be positive. Microgrids must be ordered and named
``mg0``, ``mg1``, and so on. A deployment must contain at least one microgrid,
and each microgrid must have a nonempty DER portfolio.

DeploymentSpec
~~~~~~~~~~~~~~

.. list-table::
   :header-rows: 1
   :widths: 25 35 40

   * - Field
     - Type
     - Default
   * - ``name``
     - ``str``
     - ``'deployment'``
   * - ``seed``
     - ``int``
     - ``0``
   * - ``horizon_s``
     - ``float``
     - ``3600.0``
   * - ``step_s``
     - ``float``
     - ``1.0``
   * - ``microgrids``
     - ``List[MicrogridSpec]``
     - ``empty list``
   * - ``feeder``
     - ``FeederSpec``
     - ``FeederSpec()``
   * - ``comms``
     - ``CommsSpec``
     - ``CommsSpec()``
   * - ``threat``
     - ``Dict[str, Any]``
     - ``empty dict``
   * - ``defense``
     - ``Dict[str, Any]``
     - ``empty dict``
   * - ``power_backend``
     - ``str``
     - ``'solver'``
   * - ``quantum_backend``
     - ``str``
     - ``'analytic'``
   * - ``comms_backend``
     - ``str``
     - ``'layered'``

MicrogridSpec
~~~~~~~~~~~~~

.. list-table::
   :header-rows: 1
   :widths: 25 35 40

   * - Field
     - Type
     - Default
   * - ``name``
     - ``str``
     - ``required``
   * - ``ders``
     - ``List[DERUnitSpec]``
     - ``empty list``
   * - ``load``
     - ``LoadSpec``
     - ``LoadSpec()``
   * - ``bus``
     - ``Optional[str]``
     - ``None``

DERUnitSpec
~~~~~~~~~~~

.. list-table::
   :header-rows: 1
   :widths: 25 35 40

   * - Field
     - Type
     - Default
   * - ``kind``
     - ``str``
     - ``required``
   * - ``role``
     - ``str``
     - ``'generator'``
   * - ``capacity_kw``
     - ``float``
     - ``0.0``
   * - ``bus``
     - ``Optional[str]``
     - ``None``
   * - ``params``
     - ``Dict[str, Any]``
     - ``empty dict``

LoadSpec
~~~~~~~~

.. list-table::
   :header-rows: 1
   :widths: 25 35 40

   * - Field
     - Type
     - Default
   * - ``base_load_kw``
     - ``float``
     - ``120.0``
   * - ``critical_load_kw``
     - ``float``
     - ``110.0``
   * - ``flexible_load_kw``
     - ``float``
     - ``60.0``
   * - ``flexible_window_s``
     - ``Tuple[float, float]``
     - ``(200.0, 400.0)``
   * - ``import_cap_kw``
     - ``float``
     - ``60.0``

FeederSpec
~~~~~~~~~~

.. list-table::
   :header-rows: 1
   :widths: 25 35 40

   * - Field
     - Type
     - Default
   * - ``catalog``
     - ``Optional[str]``
     - ``None``
   * - ``buses``
     - ``List[BusSpec]``
     - ``empty list``
   * - ``lines``
     - ``List[LineSpec]``
     - ``empty list``
   * - ``pcc``
     - ``Optional[str]``
     - ``None``
   * - ``import_ref``
     - ``Optional[Dict[str, str]]``
     - ``None``
   * - ``sn_mva``
     - ``float``
     - ``1.0``
   * - ``injection_scale``
     - ``Optional[float]``
     - ``None``

BusSpec
~~~~~~~

.. list-table::
   :header-rows: 1
   :widths: 25 35 40

   * - Field
     - Type
     - Default
   * - ``name``
     - ``str``
     - ``required``
   * - ``vn_kv``
     - ``float``
     - ``20.0``

LineSpec
~~~~~~~~

.. list-table::
   :header-rows: 1
   :widths: 25 35 40

   * - Field
     - Type
     - Default
   * - ``name``
     - ``str``
     - ``required``
   * - ``from_bus``
     - ``str``
     - ``required``
   * - ``to_bus``
     - ``str``
     - ``required``
   * - ``length_km``
     - ``float``
     - ``0.5``
   * - ``r``
     - ``float``
     - ``0.4``
   * - ``x``
     - ``float``
     - ``0.3``
   * - ``c_nf``
     - ``float``
     - ``0.0``
   * - ``max_i_ka``
     - ``float``
     - ``1.0``

CommsSpec
~~~~~~~~~

.. list-table::
   :header-rows: 1
   :widths: 25 35 40

   * - Field
     - Type
     - Default
   * - ``coordination``
     - ``str``
     - ``'consensus'``
   * - ``size_tier``
     - ``str``
     - ``'ieee13'``
   * - ``qkd_links``
     - ``List[str]``
     - ``empty list``

Units and constraints
---------------------

Load and DER power values are in kW. Battery ``params.capacity_kwh`` is a
separate positive energy capacity; ``init_kwh`` specifies its initial energy.
``flexible_window_s`` is a pair of seconds. Bus voltage is in kV; line length
is in km; ``r`` and ``x`` are ohms per km; ``c_nf`` is nF per km; maximum current
is in kA. ``sn_mva`` is the feeder's power base.

Choose exactly one feeder source: ``catalog``; inline ``buses``, ``lines``,
and ``pcc``; or ``import_ref`` with ``format`` and ``path``. Import formats
accepted by validation are ``json``, ``excel``, ``mpc``, and ``ppc``. Import
execution can require additional solver dependencies. Custom buses must have
unique names, the PCC and line endpoints must exist, and line length must be
positive. Custom DER bus references must resolve to declared buses.

Solar, wind, SMR, fuel-cell, diesel, and gas DERs use role ``generator``;
batteries use ``storage``; EV charging uses ``load``. DER power capacity must
be positive. EV capacity can instead be derived from positive ``n_ports`` times
``port_kw``. EV charging is an aggregate load model, not per-vehicle scheduling
or vehicle-to-grid dispatch. Load fields must be nonnegative.

The ``comms`` block chooses ``centralized``, ``decentralized``, or ``consensus``
coordination, device ``size_tier``, and QKD-capable link names. The electrical
feeder is carried separately. ``threat`` and ``defense`` mappings reuse runner
parameter vocabulary; they are not lists of facade method calls. Compilation
merges threat first, then defense, then explicit backend selections, so a later
value overrides a matching earlier parameter key.

Executed YAML example
---------------------

This minimal one-microgrid spec was loaded, validated, and executed locally.
It selects analytic power; the catalog name does not demonstrate an AC solve.

.. literalinclude:: examples/deployment.yaml
   :language: yaml

The following executed loader prints the site's name and actual power backend.


.. literalinclude:: examples/configuration.txt
   :language: python
