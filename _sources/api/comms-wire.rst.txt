Wire formats
============

Wire codecs encode and decode supported protocol fields. Consult the implementation for supported subsets before assuming standards completeness.

quam.comms.wire.iec104
----------------------

.. automodule:: quam.comms.wire.iec104
   :members: TypeID, encode_apci_i, encode_apci_s, encode_apci_u, encode_single_command, encode_double_command, encode_measured_short_float, Apdu, InfoObject, decode_apdu
   :undoc-members:
   :imported-members:

quam.comms.wire.modbus
----------------------

.. automodule:: quam.comms.wire.modbus
   :members: FunctionCode, encode_mbap, pdu_read_holding_registers, pdu_read_coils, pdu_write_single_register, pdu_write_single_coil, encode_read_holding_registers, encode_write_single_register, ModbusFrame, decode
   :undoc-members:
   :imported-members:

quam.comms.wire.dnp3
--------------------

.. automodule:: quam.comms.wire.dnp3
   :members: crc_dnp, encode_link_frame, read_request, Dnp3Frame, decode
   :undoc-members:
   :imported-members:

quam.comms.wire.goose
---------------------

.. automodule:: quam.comms.wire.goose
   :members: GooseConfig, ber_length, tlv, encode_utctime, data_boolean, data_integer, data_unsigned, data_float, data_bitstring, encode_apdu, encode_link_pdu, encode_frame, GooseFrame, decode_frame
   :undoc-members:
   :imported-members:

quam.comms.wire.auth62351
-------------------------

.. automodule:: quam.comms.wire.auth62351
   :members: auth_value, encode_auth_asdu, decode_auth_asdu, verify, SequenceTracker, forge_with_compromised_key
   :undoc-members:
   :imported-members:

quam.comms.wire.pcap
--------------------

.. automodule:: quam.comms.wire.pcap
   :members: PcapWriter, Endpoint, PcapRecord, read_pcap, inet_checksum, ethernet_frame, ipv4_header, tcp_segment, udp_datagram
   :undoc-members:
   :imported-members:

