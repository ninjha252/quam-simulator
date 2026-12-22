"""G2 self-test: the IEC 62351-3 / TLS 1.3 cost model.

Claims:
  [1] RECORD    -- 22 B overhead = 5 header + 1 inner content type + 16 AEAD tag,
                   for every TLS 1.3 mandatory suite (RFC 8446 5.2).
  [2] SCADA     -- the headline: that FIXED overhead is ruinous on telegram-sized
                   control traffic and negligible on bulk. Monotone in payload.
  [3] FRAGMENT  -- payloads above 2^14 take more records (RFC 8446 5.1).
  [4] HANDSHAKE -- 1-RTT full, 0-RTT with PSK resumption + early data (RFC 8446 2).
  [5] HNDL      -- classical ECDHE confidentiality is COMPUTATIONAL, so recorded
                   ciphertext is harvestable; consistent with the PQC model.
  [6] FAIL-LOUD -- an unknown cipher suite raises rather than defaulting.
"""

from __future__ import annotations

import sys

from quam.crypto import tls_math as t


def main() -> int:
    ok = True

    # [1] record overhead arithmetic ------------------------------------------
    ov = t.record_overhead_bytes()
    parts_ok = (t.RECORD_HEADER_BYTES == 5 and t.INNER_CONTENT_TYPE_BYTES == 1
                and t.AEAD_TAG_BYTES == 16 and ov == 22)
    all_suites_22 = all(t.record_overhead_bytes(s) == 22 for s in t.CIPHER_SUITES)
    ok1 = parts_ok and all_suites_22
    print(f"  [{'PASS' if ok1 else 'FAIL'}] [1] RECORD: overhead {ov} B = "
          f"{t.RECORD_HEADER_BYTES} header + {t.INNER_CONTENT_TYPE_BYTES} inner type + "
          f"{t.AEAD_TAG_BYTES} AEAD tag, identical across all "
          f"{len(t.CIPHER_SUITES)} TLS 1.3 suites (RFC 8446 5.2)")
    ok &= ok1

    # [2] the SCADA headline ---------------------------------------------------
    r16 = t.session_overhead_ratio(16)      # an IEC-104 C_SC_NA_1 APDU
    r1k = t.session_overhead_ratio(1024)
    r16k = t.session_overhead_ratio(16384)
    monotone = r16 > r1k > r16k
    headline = abs(r16 - 1.375) < 1e-9      # 22/16
    ok2 = monotone and headline
    print(f"  [{'PASS' if ok2 else 'FAIL'}] [2] SCADA: a 16 B IEC-104 control APDU pays "
          f"{100*r16:.1f}% overhead, 1 KiB pays {100*r1k:.1f}%, 16 KiB pays {100*r16k:.1f}% "
          f"-- strictly decreasing. TLS is cheap on bulk, expensive on telegrams")
    ok &= ok2

    # [3] fragmentation --------------------------------------------------------
    ok3 = (t.records_for_payload(t.MAX_RECORD_PLAINTEXT_BYTES) == 1
           and t.records_for_payload(t.MAX_RECORD_PLAINTEXT_BYTES + 1) == 2
           and t.records_for_payload(0) == 0
           and t.wrap_overhead_bytes(t.MAX_RECORD_PLAINTEXT_BYTES + 1) == 44)
    print(f"  [{'PASS' if ok3 else 'FAIL'}] [3] FRAGMENT: 2^14 B is one record, 2^14+1 B is "
          f"two (44 B overhead), 0 B is none (RFC 8446 5.1)")
    ok &= ok3

    # [4] handshake ------------------------------------------------------------
    ok4 = (t.handshake_rtts() == 1.0
           and t.handshake_rtts(resumption=True, early_data=True) == 0.0
           and abs(t.handshake_latency_s(0.020) - 0.020) < 1e-12
           and t.handshake_latency_s(0.020, True, True) == 0.0)
    print(f"  [{'PASS' if ok4 else 'FAIL'}] [4] HANDSHAKE: 1-RTT full / 0-RTT PSK-resumption "
          f"with early data; at 20 ms RTT that is 20 ms vs 0 ms before the first protected "
          f"APDU (RFC 8446 2)")
    ok &= ok4

    # [5] HNDL -----------------------------------------------------------------
    comp = t.confidentiality_is_computational("ecdhe")
    harvest = t.harvestable_bytes(16, 1000)
    ok5 = comp and harvest == (16 + 22) * 1000
    print(f"  [{'PASS' if ok5 else 'FAIL'}] [5] HNDL: classical ECDHE confidentiality is "
          f"COMPUTATIONAL, so a recorder harvests the whole protected stream -- "
          f"{harvest} B for 1000 control APDUs (payload AND overhead, since the adversary "
          f"stores what crosses the wire)")
    ok &= ok5

    # [6] fail-loud ------------------------------------------------------------
    try:
        t.record_overhead_bytes("TLS_MADE_UP_SUITE")
        ok6 = False
    except KeyError:
        ok6 = True
    print(f"  [{'PASS' if ok6 else 'FAIL'}] [6] FAIL-LOUD: an unknown cipher suite raises "
          f"instead of silently defaulting")
    ok &= ok6

    print("IEC 62351-3 / TLS 1.3 COST MODEL (G2) SELFTEST " + ("OK" if ok else "FAILED"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
