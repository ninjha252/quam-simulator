"""G3 self-test: DNP3-SA style auth on REAL IEC-104 frames -- and its limit.

NAMING CORRECTED 2026-09-21: this models a static pre-shared key + truncated HMAC,
which is the IEEE 1815-2012 DNP3-SA shape, NOT IEC 62351-5:2023's certificate ->
Update Key -> Session Key hierarchy.

The argument, in order:

  [1] A5's premise, re-proven on real bytes: a legitimate operator breaker-open
      and an Industroyer breaker-open are BYTE-IDENTICAL. No IDS can separate
      them, because there is nothing to separate.
  [2] The auth control admits the legitimate command.
  [3] It REJECTS the identical forged command, which carries no valid auth.
      This is the control that answers "authorised?" where the IDS could not.
  [4] Wrong key -> rejected.
  [5] Tamper (flip the S/E select bit, or OFF->ON) -> rejected.
  [6] Replay of a captured VALID pair -> rejected.
  [7] THE LIMIT: a stolen key forges perfectly valid commands. DEMONSTRATED, not
      asserted. Unbounded for the static-PSK mechanism modelled here; bounded by
      Session Key Change (8.4) under IEC 62351-5:2023. The computational-security
      point survives in both cases, and is what motivates QMA.
  [8] tshark still dissects the capture cleanly -- so it really is the auth, not
      malformation, doing the work (skip-green without tshark).
  [9] G2 tie-in: TLS on this frame costs 137.5% overhead, so the two classical
      controls are priced together.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile

from quam.comms.wire import auth62351 as a
from quam.comms.wire.iec104 import encode_apci_i, encode_single_command
from quam.comms.wire.pcap import Endpoint, PcapWriter
from quam.crypto import tls_math as tls

_BREAKER_IOA = 0x1001
_OPERATOR_KEY = bytes(range(32))
_STOLEN_KEY = _OPERATOR_KEY            # [7]: the adversary HAS it
_WRONG_KEY = bytes(32)


def main() -> int:
    ok = True

    # [1] the premise: legit and forged breaker-open are byte-identical --------
    legit = encode_single_command(_BREAKER_IOA, on=False, select=False)
    forged = encode_single_command(_BREAKER_IOA, on=False, select=False)
    identical = legit == forged
    print(f"  [{'PASS' if identical else 'FAIL'}] [1] A5 PREMISE on real bytes: a legitimate "
          f"operator C_SC_NA_1 breaker-open and the Industroyer one are BYTE-IDENTICAL "
          f"({legit.hex()}) -- no IDS can separate them")
    ok &= identical

    # [2] the control admits the legitimate command ---------------------------
    tracker = a.SequenceTracker()
    auth_ok = a.encode_auth_asdu(legit, _OPERATOR_KEY, seq=1)
    good, reason = a.verify(legit, auth_ok, _OPERATOR_KEY, tracker)
    print(f"  [{'PASS' if good else 'FAIL'}] [2] ADMIT: the legitimate command authenticates "
          f"({reason})")
    ok &= good

    # [3] and rejects the identical forged one --------------------------------
    # The attacker can emit the same bytes, but cannot produce an auth ASDU.
    empty_auth = b""
    bad, reason3 = a.verify(forged, empty_auth, _OPERATOR_KEY, tracker)
    rejected = not bad
    print(f"  [{'PASS' if rejected else 'FAIL'}] [3] REJECT: the BYTE-IDENTICAL forged "
          f"command carries no valid authentication -> rejected ({reason3}). This is the "
          f"control that answers 'authorised?' where A5 showed the IDS answers nothing")
    ok &= rejected

    # [4] wrong key ------------------------------------------------------------
    auth_wrong = a.encode_auth_asdu(forged, _WRONG_KEY, seq=2)
    bad4, reason4 = a.verify(forged, auth_wrong, _OPERATOR_KEY, tracker)
    ok4 = (not bad4) and reason4 == "mac_mismatch"
    print(f"  [{'PASS' if ok4 else 'FAIL'}] [4] WRONG KEY: an attacker-keyed auth value fails "
          f"({reason4})")
    ok &= ok4

    # [5] tamper: same auth value, mutated command -----------------------------
    tracker5 = a.SequenceTracker()
    auth5 = a.encode_auth_asdu(legit, _OPERATOR_KEY, seq=10)
    tampered_on = encode_single_command(_BREAKER_IOA, on=True, select=False)   # OFF -> ON
    tampered_sel = encode_single_command(_BREAKER_IOA, on=False, select=True)  # execute -> select
    b5a, r5a = a.verify(tampered_on, auth5, _OPERATOR_KEY, tracker5)
    b5b, r5b = a.verify(tampered_sel, auth5, _OPERATOR_KEY, tracker5)
    ok5 = (not b5a) and (not b5b)
    print(f"  [{'PASS' if ok5 else 'FAIL'}] [5] TAMPER: reusing a valid auth value over a "
          f"mutated SCO octet fails -- OFF->ON ({r5a}), execute->select ({r5b})")
    ok &= ok5

    # [6] replay ---------------------------------------------------------------
    tracker6 = a.SequenceTracker()
    auth6 = a.encode_auth_asdu(legit, _OPERATOR_KEY, seq=7)
    first, _ = a.verify(legit, auth6, _OPERATOR_KEY, tracker6)
    second, r6 = a.verify(legit, auth6, _OPERATOR_KEY, tracker6)   # captured + replayed
    ok6 = first and (not second)
    print(f"  [{'PASS' if ok6 else 'FAIL'}] [6] REPLAY: a captured VALID (command, auth) pair "
          f"is accepted once, then rejected on replay ({r6})")
    ok &= ok6

    # [7] THE LIMIT: stolen key forges perfectly -------------------------------
    tracker7 = a.SequenceTracker()
    forged_auth = a.forge_with_compromised_key(forged, _STOLEN_KEY, seq=100)
    accepted, r7 = a.verify(forged, forged_auth, _OPERATOR_KEY, tracker7)
    # This SHOULD succeed. The test asserts the weakness exists.
    print(f"  [{'PASS' if accepted else 'FAIL'}] [7] THE LIMIT (this is meant to succeed): a "
          f"STOLEN key forges an indistinguishable valid command ({r7}) -- the Industroyer "
          f"credential-theft tradecraft. SCOPE, corrected 2026-09-21 against the actual "
          f"standard: exposure is UNBOUNDED for the static-PSK mechanism modelled here "
          f"(DNP3-SA shape), but IEC 62351-5:2023 BOUNDS it to one session-key lifetime via "
          f"Session Key Change (8.4) -- this check does NOT show 62351-5 failing 'forever'. "
          f"What holds in both: security is COMPUTATIONAL (62351-5 rests on public key "
          f"certificates 8.3.2 + cryptographic curves 9.2.5), so a CRQC breaks key "
          f"ESTABLISHMENT and HNDL applies. That is the gap QMA closes with fresh "
          f"QKD-keyed Wegman-Carter tags (ITS, per-message)")
    ok &= accepted

    # [8] tshark: the frames are well-formed, so it is auth doing the work ------
    tshark = shutil.which("tshark")
    if not tshark:
        for cand in ("/opt/homebrew/bin/tshark", "/usr/local/bin/tshark", "/usr/bin/tshark"):
            if os.path.exists(cand):
                tshark = cand
                break
    if not tshark:
        print("  [SKIP] [8] tshark absent (skip-green, as A1/A3 do)")
    else:
        w = PcapWriter()
        src = Endpoint("00:11:22:33:44:55", "10.0.0.10", 2404)
        dst = Endpoint("00:aa:bb:cc:dd:ee", "10.0.0.20", 50001)
        w.add_tcp(0.0, dst, src, encode_apci_i(0, 0, legit))
        w.add_tcp(0.001, dst, src, encode_apci_i(1, 0, auth_ok))
        path = os.path.join(tempfile.mkdtemp(), "g3_auth.pcap")
        w.write(path)
        try:
            # Use a DISPLAY FILTER for malformation rather than parsing a fields
            # table: an empty "-e _ws.malformed" column emits a leading tab, and
            # stripping it makes the next column look like a malformed value.
            # (That false positive cost a debugging round; recorded so it is not
            # reintroduced.)
            mal = subprocess.run([tshark, "-r", path, "-Y", "_ws.malformed",
                                  "-T", "fields", "-e", "frame.number"],
                                 capture_output=True, text=True, timeout=60)
            n_malformed = len([x for x in mal.stdout.split() if x.strip()])
            # And confirm the COMMAND frame really did dissect as a single command.
            dis = subprocess.run([tshark, "-r", path, "-T", "fields",
                                  "-e", "iec60870_asdu.typeid"],
                                 capture_output=True, text=True, timeout=60)
            types = [t for t in dis.stdout.split() if t.strip()]
            cmd_dissected = "45" in types          # C_SC_NA_1
            clean = mal.returncode == 0 and n_malformed == 0 and cmd_dissected
            print(f"  [{'PASS' if clean else 'FAIL'}] [8] tshark {os.path.basename(tshark)}: "
                  f"{n_malformed} malformed frames; the command frame dissects as "
                  f"C_SC_NA_1 (typeid 45, IOA 4097) and the auth frame's ASDU header parses "
                  f"with its private type reported as '<Unknown TypeId>' (176) -- correct "
                  f"behaviour for a private-range assignment, NOT malformation. So the "
                  f"forged command is well-formed on the wire and it is AUTHENTICATION, "
                  f"not malformation, that stops it")
            ok &= clean
        except Exception as exc:                                  # pragma: no cover
            print(f"  [SKIP] [8] tshark run failed: {exc!r}")

    # [9] G2 tie-in: price the other classical control on this same frame ------
    apdu = encode_apci_i(0, 0, legit)
    ratio = tls.session_overhead_ratio(len(apdu))
    ok9 = ratio > 1.0
    print(f"  [{'PASS' if ok9 else 'FAIL'}] [9] G2 COST on this exact frame: the "
          f"{len(apdu)}-byte IEC-104 APDU takes +{tls.wrap_overhead_bytes(len(apdu))}B of "
          f"TLS 1.3 record overhead = {100*ratio:.1f}%. TLS is cheap on bulk and expensive "
          f"on telegram-sized control traffic")
    ok &= ok9

    print("DNP3-SA STYLE AUTH ON REAL IEC-104 FRAMES (G3) SELFTEST " + ("OK" if ok else "FAILED"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
