# requires: sequence
import subprocess
import sys

# The executable-protocol example registers a protocol the SeQUeNCe worker imports,
# runs it on the substrate, and prints the measured QBER and key rate.
# Run it from the quam_v2 folder.
run = subprocess.run([sys.executable, "examples/register_and_run_qkd_protocol.py"],
                     capture_output=True, text=True)
print(run.stdout)
