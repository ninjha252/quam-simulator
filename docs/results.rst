Example results
===============

These figures show what QuAM reports when a scenario follows the timing and the
targets of a documented incident. They are outputs of the configured model, not
reproductions of measurements from the original events. Durations that the
public record does not give, such as the time a repair crew needs to arrive, are
inputs that a scenario sets.

Command forgery and sensor replay
---------------------------------

.. figure:: _static/results/fig_incident_frequency.png
   :alt: Two panels of grid frequency against time. Left, Industroyer2: after the attack starts at ten seconds the frequency of the undefended and quantum-only arms falls to about 57 Hz and the microgrid collapses, while the post-quantum, augmented and per-RTU quantum arms stay near 60 Hz. Right, sensor replay: after the attack starts at 100 seconds the true frequency drifts down to about 59.6 Hz, near the lower alarm limit, while the value shown to the operator stays near 60 Hz.
   :width: 100%

   (a) An Industroyer2-style campaign sends forged breaker commands to the
   field devices of an islanded microgrid. Without authentication at the
   field devices the breakers open and the microgrid collapses. This happens
   in the quantum-only arm too, because there the quantum links end at the
   controllers and do not reach the field devices. Post-quantum signatures, the
   augmented arm, and quantum key distribution to each remote terminal unit
   block the commands. (b) A replay attack shows the operator recorded
   readings while the true frequency drifts towards the alarm limit, so the
   operator sees nothing unusual.

A coordinated campaign
----------------------

.. figure:: _static/results/fig_ukraine2015_timeline.png
   :alt: Two panels of additional load shed against time for a campaign modeled on the December 2015 attack on Ukrainian distribution companies. In the first ten minutes three breakers are opened and about 530 kW is shed in both runs; with the breaker hijack alone the load is restored within about seven minutes, while in the full campaign recovery is blocked and load stays shed. Over the full run the full campaign keeps 260 to 390 kW shed until the breakers are closed by hand after an assumed three-hour wait for a repair crew.
   :width: 100%

   A campaign modeled on the December 2015 attack on Ukrainian distribution
   companies, in the undefended arm. (a) Breakers are opened through a
   hijacked operator interface. With the hijack alone the operators restore
   the load within minutes. (b) In the full campaign the other stages (denial of
   the communication channel, wiped workstations and a disabled backup supply)
   block remote recovery, so the load stays shed until a crew closes the
   breakers by hand. The three-hour wait for the crew is an assumed input.
