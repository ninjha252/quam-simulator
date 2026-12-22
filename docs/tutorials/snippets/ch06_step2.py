import quam
from quam.threats import industroyer2

# A 3-microgrid system on the queueing comms model. The first microgrid is
# islanded at 5 s, so it depends on its own generation.
base = (quam.Scenario(name="industroyer2", seed=7, horizon_s=60, n_microgrids=3)
        .with_comms("ns3")
        .with_dynamics(disturbances=[{"t_s": 5.0, "type": "island"}]))

# The attack needs its provider, which is spliced in after the slot it names.
provider, anchor, _ = industroyer2.extension()
attacked = (base.with_attack("industroyer2", start_s=10, end_s=50, gen_loss_frac=0.6)
            .with_provider(provider, after=anchor))

clean = base.run()
hit = attacked.run()
stats = hit.stats("industroyer2")

print(f"no attack    EENS={clean.eens_kwh:8.4f} kWh  collapsed={clean.freq_stats['collapsed']}")
print(f"industroyer2 EENS={hit.eens_kwh:8.4f} kWh  collapsed={hit.freq_stats['collapsed']}")
print(f"IEC-104 commands sent={stats['commands_sent']}  rejected={stats['commands_rejected']}"
      f"  breakers open at peak={stats['breakers_open_peak']}")
print(f"generation lost: {stats['gen_loss_kw_total']:.0f} kW")
