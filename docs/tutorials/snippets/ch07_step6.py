import quam
from quam.threats import industroyer2

# Industroyer2 forges IEC-104 commands straight to substation relays (RTUs).
base = (quam.Scenario(name="relays", seed=7, horizon_s=60, n_microgrids=3)
        .with_comms("ns3")
        .with_dynamics(disturbances=[{"t_s": 5.0, "type": "island"}])
        .with_attack("industroyer2", start_s=10, end_s=50, gen_loss_frac=0.6))
base = base.with_params(industroyer2={**base.params["industroyer2"],
                                      "key_compromise": "all_long_term"})

variants = {
    "undefended": base,
    "sl4": base.with_defense("sl4"),
    "pqc": base.with_defense("pqc"),
    "qds": base.with_defense("qds"),
    "sl4 + qds": base.with_defense("sl4").with_defense("qds"),
}
for label, scenario in variants.items():
    provider, anchor, _ = industroyer2.extension()
    result = scenario.with_provider(provider, after=anchor).run()
    stats = result.threat_stats["industroyer2"]
    authenticated = sum(stats["auth_by_rtu"].values())
    print(f"{label:<11} EENS={result.eens_kwh:7.3f} kWh  commands rejected "
          f"{stats['commands_rejected']} of {stats['commands_sent']}  "
          f"relays with authenticated commands {authenticated} of {len(stats['auth_by_rtu'])}")
