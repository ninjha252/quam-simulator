import quam
from quam.threats import frostygoop

base = quam.Scenario(name="frostygoop", seed=7, horizon_s=60, n_microgrids=3)

def attacked(**options):
    provider, anchor, _ = frostygoop.extension()
    return (base.with_attack("frostygoop", start_s=10, end_s=40, restore_s=20, **options)
            .with_provider(provider, after=anchor))

clean = base.run()
for label, scenario in (("open Modbus", attacked()), ("secure Modbus", attacked(secure_modbus=True))):
    result = scenario.run()
    stats = result.threat_stats["frostygoop"]
    print(f"{label:<14} served={result.served_kwh:6.3f} kWh  EENS={result.eens_kwh:6.3f} kWh"
          f"  writes sent={stats['writes_sent']} rejected={stats['writes_rejected']}"
          f"  peak cut={stats['load_cut_kw_peak']:.0f} kW")
print(f"{'no attack':<14} served={clean.served_kwh:6.3f} kWh  EENS={clean.eens_kwh:6.3f} kWh")
