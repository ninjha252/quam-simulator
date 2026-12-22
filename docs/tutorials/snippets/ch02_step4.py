from quam.scenarios.runner import CHAIN_SLOTS, build_providers

names = [p.name for p in build_providers()]
print(len(names), "providers, in execution order:")
for i in range(0, len(names), 4):
    print("  " + ", ".join(names[i:i + 4]))

print("anchor names for with_provider:")
for i in range(0, len(CHAIN_SLOTS), 4):
    print("  " + ", ".join(CHAIN_SLOTS[i:i + 4]))
