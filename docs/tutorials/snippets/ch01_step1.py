import quam

scenario = quam.Scenario(name="first", seed=7, horizon_s=5, n_microgrids=3)

print(scenario.to_dict())
print("problems found:", len(scenario.validate()))
