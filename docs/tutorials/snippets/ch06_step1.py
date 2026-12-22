import textwrap
import quam

info = quam.describe_attack("industroyer2")

print(textwrap.fill(info["summary"], width=78))
print()
print("options:")
for name, opt in info["options"].items():
    print(f"  {name:<18} default={opt['default']}")
print()
print("citation:", info["citation"])
