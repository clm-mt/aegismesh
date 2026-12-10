import json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from kwverify import verify

path = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(__file__), "..", "..", "test-vectors", "v0", "vectors.json")
cases = json.load(open(path))["cases"]
passed = 0
for n, c in enumerate(cases, 1):
    exp = c["expected"]
    try:
        got = verify(c["input"])
    except Exception as e:  # ConfigError or a bug
        got = {"exception": repr(e)}
    # Section 13: compare ok, and identity/witnesses/trust_basis or error_code ("detail" is informative).
    ok = {k: v for k, v in got.items() if k != "detail"} == exp
    passed += ok
    print(f"{n:2} {'PASS' if ok else 'FAIL'}  {c['description'][:60]:60}  got={got}" + ("" if ok else f" expected={exp}"))
print(f"{passed}/{len(cases)} passed")
sys.exit(0 if passed == len(cases) else 1)
