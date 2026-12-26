with open("SentinelML_Production.spec", "r", encoding="utf-8") as f:
    c = f.read()

hidden = [
    "'sklearn.metrics._pairwise_distances_reduction._datasets_pair'",
    "'sklearn.metrics._pairwise_distances_reduction._middle_term_computer'",
    "'sklearn.utils._chunking'",
    "'sklearn.utils._param_validation'",
]

for h in hidden:
    if h not in c:
        c = c.replace("'sklearn.utils._typedefs',", f"    {h},\n        'sklearn.utils._typedefs',")

with open("SentinelML_Production.spec", "w", encoding="utf-8") as f:
    f.write(c)
print("Updated spec file.")
