"""Cohen's kappa for the annotation package."""
import csv, sys
from collections import Counter
from sklearn.metrics import cohen_kappa_score

path = sys.argv[1] if len(sys.argv) > 1 else 'annotation/samples.csv'
rows = list(csv.DictReader(open(path, encoding='utf-8')))
pairs = [(r['role_a'], r['role_b']) for r in rows
         if r['role_a'] and r['role_b']]
if not pairs:
    print('no double-annotated rows')
    raise SystemExit(0)
a = [p[0] for p in pairs]; b = [p[1] for p in pairs]
print('n =', len(pairs))
print('Cohen kappa =', round(cohen_kappa_score(a, b), 3))
print('agreement =', round(sum(1 for x, y in pairs if x == y) / len(pairs), 3))
for ds in sorted({r['dataset'] for r in rows}):
    sub = [(r['role_a'], r['role_b']) for r in rows
           if r['dataset'] == ds and r['role_a'] and r['role_b']]
    if sub:
        print(ds, 'n =', len(sub), 'kappa =',
              round(cohen_kappa_score([x[0] for x in sub],
                                      [x[1] for x in sub]), 3))
print('confusion:', Counter(pairs).most_common(10))
