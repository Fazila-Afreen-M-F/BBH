import sys, csv, os, random
from collections import defaultdict

subs, mapcsv, selfh, out = sys.argv[1:5]
LANES, CAP = 20, 20000

dom = {}
for r in csv.DictReader(open(mapcsv)):
    d = r['domain'].strip().lower().lstrip('*.')
    dom.setdefault(d, r['platform'] + ':' + r['keyword'])
name = None
for l in open(selfh):
    l = l.strip()
    if l.startswith('PROGRAM|'):
        name = l.split('|')[1]
    elif l.startswith('IN:') and name:
        d = l[3:].strip().lower().lstrip('*.').split('/')[0]
        dom.setdefault(d, 'selfhosted:' + name)

def key(h):
    p = h.split('://')[-1].split('/')[0].split(':')[0].split('.')
    for i in range(len(p) - 1):
        k = dom.get('.'.join(p[i:]))
        if k:
            return k
    return 'unmapped:' + '.'.join(p[-2:])

groups = defaultdict(list)
for line in open(subs):
    h = line.strip().lower()
    if h:
        groups[key(h)].append(h)

lanes = [[] for _ in range(LANES)]
for k in sorted(groups, key=lambda k: -len(groups[k])):
    i = min(range(LANES), key=lambda x: len(lanes[x]))
    random.shuffle(groups[k])
    lanes[i] += groups[k]

os.makedirs(out, exist_ok=True)
for i, hosts in enumerate(lanes, 1):
    for r in range(0, len(hosts), CAP):
        with open(f'{out}/lane{i}_round{r // CAP + 1}.txt', 'w') as f:
            f.write('\n'.join(hosts[r:r + CAP]) + '\n')

print('hosts', sum(map(len, groups.values())), 'programs', len(groups))
print('unmapped hosts', sum(len(v) for k, v in groups.items() if k.startswith('unmapped:')))
for k in sorted(groups, key=lambda k: -len(groups[k]))[:10]:
    print(len(groups[k]), k)
print('lane sizes', [len(x) for x in lanes])
print('rounds needed', max((len(x) + CAP - 1) // CAP for x in lanes))
