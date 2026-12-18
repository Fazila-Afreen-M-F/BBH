import sys
inp, scope, insp_out, oth_out = sys.argv[1:5]
def norm(h):
    h = h.strip().lower()
    if '://' in h:
        h = h.split('://', 1)[1]
    return h.split('/', 1)[0].split(':', 1)[0]
ins, outs = [], []
for l in open(scope):
    l = l.strip()
    if l.startswith('IN:'):
        ins.append(norm(l[3:]))
    elif l.startswith('OUT:'):
        outs.append(norm(l[4:]))
def m(h, rules):
    for r in rules:
        if r.startswith('*.'):
            b = r[2:]
            if h == b or h.endswith('.' + b):
                return True
        elif h == r:
            return True
    return False
n_i = n_o = 0
with open(insp_out, 'w') as fi, open(oth_out, 'w') as fo:
    for line in open(inp):
        line = line.rstrip('\n')
        if not line.strip():
            continue
        h = norm(line)
        if m(h, ins) and not m(h, outs):
            fi.write(line + '\n'); n_i += 1
        else:
            fo.write(line + '\n'); n_o += 1
print('insp', n_i, 'other', n_o)
