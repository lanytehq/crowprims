#!/usr/bin/env python3
"""Compare the receipt's fenced enum projection to the kit dimension files, exactly."""
import json,re,sys,glob,pathlib
kit=pathlib.Path(sys.argv[1]); receipt=pathlib.Path(sys.argv[2]).read_text()
m=re.search(r"```json agent-interface-enums\n(.*?)\n```",receipt,re.S)
if not m: sys.exit("no fenced agent-interface-enums block")
claimed=json.loads(m.group(1)); actual={}
for f in sorted(glob.glob(str(kit/'config/classifiers/dimensions/agent-*.dimension.json'))):
    d=json.load(open(f)); actual[d['key']]=[v['key'] for v in d['categorical']['values']]
bad=[k for k in set(claimed)|set(actual) if claimed.get(k)!=actual.get(k)]
if bad: sys.exit(f"enum mismatch in dimensions: {sorted(bad)}")
print("[ok] enum projection equals kit for", sorted(actual))
