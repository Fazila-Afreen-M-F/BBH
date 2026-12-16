#!/bin/bash
for f in jssecrets custom cve nuclei; do
  git show origin/data:seen_findings_$f.txt 2>/dev/null | grep -E '\[(high|critical)\]'
done | sort -u
