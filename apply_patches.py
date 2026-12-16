#!/usr/bin/env python3
"""Applies all Weekend Vet -> Recon -> Scanner chain patches. Run from repo root."""
import sys

def patch(path, replacements, label):
    with open(path) as f:
        content = f.read()
    for i, (old, new) in enumerate(replacements):
        if old not in content:
            print(f"FAIL [{label}] replacement #{i} anchor not found in {path}")
            sys.exit(1)
        content = content.replace(old, new, 1)
    with open(path, "w") as f:
        f.write(content)
    print(f"OK   [{label}] {path} patched ({len(replacements)} change(s))")

LAP_FLAG_COMMIT_A = '''            git config --global user.email "bugbountybot@github.com"
            git config --global user.name "BugBountyBot"
            if [ "$new_offset" -eq 1 ]; then
              echo "$(date +'%Y-%U')" > lap_done_{short}.txt
              echo "Full lap completed for {short} this week"
            fi
            git add weekend_offset_{short}.txt weekend_progress_{short}.txt lap_done_{short}.txt 2>/dev/null || git add weekend_offset_{short}.txt weekend_progress_{short}.txt
            git diff --staged --quiet || git commit -m "Advance {short} scan window $(date +'%Y-%m-%d %H:%M')"
            git push origin data || (git pull --rebase origin data && git push origin data) || echo "::warning::offset push failed for {short}"
'''

patch(".github/workflows/weekend-vet.yml", [
    ("concurrency:\n  group: weekend-vet\n  cancel-in-progress: false",
     "concurrency:\n  group: bbh-pipeline\n  cancel-in-progress: false"),
], "weekend-vet")

patch(".github/workflows/weekend-recon.yml", [
    ("""on:
  workflow_dispatch:
  schedule:
    - cron: '30 22 * * 5'   # Friday 22:30 UTC = Saturday 04:00 IST (after Monthly Vet slot)
concurrency:
  group: weekend-recon
  cancel-in-progress: false""",
     """on:
  workflow_dispatch:
  workflow_run:
    workflows: ["Weekend Vet"]
    types: [completed]
concurrency:
  group: bbh-pipeline
  cancel-in-progress: false"""),
    ("""      - name: Checkout domains branch
        uses: actions/checkout@v4
        with:
          ref: data
          fetch-depth: 1
      - name: Checkout status checker from main""",
     """      - name: Checkout domains branch
        uses: actions/checkout@v4
        with:
          ref: data
          fetch-depth: 1

      - name: Reset weekly lap-completion flags
        run: |
          git config --global user.email "bugbountybot@github.com"
          git config --global user.name "BugBountyBot"
          rm -f lap_done_bypass.txt lap_done_custom.txt lap_done_cve.txt lap_done_jssecrets.txt lap_done_nuclei.txt lap_done_takeover.txt lap_done_subzy.txt
          git add -A -- lap_done_bypass.txt lap_done_custom.txt lap_done_cve.txt lap_done_jssecrets.txt lap_done_nuclei.txt lap_done_takeover.txt lap_done_subzy.txt 2>/dev/null || true
          git diff --staged --quiet || git commit -m "Reset weekly scanner lap flags $(date +'%Y-%m-%d')"
          git push origin data || (git pull --rebase origin data && git push origin data) || echo "::warning::lap flag reset push failed"

      - name: Checkout status checker from main"""),
], "weekend-recon")

patch(".github/workflows/bypass-scanner.yml", [
    ("""on:
  workflow_dispatch:
    inputs:
      runner:
        description: 'Where to run'
        type: choice
        options:
          - github
          - self-hosted
        default: github

concurrency:
  group: bypass-scanner-pipeline
  cancel-in-progress: false""",
     """on:
  workflow_dispatch:
    inputs:
      runner:
        description: 'Where to run'
        type: choice
        options:
          - github
          - self-hosted
        default: github
  workflow_run:
    workflows: ["Weekend Recon"]
    types: [completed]

concurrency:
  group: bbh-pipeline
  cancel-in-progress: false"""),
    ("""            echo "$new_offset" > weekend_offset_bypass.txt
            > weekend_progress_bypass.txt
            batches=$(seq 1 "$num_batches" | jq -R . | jq -sc .)
          fi
          echo "has_hosts=true" >> $GITHUB_OUTPUT
          echo "batches=$batches" >> $GITHUB_OUTPUT
          echo "num_batches=$num_batches" >> $GITHUB_OUTPUT
          echo "Bypass: $total hosts this window, $num_batches batches, remaining: $(echo "$batches" | jq 'length')\"""",
     """            echo "$new_offset" > weekend_offset_bypass.txt
            > weekend_progress_bypass.txt
            batches=$(seq 1 "$num_batches" | jq -R . | jq -sc .)
""" + LAP_FLAG_COMMIT_A.format(short="bypass") + """          fi
          echo "has_hosts=true" >> $GITHUB_OUTPUT
          echo "batches=$batches" >> $GITHUB_OUTPUT
          echo "num_batches=$num_batches" >> $GITHUB_OUTPUT
          echo "Bypass: $total hosts this window, $num_batches batches, remaining: $(echo "$batches" | jq 'length')\""""),
], "bypass-scanner")

patch(".github/workflows/custom-scanner.yml", [
    ("""concurrency:
  group: custom-scan-pipeline
  cancel-in-progress: false""",
     """concurrency:
  group: bbh-pipeline
  cancel-in-progress: false"""),
    ("""on:
  workflow_dispatch:
    inputs:
      runner:
        description: 'Where to run'
        type: choice
        options:
          - self-hosted
          - github
        default: self-hosted""",
     """on:
  workflow_dispatch:
    inputs:
      runner:
        description: 'Where to run'
        type: choice
        options:
          - self-hosted
          - github
        default: self-hosted
  workflow_run:
    workflows: ["Bypass Scanner"]
    types: [completed]"""),
    ("""            echo "Chunk complete ($done_count/$NUM_BATCHES) - advancing offset to $NEW_OFFSET"
            echo "$NEW_OFFSET" > weekend_offset_custom.txt
            > weekend_progress_custom.txt
            echo "0" > weekend_stall_count_custom.txt
          else""",
     """            echo "Chunk complete ($done_count/$NUM_BATCHES) - advancing offset to $NEW_OFFSET"
            echo "$NEW_OFFSET" > weekend_offset_custom.txt
            > weekend_progress_custom.txt
            echo "0" > weekend_stall_count_custom.txt
            if [ "$NEW_OFFSET" -eq 1 ]; then echo "$(date +'%Y-%U')" > lap_done_custom.txt; fi
          else"""),
    ("""              echo "$NEW_OFFSET" > weekend_offset_custom.txt
              > weekend_progress_custom.txt
              echo "0" > weekend_stall_count_custom.txt
              echo "$(date +'%Y-%m-%d'): force-advanced past stuck batch(es) $STUCK_BATCHES" >> weekend_stuck_batches_custom.log""",
     """              echo "$NEW_OFFSET" > weekend_offset_custom.txt
              > weekend_progress_custom.txt
              echo "0" > weekend_stall_count_custom.txt
              if [ "$NEW_OFFSET" -eq 1 ]; then echo "$(date +'%Y-%U')" > lap_done_custom.txt; fi
              echo "$(date +'%Y-%m-%d'): force-advanced past stuck batch(es) $STUCK_BATCHES" >> weekend_stuck_batches_custom.log"""),
    ("""          git add weekend_progress_custom.txt weekend_offset_custom.txt weekend_stall_count_custom.txt weekend_stuck_batches_custom.log seen_findings_custom.txt 2>/dev/null || git add weekend_progress_custom.txt weekend_offset_custom.txt weekend_stall_count_custom.txt seen_findings_custom.txt""",
     """          git add weekend_progress_custom.txt weekend_offset_custom.txt weekend_stall_count_custom.txt weekend_stuck_batches_custom.log seen_findings_custom.txt lap_done_custom.txt 2>/dev/null || git add weekend_progress_custom.txt weekend_offset_custom.txt weekend_stall_count_custom.txt seen_findings_custom.txt"""),
], "custom-scanner")

print("Done: vet, recon, bypass, custom")
