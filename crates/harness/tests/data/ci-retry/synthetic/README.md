# Synthetic CI-retry fixtures

These fixtures are hand-written inputs for conditions not present in the frozen
GitHub responses. Captured responses live beside this directory and retain their
original bytes and `CAPTURED_AT` label.

- `empty-page.json`: an empty, well-formed workflow-run page.
- `page-workflow-runs-null.json`: rejects a missing run list.
- `run-empty.json`: rejects a run document with no required bindings.
- `twelve-eligible.json`: proves the sweep cap keeps only ten newest entries.
- `future-updated.json`: proves the five-minute future-clock allowance is bounded.
- `ten-newer-no-op.json`: proves ten newer eligible rows crowd out an older run.
