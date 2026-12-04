# Test fixtures

Nothing here was captured from a running API, and no file holds a golden-test user key.

- `parity-vectors.json`: a byte-identical copy of `typescript/tests/fixtures/parity-vectors.json`
  (defaults, user agent, gzip, JWT, limits, response shapes, dates, party keys, list paging and
  wire cases shared by every SDK). The pipeline does not compare this copy; keep it in step by
  copying the TypeScript file over it.
- `safe-filename-vectors.json`: a byte-identical copy of
  `typescript/tests/fixtures/safe-filename-vectors.json`. The `check_shared_fixtures` pipeline job
  compares this copy with the TypeScript one.

The RSA fixtures that used to live here (fixed RSA key and signature vectors, and one capsa built
offline through each sending SDK) belonged to the previous cryptographic suite and were removed
with it. The CAPSARA-PQ1 vectors are not kept here yet.
