# Contributing

Thanks for helping. One rule above all: **the query must validate.** CI runs Microsoft's Sentinel KQL analyzer on every PR.

## Add a detection

1. Copy an existing file in `detections/<area>/` as a starting point.
2. Generate a new GUID for `id`. Never reuse one.
3. Fill in:
   - `name`: `<Area> - <what it detects>`
   - `description`: what it detects, why it matters, then a `False positives:` paragraph with tuning advice
   - `severity`: `Informational`, `Low`, `Medium` or `High`
   - `tactics`: Sentinel spelling, e.g. `CredentialAccess`, `DefenseEvasion`
   - `relevantTechniques`: ATT&CK IDs, e.g. `T1110.003`
   - `entityMappings`: map columns your query actually outputs
4. Run the checks:
   ```bash
   python tools/lint.py detections --catalog docs/CATALOG.md --json docs/catalog.json
   bash tools/validator/fetch-schemas.sh
   dotnet run --project tools/validator -c Release -- detections .schemas/azure-sentinel/.script/tests/KqlvalidationsTests
   ```
5. Commit the regenerated `docs/` files with your rule.

## Style

- Filter early (`where` before `summarize`), and name thresholds with `let` so they're easy to tune.
- Project only the columns an analyst needs, and keep the entity columns in the output.
- If a field isn't a promoted column (e.g. many `SecurityEvent` fields), extract it from `EventData` and say so in a comment.
- Test against at least 7 days of data before submitting, and mention the result in the PR.
