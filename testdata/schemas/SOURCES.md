# Schema sources

Downloaded 2026-12-05 for test-time validation only (loaded from disk; no
network access during tests).

| File | Source |
|---|---|
| bom-1.6.schema.json | https://raw.githubusercontent.com/CycloneDX/specification/master/schema/bom-1.6.schema.json |
| bom-1.7.schema.json | https://raw.githubusercontent.com/CycloneDX/specification/master/schema/bom-1.7.schema.json |
| spdx.schema.json | https://raw.githubusercontent.com/CycloneDX/specification/master/schema/spdx.schema.json |
| jsf-0.82.schema.json | https://raw.githubusercontent.com/CycloneDX/specification/master/schema/jsf-0.82.schema.json |
| cryptography-defs.schema.json | https://raw.githubusercontent.com/CycloneDX/specification/master/schema/cryptography-defs.schema.json (referenced by bom-1.7) |
| sarif-schema-2.1.0.json | https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json |

The CycloneDX files declare `$id` http://cyclonedx.org/schema/<file>; tests
register each file under that URL so relative `$ref`s resolve locally.
The SARIF schema is draft-04 with `id`
https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json.

CycloneDX specification: Apache-2.0. SARIF schema: OASIS (see the
oasis-tcs/sarif-spec repository license).
