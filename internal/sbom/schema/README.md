# Pinned SBOM schemas

These unmodified official schemas are embedded for offline validation. Generation
and verification never fetch schema references from the network.
Git preserves their original bytes, including the SPDX schema's upstream CRLF line endings.

- CycloneDX specification **1.7.2**, commit `349314a9d7671d7d2ca5b711a725f49a73979da6`,
  [schema directory](https://github.com/CycloneDX/specification/tree/349314a9d7671d7d2ca5b711a725f49a73979da6/schema).
  The release SBOM `specVersion` remains **1.7**; `bom-1.6.schema.json` (retrieved 2026-12-25 from the
  same commit) is embedded solely for optional standalone `microfat sbom --format cyclonedx-1.6-json` compatibility export.
- SPDX **3.0.1** [official JSON schema](https://spdx.org/schema/3.0.1/spdx-json-schema.json)
  and [JSON-LD context](https://spdx.org/rdf/3.0.1/spdx-context.jsonld), retrieved 2026-09-21.
  SPDX **2.3.1** (`spdx-2.3.schema.json`) from tag `v2.3.1` (commit `6f2cb47d13db19b12c23885573b22ef32ec1ada5`),
  [official JSON schema](https://raw.githubusercontent.com/spdx/spdx-spec/6f2cb47d13db19b12c23885573b22ef32ec1ada5/schemas/spdx-schema.json),
  retrieved 2026-12-25, embedded solely for optional standalone `microfat sbom --format spdx-2.3-json` compatibility export.

SHA-256 pins:

```
18f57f7482593bad9f21b4feed09084640cbeff419d62ad5090c5ceccca5b37d  bom-1.6.schema.json
73308edec3ab2d38bfffd993e96a042b594314143b6971a6e9ed98bbb6bd76ce  bom-1.7.schema.json
027b059a729a06d591bac79a584ef04f83fc32d91a826fdba6ad3c98a10e5b44  cryptography-defs.schema.json
8bae002c25e723db7ee1f26afde680ae1a2b1a8f6b4b4b0fd65dc3becb090aae  jsf-0.82.schema.json
4b345e2329f209f34e960ae2a8e7cb46a166907e6a45e94978565925dc47b359  spdx.schema.json
4126dc29f15e92feec92e9622f4939131ad58b125d6f578aa93e980a6e6f3212  spdx-2.3.schema.json
582c64e809d5b3ef9bd0c4de13a32391b47b0284a3e8d199569fb96f649234b1  spdx-3.0.1.schema.json
c72b0928f094c83e5c127784edb1ebca2af74a104fcacc007c332b23cbc788bd  spdx-3.0.1.context.jsonld
```

SPDX's schema uses ECMAScript negative lookahead. The validator uses Go's
linear-time RE2 engine for ASCII-RE2-equivalent patterns and falls back to the
pinned `regexp2` engine (in ECMAScript mode, without `MatchTimeout` since
documents are pre-bounded by `MaxDocumentBytes`), rather than rewriting the
schema for Go's narrower regexp syntax. Schema acceptance is followed by
separate reference, containment and independent archive/build-info inventory
checks.
