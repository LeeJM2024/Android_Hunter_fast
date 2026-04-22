# libloom-adapter

A lightweight Java adapter jar for the Python safe-pruning LibHunter pipeline.

## Responsibilities

- Offline TPL profile/index build
- APK profile build
- Online family retrieval + candidate package/class generation
- Provide evidence and upper-bound tightening hints to Python layer

## Build

```bash
cd libloom_adapter
./scripts/build.sh
```

Output jar:

- `dist/libloom-adapter.jar`

## CLI

Build TPL index:

```bash
java -jar dist/libloom-adapter.jar build-tpl-index \
  --input <tpl_dir> \
  --output <index_dir>
```

Build APK profile:

```bash
java -jar dist/libloom-adapter.jar build-apk-profile \
  --input <apk_path> \
  --output <apk_profile.json>
```

Query:

```bash
java -jar dist/libloom-adapter.jar query \
  --apk-profile <apk_profile.json> \
  --tpl-index <index_dir> \
  --output <query_result.json>
```

## Files generated

`build-tpl-index` writes:

- `tpl_index.bin` (adapter runtime index)
- `tpl_index.meta.json` (schema/version/config hash summary)

`build-apk-profile` writes:

- `<output>.json` (profile metadata)
- `<output>.json.bin` (adapter runtime profile)

## Notes

- Adapter only performs retrieval/candidate generation.
- Final TPL/version decision remains in Python safe-pruning LibHunter.
