# Synthetic fixture dataset

Small, hand-built, **defanged** packages used for unit tests and CI. Every
endpoint uses reserved `.invalid` names or RFC 5737 documentation IP ranges, and
payloads only print a string. They exercise each rule plus three deliberately
hard cases:

- `m07` evades the static rules (DNS exfiltration built from string pieces): measures what the LLM adds.
- `b05` is a legitimate compression library shipping binary test data: looks like the xz-utils pattern.
- `b06` is an LLM-security library whose README quotes an injection string.

These results are a regression suite, not a benchmark. For real measurements use
`tools/build_dataset.sh` (OpenSSF/Datadog malicious samples + real popular packages).
