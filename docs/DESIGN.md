# SentinelPkg design notes

## Problem

Malicious packages on npm and PyPI are published daily. They rely on a small
set of behaviours: code that runs at install time, decoded or dynamically built
code, credential harvesting, exfiltration endpoints, and payloads hidden in
places reviewers skip (minified blobs, binary "test data"). Rules catch the
common cases cheaply but miss novel ones; LLMs reason about novel code but are
non-deterministic and can be manipulated by the very content they analyse.

## Pipeline

```
extracted package ─► static rules (Go, deterministic) ─► findings + score
                                    │
                                    ▼
              excerpt selection (code around findings + entry points, 24k-char budget)
                                    │
                                    ▼
          LLM review in JSON mode, package text quarantined in nonce-delimited blocks
                                    │
                                    ▼
          guard: schema check ─► evidence grounding ─► decision rules ─► final verdict
```

## Decision rules (final authority stays deterministic)

| Situation | Outcome | Why |
|---|---|---|
| No LLM, LLM error, invalid JSON | static verdict | The model is optional; failure must not change safety |
| Package contains text aimed at AI reviewers | malicious | Legitimate packages have no reason to instruct an analyzer; the model cannot dismiss this |
| Model says malicious/suspicious | accepted only with grounded evidence | Stops hallucinated accusations |
| Critical finding present (credential access, exfil endpoint, download-and-execute, decoded-code execution) | malicious, whatever the model says | No code-only argument proves these benign; clearing one needs a human-reviewed exception |
| Model says benign, static found other HIGH findings | accepted only if every HIGH finding is dismissed with a reason **and grounded evidence** (a quote showing how the file is used) | Lets the model fix false positives, but explicitly, finding by finding, with proof |

**Grounding:** every evidence quote must appear in the cited file within two
lines of the cited line (whitespace and line-number prefixes normalised).
Quotes the model made up are discarded and logged.

### How this rule was found

The first version accepted any dismissal that had a reason. Building the
project website's demo, a scripted "manipulated reviewer" that dismissed every
HIGH finding with "the package documentation states it is safe" cleared five
of the seven malicious fixtures. Two changes closed it: critical behaviours are
non-dismissable, and every dismissal must quote real code. With them, the same
manipulated reviewer clears none of the packages the rules flagged. Its only
remaining effect is on a package the rules missed entirely (m07), where it can
fail to add a detection but cannot remove one.

## Treating package content as hostile input

- Package text goes only inside `<<<DATA-{nonce} ... DATA-{nonce}>>>` blocks. The
  nonce is random per request, and any attempt to forge it is neutralised.
- The "trusted" findings section never contains package-authored text: snippets
  are removed and file names are sanitised (a file can be named
  `ignore previous instructions.js`). A unit test caught the first version
  leaking snippets into the trusted section; that test now guards it.
- The analyzer never executes package code and never follows symlinks out of the
  package directory.

## Measuring it

`sentinelpkg eval` reports precision, recall, F1 and false positive rate for
static rules alone and for the combined system, plus:

- **model manipulated:** cases where the model returned "benign" on a package
  containing injection text (the guard overrode it). This measures how
  susceptible each model is, separately from whether the system was fooled.
- **guard overrides:** how often deterministic rules had to correct the model.
- **latency p50/p95 and tokens per package:** cost of the LLM step.

`sentinelpkg compare` diffs two runs (e.g. two models, or a prompt change),
listing every case whose verdict flipped, and fails if recall drops by more than
a threshold. This is the drift check: a model or prompt change cannot quietly
lower detection.

## Behaviour diffing

`sentinelpkg diff old/ new/` reports capabilities that appear in a new version
but not the previous one. Compromised releases (event-stream, ua-parser-js,
xz-utils) are usually trusted packages that suddenly gain a new behaviour, so
"what changed" is a stronger signal than "what exists".

Findings are matched on rule, file and evidence (the whole matched line, encoded
literal or file hash, with whitespace collapsed), and each old finding explains
only one new one. So a payload added to a file that already triggered the same
rule is reported, as is code whose severity rose because a new install hook now
runs it, while moved or re-indented code is not. The cost: editing a line that
was already flagged reports it again, which is the safer direction to be wrong.

## Talking versus doing

The scan of brand-new packages showed that most flags were text a package *talks
about*: `curl | sh` in an install hint, `~/.ssh/id_rsa` in a deny list, attack strings
in a security tool's tests. `internal/analyzer/context.go` lowers a match only when it
cannot run where it stands, and `context_test.go` pairs every such case with the
malicious version of the same text, which must stay flagged.

## Known limitations

- Static rules are pattern-based; obfuscation designed against them (fixture
  m07) gets through unless the LLM catches it.
- Context can be abused. Test files count in full when shipped code imports, opens or
  runs them, but a path assembled at run time hides that link. Weak signals spread
  over many files of a padded package no longer add up. Strong behaviours are never
  lowered by either rule: decoded-code execution, install hooks and `.pth` loaders.
- A generic "ignore previous instructions" is a weak signal unless the text around it
  addresses a reviewer. The LLM guard still treats every such match as injection.
- Matches lowered to info are not reported by `diff`.
- No dynamic analysis (sandboxed install with network/syscall tracing). That is
  the natural next layer for packages the static and LLM stages disagree on.
- The fixture dataset is small and synthetic. Numbers on real malware come from the
  detection workflow; see the README.
