# Changelog

All notable changes to camelguard. Format follows Keep a Changelog;
versions follow semver over the public API in `camelguard/__init__.py`.

## [Unreleased]

### Fixed
- `tools_from_mcp` now raises `McpError` naming the offending descriptor
  when `client.list_tools()` returns a non-dict descriptor or a dict
  without a `name` key, instead of silently dropping it from the policy
  surface. Ordinary descriptors, duplicate-name rejection, and
  padded/empty/non-string name rejection are unchanged. Closes #71.
- `tools_from_mcp` now rejects non-mapping `classes` and
  `confidentiality` arguments (while keeping `None` as "no config")
  and non-iterable, mapping, or `bytes`/`bytearray` `classes` values
  with `McpError` naming the offending argument, tool, or value.
  Ordinary list/tuple/set `classes` values, `confidentiality`
  mappings, and keys for unexposed tools remain unchanged. Closes #68.

## [0.10.29] - 2026-12-31

### Fixed
- `tools_from_mcp` now rejects a bare-string `classes` value, empty,
  whitespace-padded, or non-string class entries, and empty,
  whitespace-padded, or non-string keys in `classes` and
  `confidentiality` with `McpError` naming the offending tool, value,
  or key, instead of silently splitting the string into
  single-character classes or silently ignoring the mis-keyed entry
  and leaving the restrictive default in place. Ordinary `classes`
  and `confidentiality` mappings behave exactly as before, and keys
  naming tools the server does not expose remain allowed. Closes #66.

## [0.10.28] - 2026-12-30

### Fixed
- `tools_from_mcp` now rejects duplicate tool names and empty,
  whitespace-only, whitespace-padded, or non-string tool names from the
  MCP server with `McpError` naming the offending value. Descriptors
  without a `name` key continue to be skipped, and distinct ordinary
  names keep building the same `Tool` dict with `classes` and
  `confidentiality` applied. Closes #63.

## [0.10.27] - 2026-12-29

### Fixed
- Plan validation now rejects step and binding names and extract
  schema field names containing `{` or `}` (a `bind` named `a{b`, an
  `extract` step named `e{x`, a schema field named `x{y`) with exit 2
  naming the offending name in both text and `--json` modes, because
  `{name}` placeholders allow no braces inside the name, so such a
  binding could never be referenced from a template. Ordinary names,
  `step.field` references, and templates using them remain valid.
  Closes #60.

## [0.10.26] - 2026-12-28

### Fixed
- Plan validation now rejects step and binding names containing `.`
  (a `bind` named `a.b`, an `extract` step named `e.x`) with exit 2
  naming the offending name in both text and `--json` modes, because
  they are indistinguishable from `<step>.<field>` bindings. Ordinary
  names and `step.field` references remain valid. Closes #58.

## [0.10.25] - 2026-12-27

### Fixed
- Plan validation now rejects extract schema field names containing `.`
  with exit 2 naming the step and field in both text and `--json`
  modes, because `<step>.<field>` bindings would otherwise be
  ambiguous. Ordinary field names, internal spaces, and `step.field`
  references remain valid. Closes #56.

## [0.10.24] - 2026-12-26

### Fixed
- Plan validation now rejects interpolate templates containing stray or
  unbalanced `{` or `}` braces outside well-formed `{name}` placeholders
  (such as `hi {q`, `hi q}`, `hi {{q}}`, or `hi {q}}`) with exit 2
  naming the step and brace error in both text and `--json` modes.
  Well-formed placeholders (including repeated ones), plain templates,
  empty/padded placeholder errors from #52, and undeclared placeholder
  errors are unchanged. Closes #54.

## [0.10.23] - 2026-12-25

### Fixed
- Plan validation rejects empty, whitespace-only, or
  whitespace-padded interpolate template placeholders (`{}`,
  `{ }`, `{ q }`) with exit 2 naming the step and placeholder in
  both text and `--json` modes. A padded placeholder was reported
  as `template placeholders not in inputs`, which reads like a
  missing input rather than a whitespace typo, and an empty
  placeholder validated clean and rendered literally. An unpadded
  undeclared placeholder keeps its existing error, and names with
  internal spaces are unchanged. Closes #52.

## [0.10.22] - 2026-12-23

### Fixed
- Plan validation rejects whitespace-only or whitespace-padded
  branch predicates and call tool names with exit 2 naming the
  value and the whitespace problem in both text and `--json`
  modes, instead of reporting `unknown predicate` or `unknown
  tool`. Unpadded unknown predicates and tools keep their
  existing errors, and valid predicates and tools are unaffected.
  Closes #49.
- Plan validation rejects empty, whitespace-only, or
  whitespace-padded reference names (call argument `ref`s, extract
  `source`, interpolate and ask `inputs`) with exit 2 naming the
  reference and the whitespace problem, e.g. `call r.recipient
  reference ' q ' must not have surrounding whitespace`. These were
  reported as `unbound name:  q ` (or `unbound name: ` for an empty
  ask input), which reads like a missing binding rather than a
  typo. Unpadded references that are not bound still report
  `unbound name`, references with internal spaces are unchanged, and
  `--json` failure output stays one structured object on stdout.
  Closes #32.

## [0.10.21] - 2026-12-21

### Fixed
- `validate-plan` now leaves an empty `ask` prompt to
  `validate_plan` (matching `interpolate` templates and
  whitespace-only prompts), so empty `ask` prompts are rejected
  with exit 2 naming the step and prompt in both text and
  structured JSON modes. Normal prompts and spaces around real
  text stay valid. Closes #47.

## [0.10.20] - 2026-12-19

### Fixed
- Plan validation rejects an interpolate step whose template is
  empty or whitespace-only, naming the step and template before
  execution: the step bound a blank string and carried no data
  from any input. Plain templates, placeholders, and spaces around
  real text or a placeholder stay valid. Text and structured JSON
  failures both exit 2. Closes #46.

## [0.10.19] - 2026-12-18

### Fixed
- Plan validation rejects an interpolate or ask step whose declared
  `inputs` contain a duplicate name, naming the step and duplicated
  input(s) before execution. Distinct inputs and a single input used
  more than once as a template placeholder stay valid. Text and
  structured JSON failures both exit 2. Closes #44.

## [0.10.18] - 2026-12-17

### Fixed
- Plan validation rejects an interpolate step whose declared
  `inputs` include a name that never appears as a `{placeholder}`
  in the template, naming the step and the unused input(s) before
  execution: the unused input's data was silently dropped while
  its tags still joined the output. Every declared input used at
  least once (repeats fine) and a plain template with no inputs
  stay valid. Text and structured JSON failures both exit 2.
  Closes #43.

## [0.10.17] - 2026-12-17

### Fixed
- Plan validation rejects a `matches_regex` branch with an empty
  `arg`, naming the branch and predicate before execution: an empty
  regex matches every value, so the branch always fires and can
  never discriminate. Non-empty patterns, including ones that can
  match empty text such as `a*`, stay valid, and the existing
  invalid-regex rejection is unchanged. Text and structured JSON
  failures both exit 2. Closes #42.

## [0.10.16] - 2026-12-17

### Fixed
- Plan validation rejects a `count_gt` branch with a negative `arg`,
  naming the branch, predicate, and offending value before execution:
  `len(data) > -1` is true for every value, so the branch could never
  discriminate. `arg: 0` and positive ints stay valid, and the
  existing bool/non-int rejection is unchanged. Text and structured
  JSON failures both exit 2. Closes #41.

## [0.10.15] - 2026-12-17

### Fixed
- Plan validation rejects an `is_empty` branch with a non-null `arg`,
  naming the branch and predicate before execution. Missing and null
  arguments remain valid, and the other predicates keep their existing
  argument rules. Text and structured JSON failures both exit 2. Closes #39.

## [0.10.14] - 2026-12-17

### Fixed
- Plan validation rejects an empty plan (`[]` or `{"steps": []}`)
  and a branch whose `then` and `else` arms are both empty, with
  exit 2 naming the branch and predicate, so a planner bug that
  can do nothing no longer passes the pre-execution gate silently.
  A branch with exactly one empty arm stays valid (one-sided
  conditional), and `--json` failure output stays one structured
  object on stdout. Closes #38.
- 3 more tests (141 total): both rejections in `validate_plan`,
  CLI exit 2 + one-empty-arm control, and the structured `--json`
  failure.

## [0.10.13] - 2026-12-17

### Fixed
- Plan validation rejects an `ask` step whose `prompt` is empty
  after stripping whitespace (e.g. `"   "` or `"\t\n"`) with exit 2
  naming the ask step and prompt, so a human approver is never shown
  a blank approval prompt. Normal prompts, including spaces around
  real text, stay valid, and `--json` failure output stays one
  structured object on stdout. Closes #36.
- 3 more tests (138 total): whitespace-only ask prompts in
  `validate_plan`, CLI exit 2 + controls, and the structured
  `--json` failure.

## [0.10.12] - 2026-12-17

### Fixed
- Plan validation rejects rebinding a name that is already bound in
  the visible scope (across `bind`, `call`, `extract` and its
  `<step>.<field>` bindings, `interpolate`, and `ask` steps,
  including inside branch arms) with exit 2 naming the duplicate,
  before any tool call. Both arms of a branch may still bind the
  same *new* name (not bound outside the branch), and `--json`
  failure output stays one structured object on stdout. Closes #34.
- 3 more tests (135 total): duplicate bindings across step types
  and branch scopes, CLI exit 2 + both-arms control, and the
  structured `--json` failure.

## [0.10.11] - 2026-12-17

### Fixed
- Plan validation rejects empty, whitespace-only, or
  whitespace-padded call argument names (e.g. `""` or
  `" recipient "`) with exit 2 naming the argument. Argument names
  are matched exactly by the tool handler, so a padded name was
  passed through as-is and either ignored or failed at execution
  time, after validation said the plan was fine. Normal argument
  names, including internal spaces, are unchanged, and `--json`
  failure output stays one structured object on stdout. Closes #31.
- 2 more tests (132 total): empty/whitespace/padded argument names
  with an internal-space control, and the structured `--json`
  failure.

## [0.10.10] - 2026-12-17

### Fixed
- Plan validation rejects empty, whitespace-only, or
  whitespace-padded extract schema field names (e.g. `""` or
  `" sender "`) with exit 2 naming the field. Field names become
  `<step>.<field>` bindings, so a padded field only bound under the
  padded name and the natural reference failed as an unbound name,
  which reads like a missing field rather than a typo. Normal field
  names, including internal spaces, are unchanged, and `--json`
  failure output stays one structured object on stdout. Closes #30.
- 2 more tests (130 total): empty/whitespace/padded schema field
  names with an internal-space control, and the structured `--json`
  failure.

## [0.10.9] - 2026-12-17

### Fixed
- Plan validation rejects whitespace-only or whitespace-padded
  binding names (e.g. `" "` or `" q "`) on bind, call, extract,
  interpolate and ask steps, and on a branch reference, with exit 2
  naming the offending name. Matching is exact, so a padded name
  only worked if every reference repeated the padding; one unpadded
  reference failed as an unbound name, which reads like a missing
  binding rather than a typo. Normal names, including internal
  spaces, are unchanged, and `--json` failure output stays one
  structured object on stdout. Closes #29.
- 2 more tests (128 total): whitespace binding names across every
  name-carrying step type with an internal-space control, and the
  structured `--json` failure.

## [0.10.8] - 2026-12-17

### Fixed
- `validate-plan` rejects whitespace-only or whitespace-padded tool
  names (e.g. `" "` or `" read_inbox "`) in every accepted tools
  shape, with exit 2 naming the offending name. Matching is exact,
  so a padded name could never match a plan step and only failed
  later as a confusing unknown-tool error. Normal names, including
  internal spaces, are unchanged, and `--json` failure output stays
  one structured object on stdout. Closes #28.
- 2 more tests (126 total): whitespace names across all tools
  shapes with a valid control, and the structured `--json` failure.

## [0.10.7] - 2026-12-17

### Fixed
- `check-policy` rejects a rule whose `tool_class` or `arg` list
  contains a duplicate entry, with exit 2 naming the rule and the
  duplicated value. Matching is exact, so a repeat adds nothing; it
  usually means a copy-paste edit where the second entry was meant
  to be something else, and the rule silently covers less than the
  author thinks. `--json` failure output stays one structured
  object on stdout; distinct entries, single-string forms and the
  same value in two different rules load unchanged. Closes #26.
- 2 more tests (124 total): duplicates for both fields (dict and
  TOML) with valid controls, and the structured `--json` failure.

## [0.10.6] - 2026-12-16

### Fixed
- `load_policy_dict` / `load_policy_toml` (and `check-policy` for file
  and stdin) now reject whitespace-only or padded rule `id` values
  (e.g. `" "` or `" x "`) with `PolicyConfigError` naming the rule
  index/id and exit 2. Normal ids (including internal spaces, hyphens,
  and underscores) load unchanged, and duplicate-id and
  default-collision checks are unchanged. Closes #24.
- 2 more tests (122 total): whitespace-only and padded rule ids in
  dict and TOML forms with valid controls, plus `check-policy` file
  and stdin failure paths.

## [0.10.5] - 2026-12-16

### Fixed
- `check-policy` rejects a `tool_class` or `arg` entry with
  surrounding whitespace, such as `" send "`, with exit 2 naming the
  rule and field. Matching is exact set intersection, so a padded
  entry can never match and the rule is silently dead. Entries are
  rejected, never trimmed, so the author's intent is not guessed.
  `--json` failure output stays one structured object on stdout;
  unpadded entries load unchanged, in JSON and TOML alike.
  Closes #22.
- 2 more tests (120 total): padded entries for both fields in
  bare-string and list forms (dict and TOML) with a valid control,
  and the structured `--json` failure.

## [0.10.4] - 2026-12-16

### Fixed
- `check-policy` (and `load_policy_dict` / `load_policy_toml`) now
  rejects whitespace-only `tool_class` and `arg` entries (bare string
  or list forms, e.g. `" "` or `["send", " "]`) with exit 2 naming
  the rule and field, without rewriting valid entries. `--json`
  failure output stays one structured object on stdout; valid string
  and non-empty list forms load unchanged. Closes #20.
- 2 more tests (118 total): whitespace-only entries for both fields
  (dict, TOML, list, and bare-string forms) with a valid control, and
  structured `--json` / text CLI failures.

## [0.10.3] - 2026-12-16

### Fixed
- `check-policy` rejects a `tool_class` or `arg` that is an empty
  list or contains an empty string, with exit 2 naming the rule
  and field. An empty list loads as "any tool"/"any arg" and an
  empty-string entry can never match, so both are config mistakes
  rather than rules: a `block` rule with `"tool_class": [""]`
  previously validated as a dead rule, and `"tool_class": []`
  silently matched every dispatch. `--json` failure output stays
  one structured object on stdout; valid string and non-empty
  list forms (and omitting the field) load unchanged, in JSON and
  TOML alike. Closes #17.
- 2 more tests: empty list and empty-string entries
  for both fields (dict, TOML, and string forms) with valid
  controls, and the structured `--json` failure.
### Added
- `demo --approve` (CLI and `python -m camelguard.demo`) exposes the
  approval path the demo already supported internally: the ask step
  is approved, so the poisoned run's send goes through and the trace
  shows `USER   approved`. Default output is unchanged (`--json`
  reports `poisoned_sent: true` for the approved run). Closes #13.
- 2 more tests (116 total): approved text output and the structured
  `--json` payload.

## [0.10.2] - 2026-12-16

### Fixed
- `check-policy` rejects duplicate JSON object keys in a policy
  config (top level or nested, file or stdin with `--format json`)
  with exit 2 naming the duplicated key, instead of silently
  keeping the last value -- a repeated `rule` key previously
  dropped a block rule and still validated. `--json` failure
  output stays one structured object on stdout; valid JSON and
  TOML policies (TOML already rejects duplicates natively) load
  unchanged. Closes #16.
- 4 more tests (112 total): duplicate keys at the top level, in a
  nested rule object, in `--json` failure output, and via stdin.

## [0.10.1] - 2026-12-16

### Fixed
- `validate-plan` rejects duplicate JSON object keys in the plan
  and tools inputs (for example the same tool twice in the
  name -> schema map, or a repeated field in a plan step) with
  exit 2 naming the duplicated key, instead of silently keeping
  the last value; `--json` failure output stays one structured
  object on stdout. Valid files in every accepted shape, stdin
  forms, and unreadable-input exit 1 are unchanged.
- 4 more tests (108 total): duplicate keys in the tools map
  (text and `--json` failure), in a plan step, and via stdin.

## [0.10.0] - 2026-12-16

### Fixed
- `validate-plan` rejects duplicate tool names in a tools list
  (plain names, MCP-style `{"name": ...}` objects, or a mix, with
  or without the `{"tools": [...]}` wrapper) with exit 2 instead
  of silently deduping them; which schema/handler would win was
  ambiguous. Same principle as duplicate policy rule ids. The
  name -> schema map form is unchanged (JSON object keys cannot
  repeat), as are `--json` failure output and all other exit
  codes.
- 2 more tests (104 total): duplicate rejection across all list
  shapes and the structured `--json` failure.

## [0.9.0] - 2026-12-16

### Added
- `demo --json` prints one structured object (`simulated`, per-scenario
  `status`/`sends`/`sent`/`trace`, `poisoned_sent`, `poisoned_sends`)
  so scripts can verify the poisoned run sent nothing without scraping
  the text transcript; default output unchanged. Also available as
  `python -m camelguard.demo --json`. Contributed in #12
  (Brilliancoder), closing #10.
- 1 more test (102 total): structured payload, per-scenario simulated
  labels, and default output stays plain text.

## [0.8.0] - 2026-12-16

### Added
- CLI `--json` failure output: with `--json`, an invalid plan or
  tool set (`validate-plan`) or an invalid/weakening policy
  (`check-policy`) prints one `{"valid": false, "error": "..."}`
  object on stdout instead of plain text on stderr, so a CI step
  piping input in can parse why validation failed. Exit codes
  unchanged (2 invalid, 1 unreadable input, which stays stderr
  text); without `--json` output is unchanged.
- 8 more tests (101 total) covering both subcommands' JSON
  failure output, the unchanged text path, and unreadable input
  under `--json`.

## [0.7.0] - 2026-12-16

### Added
- CLI stdin input: `-` reads stdin for the plan (or `--tools`) in
  `validate-plan` and for the config in `check-policy`, so planner
  output pipes straight into validation with no temp file.
  `check-policy -` takes `--format toml|json` (default json, since
  stdin has no extension; the flag also overrides a file's
  extension). Plan and tools both from stdin is rejected (exit 2);
  a stdin read failure is exit 1; all other exit codes unchanged.
- 9 more tests (93 total) covering both subcommands via stdin,
  including invalid-plan and weakening-policy stdin cases.

## [0.6.0] - 2026-12-16

### Added
- `examples/` directory with runnable CLI inputs: `plan.json`
  (exercises every step type: bind/call/extract/branch/interpolate/
  ask, so it doubles as plan-format documentation), `tools.json`
  (MCP-style tool list), and a policy config as both `policy.toml`
  and `policy.json` (same rules; JSON form covers Python 3.10,
  where TOML needs 3.11+). Both
  `validate-plan examples/plan.json --tools examples/tools.json`
  and `check-policy examples/policy.toml` exit 0 out of the box.
- 3 more tests (84 total) running the CLI against the shipped
  examples so they cannot drift from the parsers.

## [0.5.0] - 2026-12-16

### Added
- `validate-plan <plan.json> --tools <tools.json>` CLI subcommand:
  parses and validates a plan JSON file against a tool set with zero
  tool calls (the plan is never executed), prints step count
  (branch arms included) and tools called, `--json` for
  machine-readable output. Tools file may be a list of names,
  MCP-style `{"name": ...}` objects, `{"tools": [...]}`, or a
  name -> schema map. Exit codes match `check-policy`: 0 valid,
  1 unreadable input file, 2 invalid plan/tools or bad usage.
- 9 more tests (81 total): valid/invalid plan fixtures, tools-file
  shapes, missing-file and subcommand exit codes.

## [0.4.0] - 2026-12-15

### Added
- CLI entry point (`python -m camelguard`, plus a `camelguard`
  console script): `demo` runs the labelled simulated poisoned-inbox
  demo; `check-policy <path>` validates a TOML/JSON policy config,
  prints the effective rules (defaults + config, `--json` for
  machine-readable output), and rejects config `allow` rules that
  overlap a default block/ask rule as weakening attempts
  (`find_weakening_allow_rules` in `camelguard.policy`). Exit codes:
  0 valid, 1 unreadable file, 2 invalid/weakening policy or bad usage.
- 13 more tests (72 total): check-policy valid/invalid/weakening/
  missing-file/TOML cases and the demo subcommand.

## [0.3.0] - 2026-12-15

### Added
- OpenAI-compatible planner/extractor model adapter
  (`camelguard.model`, exported as `OpenAICompatibleAdapter` /
  `ModelError`): stdlib only, strict-JSON responses, no tools
  offered to either call, planner prompt contains only request +
  tool schemas, extractor prompt only schema + untrusted text,
  transport injectable for tests. Garbage plan output raises before
  any tool call; extractor failure blocks the run with zero
  downstream calls (interpreter now converts extractor exceptions
  to a blocked result instead of crashing).
- 8 more tests (59 total) with a fake transport.

## [0.2.0] - 2026-12-15

### Added
- `_meta.ifc` label interop (`camelguard.ifc`): parse direct,
  per-node, and `com.github.ifc/labels` MCP result labels, join them
  most-restrictive-wins, and emit camelguard tags in the same shape
  on tool-call requests.
- Restriction-only enforcement in the interpreter: a server label can
  raise a result's confidentiality (FIDES `user_identity` becomes
  local `secret`) but can never mark tool output trusted or downgrade
  confidentiality below the locally configured class; unknown label
  values fail closed. Handlers may return `LabelledResult`.
- MCP transport returns `LabelledResult` for labelled results and
  accepts `ifc_label=` to emit request labels.
- 13 more tests (51 total), including a server-labelled secret
  blocked from an external send across the process boundary with
  zero sends, and a server "trusted" claim ignored.

## [0.1.0] - 2026-12-15

### Added
- Core interpreter: plan validation (unknown tools, unbound names,
  branch-arm scoping, schema types, regex/count predicate args,
  template placeholder declaration) before any tool call.
- Capability tags with join semantics; `ask_user` upgrades trust only.
- Default policy rules: no-untrusted-recipient (ask),
  no-secret-exfiltration (block), no-untrusted-exec (block),
  internal-to-external (ask); undeclared tools default to
  `external_sink` + `write`.
- Quarantined extract with schema validation; undeclared fields dropped.
- Poisoned-inbox demo with labelled simulated model
  (`python -m camelguard.demo`).
- 27 deterministic unit tests covering the above, each policy rule
  paired with a safe control.
- MCP stdio transport adapter (`camelguard.mcp`): newline-delimited
  JSON-RPC, tool classification by the user, undeclared tools keep
  the most-restrictive default.
- JSON planner interface (`camelguard.planner`): strict step/arg
  shapes, round-trip serialization, validation before execution;
  planner callable receives only request + tool schemas.
- Declarative policy config (`camelguard.policy`): TOML/dict rules
  extend the defaults; most restrictive wins, `allow` cannot weaken
  a default. Interpreter accepts an optional `policy=`.
- 11 more tests (38 total), including poisoned MCP inbox blocked
  with zero sends across the process boundary.
