# Crucible agent-interface pin

crowprims pins one revision of the 3leaps/crucible agent-interface
vocabulary: four classifier dimensions, the value and profile schemas, the
normative standards, examples, and the reference checkers. Later crowprims
contracts cite this pin instead of restating the vocabulary.

This is vocabulary adoption only. It adds no crate code, no controller, and no
new enum value, field or dimension. It does not change the observation-only
boundary of session discovery, and it is not evidence of any harness
capability.

## Pin

| Field | Value |
| --- | --- |
| Upstream repository | `3leaps/crucible` (public) |
| Release | `v0.2.7` |
| Tag object | `49c78240fae0da6cc0ee5c5c93c7c2584da5de7c` |
| Peeled commit | `0e3434743f4139ba8ec821552f86d8f9c996f207` |
| Vendored kit | [`vendor/crucible-agent-interface-v0.2.7/`](../../vendor/crucible-agent-interface-v0.2.7/) |
| Manifests | `KIT-MANIFEST.sha256` (relative paths, excludes both manifests) and `KIT-MANIFEST.json` |

Kit files are byte-identical copies from the peeled commit. Do not edit them;
a new upstream revision is a new pin directory and a new receipt revision.

| Path | Bytes | sha256 |
| --- | ---: | --- |
| `LICENSE` | 1069 | `f3d55ec121cd512482aa2eda97444944e7ed7db499e3fe505f451339f61ef7f9` |
| `LICENSE-CC0` | 7057 | `b73047db42fe808432a856389e5afea2f109c9880f016e8efdd92b37f3517b53` |
| `NOTICE` | 2649 | `68520c2ef7ad7475bea46a3bef798f09fc426212f42364cf5cd9dce96a74b639` |
| `config/classifiers/dimensions/agent-adapter-confidence.dimension.json` | 3195 | `d73eab5e47f0ec452c965fae71c4b9bb31d367754d5f427f4c4802570d6dbae7` |
| `config/classifiers/dimensions/agent-control-surface.dimension.json` | 2349 | `5d00c39af5be09647c922d828bf9c3b6751bd1a1a399f9b4470b8a7fec7c27c6` |
| `config/classifiers/dimensions/agent-seat-class.dimension.json` | 2141 | `6ddf8eb008111229c8d25a24a390cc3bc4a8c6070e1dd7fbb57a3d6de51bea89` |
| `config/classifiers/dimensions/agent-transport.dimension.json` | 2174 | `7a779411d2f4c8aaa3305a6a6b5528f6c23fce132cb0a2ad6a023627e82b25a9` |
| `docs/standards/agent-interface-classification.md` | 10623 | `fd0544efdf6ffbe53e47a1ff527b56f1fd676cae7e5d319f574914692525cdcd` |
| `docs/standards/agent-interface-profiles.md` | 11426 | `f9ca3c169322610f650ad71d0a03a36173d58e883fcd90b1cdaef90bdf2fe434` |
| `docs/standards/classifiers-framework.md` | 8342 | `95f03ae70a194d8c91a3fbd4434c92ed2de365c61f223d1ce6faf6e382b79fd6` |
| `schemas/classifiers/v0/agent-interface-profile.schema.json` | 6682 | `9365218e014d5dd21d83680c856f063c76fe2e9735314adb1824f2c9eb85a401` |
| `schemas/classifiers/v0/agent-interface.schema.json` | 1347 | `0d3c204d4aadb9380270f8b65c2e828351b60794c122a8511e0f7ee45a42d715` |
| `schemas/classifiers/v0/dimension-definition.schema.json` | 7482 | `da2c8228b1eaeb9f3902a2ee36da4abcb83348e6b2179fdaaad521e8e495df22` |
| `schemas/classifiers/v0/examples/agent-confidence-unknown.json` | 44 | `f6eeffec0552caacafe246338cea1e36c0e91bd0c48e93d2415923e1c8465efb` |
| `schemas/classifiers/v0/examples/agent-interface.json` | 109 | `6a5335efe1868f667bd2f6b1905f9e1ad2d6be21ff3cbdd6e6e54868e615f552` |
| `schemas/classifiers/v0/examples/profiles/README.md` | 1185 | `98c4e6cf5ee456fb65f633388685bfc31eb2181f2a3d3e9c1a3493dce54d84b8` |
| `schemas/classifiers/v0/examples/profiles/bounded-resume.json` | 922 | `a7c6affe45d096e92518e760523f707d85d82bc51e97e92bae1f1368d7f822f2` |
| `schemas/classifiers/v0/examples/profiles/cooperative-observation.json` | 1323 | `cf7f9a142d26bba03fbe75e3d3d7047611869fd17560ce6ad62849a6d4e948c2` |
| `schemas/classifiers/v0/examples/profiles/resident-proxy.json` | 2517 | `6cf853f88a404d9f095ab0cf9fdc1eaeb31b7304ced9197f7235c41a274a0d27` |
| `scripts/test-agent-interface-profile-controls.py` | 8098 | `44b76c7477eab4b68eb2ece3610e64debf5c4a20aa0d4b7ec7f5ce7e682143fe` |
| `scripts/validate-agent-interface-profile.py` | 3286 | `ff850c54c0766ff348d5e1337e6b76a4f98fbbc3710526464e096e596a2de6ac` |

## Vocabulary

Consumers honour exactly these value keys, in dimension file order. The fenced
block is compared to the kit by `tools/check-enums.py`. Labels in the table
below are copied verbatim from the dimension files; meanings are summaries.

```json agent-interface-enums
{
  "agent-adapter-confidence": [
    "unknown",
    "never-qualified",
    "known-broken",
    "drift-or-stale",
    "untested-no-drift",
    "qualified"
  ],
  "agent-control-surface": [
    "unknown",
    "interactive-ui",
    "invocation",
    "session-api",
    "embedded-api"
  ],
  "agent-seat-class": [
    "unknown",
    "live",
    "headless",
    "hosted"
  ],
  "agent-transport": [
    "unknown",
    "stdio",
    "unix-socket",
    "named-pipe",
    "tcp",
    "in-process"
  ]
}
```


| Dimension | Key | Upstream label | Meaning (summary) |
| --- | --- | --- | --- |
| seat class | `unknown` | Unknown | Lifecycle-control relationship not established |
| seat class | `live` | Live seat | Operator-controlled interactive session joined cooperatively; native lifecycle not delegated |
| seat class | `headless` | Headless seat | Native lifecycle managed by the owning host under explicit delegation |
| seat class | `hosted` | Hosted agent | Runtime lifecycle managed by an external agent provider |
| control surface | `unknown` | Unknown | Entrypoint not classified |
| control surface | `interactive-ui` | Interactive UI | Operator interaction surface; does not authorize automation or input injection |
| control surface | `invocation` | Bounded invocation | Non-interactive invocation that takes one unit of work and terminates |
| control surface | `session-api` | Session or run API | Message-based API for session or run operations |
| control surface | `embedded-api` | Embedded API | Library boundary hosting an agent loop in the caller's process |
| transport | `unknown` | Unknown | Carrier not established or outside the vocabulary |
| transport | `stdio` | Standard streams | Process standard input and output |
| transport | `unix-socket` | Unix domain socket | Unix socket; no authentication or ownership claim |
| transport | `named-pipe` | Named pipe | Operating-system named pipe |
| transport | `tcp` | TCP | TCP including loopback; framing and TLS declared separately |
| transport | `in-process` | In process | Library call or event boundary within one process |
| adapter confidence | `unknown` | Unknown | Evidence insufficient for a current assessment |
| adapter confidence | `never-qualified` | Grey: never qualified | No qualification baseline in the declared evidence scope |
| adapter confidence | `known-broken` | Red: known broken | Applicable evidence demonstrates a required failure |
| adapter confidence | `drift-or-stale` | Orange: drift or stale evidence | Baseline exists but drift or stale conditions prevent its use |
| adapter confidence | `untested-no-drift` | Yellow: untested, no detected drift | Unqualified build matching a qualified comparable contract with passing canaries |
| adapter confidence | `qualified` | Green: qualified | Exact adapter, build, operation and scope qualified with current canaries |

## Profile rules

From `docs/standards/agent-interface-profiles.md` and
`docs/standards/agent-interface-classification.md` in the kit:

- Continuity axes (`execution_lifetime`, `context_persistence`, `resume`,
  `reconnect`) are independent fields, with one retained constraint:
  `resume: supported` requires `context_persistence: durable`. Durable storage
  alone does not imply a resume API. (Profiles, *Continuity*.)
- `protocol_stack: null` means the composition is unknown. A non-null stack
  describes the complete relevant composition; a known fragment is never
  presented as a full stack. (Profiles, *Per-hop bindings*.)
- Confidence is categorical. Color labels and display order are presentation
  hints, not ranks. `unknown` is a state, never a threshold, and never
  authorizes an action. (Classification, *Confidence*.)
- A profile is a declaration. It is not a live attachment, observation,
  credential, grant, or execution receipt. (Profiles, introduction and
  *Adoption boundary*.)

## Licenses

The kit carries the upstream `LICENSE` (`MIT`), `LICENSE-CC0` (`CC0-1.0`), and
`NOTICE` files verbatim. Per those files:

| Asset class | Kit paths | License |
| --- | --- | --- |
| Standards documentation | `docs/standards/` | CC0-1.0 (`LICENSE-CC0`) |
| Dimension data | `config/classifiers/dimensions/` | CC0-1.0 (`LICENSE-CC0`) |
| Schemas and examples | `schemas/classifiers/v0/` | CC0-1.0 (`LICENSE-CC0`) |
| Scripts | `scripts/` | MIT (`LICENSE`) |

`tools/check-enums.py` is crowprims tooling under the repository license.

## Intended consumers

Crowprims surfaces expected to cite this pin: the controller contract, session
census observations, and the capability matrix.

## Verification

From the repository root, with goneat on `PATH`:

```bash
export GONEAT_OFFLINE_SCHEMA_VALIDATION=true
cd vendor/crucible-agent-interface-v0.2.7
shasum -a 256 -c KIT-MANIFEST.sha256
for p in schemas/classifiers/v0/examples/profiles/*.json; do
  python3 scripts/validate-agent-interface-profile.py "$p" || exit 1
done
python3 scripts/test-agent-interface-profile-controls.py
cd -
python3 -I tools/check-enums.py vendor/crucible-agent-interface-v0.2.7 docs/contracts/crucible-agent-interface-pin.md
```
