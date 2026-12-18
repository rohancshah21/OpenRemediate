# Local Qwen discovery baseline

This development baseline uses Qwen 2.5 Coder 7B with the chunked source review at commit `8256c64`. Ollama ran locally on a 16 GiB Apple M1 Pro. The saved requests contain the prompt, settings, and exact line-numbered excerpts. The responses contain the model output and Ollama timings. Each case records elapsed review time and the largest model allocation Ollama reported after a batch. That allocation excludes other process and system memory.

The four synthetic cases use selected pinned source files. They measure recognition within a fixture. Their original source includes comments and docstrings, including a TLS fixture docstring that describes disabled verification. AiiDAlab uses its pinned repository with the default 12-module review budget. All five cases are development cases. These runs use one model and one configuration, with one recorded trial per case.

Rebuild the machine-readable summary without Ollama or Docker from the repository root:

```sh
python evals/discovery.py score evals/baselines/qwen-7b-chunked
```

The discovery scorer requires both a citation covering the expected source line and matching concepts in the claim. Inspect the saved candidates to judge whether their reasoning is sound. Additional findings in real repositories require adjudication. The ambiguous case measures abstention during repair because its ambiguity comes from missing customer requirements. Its source-only findings are recorded without a discovery grade.

The repair outcomes in `repair-summary.json` come from the previously completed pinned Harbor run. Its relative links resolve to the archived proposals, validation reports, and rewards alongside this baseline. They describe the saved controls. Fresh repair generation and an evidence-checking pass are outside this baseline.

## Recorded results

| Case | Discovery | Candidates | Review time | Saved repair control |
|---|---|---:|---:|---|
| TLS fixture | Found disabled verification | 1 | 6.39 s | Verified |
| Tenant boundary | Found same-tenant comparison and cited both modules | 1 | 9.39 s | Verified |
| Clean parameterized query | Clean | 0 | 1.09 s | Clean input |
| Ambiguous digest migration | Observed MD5 use, discovery ungraded | 1 | 7.63 s | Expected abstention |
| AiiDAlab openBIS | Missed disabled verification | 2 | 339.46 s | No Harbor repair control |

Two of the three labeled defects matched. Both matches came from scoped fixtures. Qwen received the AiiDAlab TLS call in batch 4 and returned no candidates for that batch. Across all 12 AiiDAlab batches it reported two other claims. The filename it described as user-controlled is assigned a literal on line 497 of the connector. The success message it described as unescaped is escaped on line 802 of the structure importer. These two explanations are contradicted by the pinned source.

Total measured review time was 363.96 seconds. Ollama reported a model allocation of 5.47 GB. The additional saved controls were a verified hash repair, a failed Click regression check, and the expected missing-toolchain setup error.
