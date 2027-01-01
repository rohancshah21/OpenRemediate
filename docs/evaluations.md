# Evaluations

[Overview](../README.md)

The benchmarks score discovery separately from repair. Discovery requires a relevant claim with a citation covering the expected source line. Repair scoring uses saved proposals and independent validation evidence. The suite includes clean inputs, expected abstentions, setup failures, and cases that exercise cross-file behavior.

## Score saved proposals

Start Docker with Compose support and run these commands from the repository root.

```sh
python -m pip install harbor==0.28.0
python evals/run_benchmark.py --output-dir harbor-results
```

Use a new output directory. The suite saves artifacts and writes `harbor-results/summary.json`. The Docker verifier can score saved proposals with Ollama stopped.

## Score discovery

Start Ollama with the model installed. The discovery runner uses pinned source and saves the model evidence needed to rescore offline.

```sh
python evals/discovery.py run discovery-results --model qwen2.5-coder:7b
python evals/discovery.py score discovery-results
```

Pass `--repairs harbor-results/summary.json` to include the saved repair results, or `--structured-context` to keep function excerpts together. Use `python evals/discovery.py check discovery-results --output checked-results` to run the evidence checker against identical candidates.

Run `python tests/verify_scanner.py` for the scanner and validation bundle smoke test.
