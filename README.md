# 🎯 FuzzLing

> A **grammar-aware fuzzer** — generate structured inputs, mutate them, detect
> crashes and timeouts, then minimise the crashing case.

Blind random fuzzing wastes most of its time on inputs a parser rejects
instantly. FuzzLing generates *valid* inputs from a small grammar first, so it
reaches deep, interesting states — then mutates them to find crashes.

## Why it's "bizarre"

- **Structure-aware generation** — a JSON grammar drives input synthesis, not
  raw bytes.
- Crash **detection + dedup + delta-debugging minimisation** in one tool.
- Ships with its own crashable demo target and grammar, so it's instantly demoable.

## Quick start

```bash
# Build the demo target (a tiny checked-arithmetic evaluator that panics)
cargo build --example demo_target

# Generate valid inputs
cargo run --release -- generate --grammar demo/grammar.json --count 5

# Fuzz it — it will find the div-by-zero and overflow panics
cargo run --release -- run \
  --target target/debug/examples/demo_target \
  --grammar demo/grammar.json \
  --iterations 5000

# Minimise a crash
cargo run --release -- minimize \
  --target target/debug/examples/demo_target \
  --input crashes/crash-0001.txt
```

Example grammar:

```json
{
  "<start>": ["<expr>"],
  "<expr>": ["<num> <op> <num>", "(<expr>)"],
  "<num>": ["0", "1", "2147483647", "99999999999999999999"],
  "<op>": ["+", "-", "*", "/"]
}
```

## How it works

1. **Generate** — expand `<start>` randomly (depth-limited) to build valid inputs.
2. **Mutate** — bit-flip / insert / delete / boundary-overwrite on a seed.
3. **Run** — feed the input to the target on stdin; classify the result as ok,
   crash (non-zero exit / signal) or hang (timeout).
4. **Minimise** — delta-debug the crashing input down to a minimal reproducer.

## Extending

- Coverage feedback is deliberately pluggable: wrap `run_target` with a coverage
  observer (e.g. `-C instrument-coverage` + `llvm-profdata`) and use it to guide
  corpus energy. FuzzLing keeps the grammar/mutation/execution core unopinionated.

## Security & legal

Educational tooling for finding bugs in software you own or are authorised to
test. Fuzzing can crash or hang target processes — run it in an isolated environment.

## License

[MIT](LICENSE)
