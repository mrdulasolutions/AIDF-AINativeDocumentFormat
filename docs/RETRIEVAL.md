# Local retrieval

The default Python search uses BM25, synonym and typo matching and deterministic hashed features. The viewer and TypeScript SDK also support local lexical search. The optional Python semantic mode runs [all-MiniLM-L6-v2](https://huggingface.co/sentence-transformers/all-MiniLM-L6-v2) on the CPU. It scores every eligible excerpt independently of word overlap. A query such as “Where can I do laundry?” can match “Washers and dryers are available beside the second floor ice machine.”

## Setup

Install the optional dependencies in a virtual environment. Provision the two files from the [pinned Apache-2.0 snapshot](https://huggingface.co/sentence-transformers/all-MiniLM-L6-v2/tree/1110a243fdf4706b3f48f1d95db1a4f5529b4d41/onnx) once. Use an existing snapshot by pointing `MODEL` at the directory containing `tokenizer.json` and `onnx/model.onnx`.

```bash
python -m pip install '.[semantic]'
MODEL="$HOME/.cache/aidf/minilm-1110a24"
mkdir -p "$MODEL/onnx"
BASE=https://huggingface.co/sentence-transformers/all-MiniLM-L6-v2/resolve/1110a243fdf4706b3f48f1d95db1a4f5529b4d41
curl -fL "$BASE/tokenizer.json" -o "$MODEL/tokenizer.json"
curl -fL "$BASE/onnx/model.onnx" -o "$MODEL/onnx/model.onnx"
python -m aidf.cli query examples/atlas_report_2026.aidf.pdf "operating margin" --semantic-model "$MODEL"
```

AIDF checks both file sizes and SHA-256 digests before loading the bytes. Inference requires no network or credentials. A missing dependency, wrong revision or changed model produces an error. Omit `--semantic-model` to choose the default method explicitly.

For MCP, add `--semantic-model "$MODEL"` when starting `aidf mcp`. This changes ranking for `aidf_query` while retaining the server's document and policy checks. Each CLI or MCP query loads the local model and re-encodes the document. Measure latency and memory for the expected document sizes before enabling this mode.

## Query behavior

For repeated queries, create `SemanticIndex(document.index, model_dir=model_dir)` from `aidf.semantic_search`, then call `search(query, top_k=5, min_cosine=0.35)` on it. Rebuild the in-memory index after any document change. Signing and the embedded JSON format remain unchanged. Verify the input first and check permissions in the calling application. This is a local owner API. The model path must be selected by the operator.

- The input consists of the existing index excerpts, up to 1,000 characters for newly authored search text. The model truncates at 256 word pieces. The backend rejects over 2,048 chunks or inputs exceeding 4,096 characters per text.
- MiniLM uses attention-mask mean pooling and normalized 384-dimensional embeddings. Ranking uses cosine similarity alone. The threshold is a heuristic. Scores do not indicate a probability of correctness.
- Semantic mode excludes quarantined and unknown trust zones. A match still requires review. For layout-aware imports, prefer the 1-based `source_page` and PDF `source_bbox` over the generated data view's 0-based `page` and `bbox`.

## Reproduce the benchmark

From the repository root, run the following with the provisioned model.

```bash
python -m benchmarks.retrieval --semantic-model "$MODEL"
AIDF_TEST_SEMANTIC_MODEL="$MODEL" python -m unittest discover -s tests -p test_semantic_search.py -v
```

The [synthetic fixture](../benchmarks/retrieval.json) has 18 short hotel passages, 24 labeled questions with one correct passage each, and six unrelated questions. The benchmark reports recall at ranks 1 and 3, mean reciprocal rank through 3, missed top results and unrelated-query rejection. Without the model flag the benchmark runs only the default method.

| Method | Exact top 1 | Paraphrase top 1 | Paraphrase top 3 | Unrelated queries rejected |
|---|---:|---:|---:|---:|
| Default | 12/12 | 1/12 | 1/12 | 6/6 |
| MiniLM | 12/12 | 9/12 | 10/12 | 6/6 |

Measured locally on Apple silicon with Python 3.12, ONNX Runtime 1.32.0, tokenizers 0.23.3 and NumPy 2.6.0. The fixture hash begins `3f5f9e623215`. MiniLM missed the shuttle, breakfast and checkout questions at rank 1. This small English fixture is a regression test. Evaluate your own paraphrases, ambiguous clauses, numerical identifiers and unanswerable queries on held-out documents before selecting a threshold.
