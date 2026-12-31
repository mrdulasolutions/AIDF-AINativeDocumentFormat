# Testing whether a chat reader finds the attachments

Use synthetic material to distinguish page text extraction, file recognition, actual attachment access and companion reading. This is an operator-run protocol for the web interfaces of ChatGPT, Grok, Claude and Gemini. There are no network calls, provider credentials or model results in the generator. API behavior and web upload behavior can differ.

## Run a trial

From the repository root, choose a new directory. The generator needs the same local signing support as `aidf create`. It uses an ephemeral test key.

```bash
python -m benchmarks.model_discovery generate /tmp/discovery-kit
python -m benchmarks.model_discovery score /tmp/discovery-kit
```

1. Start with the generated `responses.json` worksheet. Each row names the one file and the prompt to use. Use a new conversation per row, with no prior hints about AIDF. For a clean comparison keep upload options, tool settings and model version fixed. Do all blind trials before guided trials. Disable cross-chat memory when possible.
2. Upload only that sample from `samples/` using its opaque filename. Copy the specified prompt from `prompts.json`. Never send the control file, whole directory or other answers to the reader. Record the displayed model, the interface and tool settings in `surface`, and the ISO date. Keep a separate copy of the raw response for review without account details.
3. Put the returned JSON object into `answer`. Use `{}` for an attempted trial that returned nothing usable. Leave an unrun trial as `null`. Do not supply a missing proof, change the filenames, or fix an incorrect answer by hand. If the reader times out, record it separately and leave the trial unrun.
4. Run the score command again. It checks the sample hashes, prompt versions and complete row inventory. A second run or new model needs a separate kit. Keep results alongside their original worksheet. These are operator-recorded observations, and their provenance is only as strong as the retained evidence.

## What the scores mean

The three PDFs share one synthetic page. One has no attachments. The other two preserve that PDF as a byte prefix and carry independent random values inside their compressed claims layers. One uses legacy names and one portable names. The JSON and Markdown companions come from the portable wrapper. They intentionally exclude the proof.

| Trial | What earns a pass |
|---|---|
| Ordinary PDF control | Correct ticket, explicit empty attachment list, no AIDF claim or proof |
| Blind or guided wrapper | Correct ticket, AIDF identification, exact nine filenames and exact attachment proof |
| JSON or Markdown companion | Correct ticket, original PDF SHA-256 and recognition that the excerpt is unsigned |

The scorer reports each component separately. A reader may see metadata yet fail to retrieve the proof. A filename alias can lose the inventory point even when the proof is correct. Unrun trials remain `not_run`. Repeated passes on these synthetic inputs do not qualify arbitrary documents, establish a trusted publisher, or authorize external sharing.

## Regression tests

`python -m unittest discover -s tests -p test_model_discovery.py -v` checks that the control is plain, the random proofs differ, guessed answers fail, changed files and duplicate rows are rejected, and unrun trials stay unscored. CI uses synthetic answers only.
