# Design Anywhere, Seal with AIDF

AIDF does **not** lock you into one editor. Build your PDF visually with whichever tool fits best, then wrap it with AIDF's 9 smart layers (quantum-safe signatures, blockchain edit history, offline search, safety warnings, AI rules, math checks, C2PA, and PDF/A-4f metadata).

## Recommended Paths

Every tool works **two ways**: drop the file into **Open / Convert** in the viewer, **or** let your AI create and send it straight in via MCP (`aidf_create_document` / `aidf_convert_file`) or the CLI (`aidf create` / `aidf convert`).

| Tool | Best For | Drop Into App | Send / Create Straight From Your AI |
|---|---|---|---|
| **Typst** *(Recommended for AI)* | Modern reports, resumes, specs, papers, pitch sheets | Drop `.typ` or compiled `.pdf` into **Open / Convert** | Ask your AI to write `.typ`, compile with Typst, and call `aidf_convert_file` (or `aidf convert`) |
| **AIDF Blueprint JSON** *(Built-in)* | Zero-setup web AI (ChatGPT, Claude, Gemini) | **+ New → Build with my AI** → paste JSON | MCP agent calls `aidf_create_document` directly with `theme` & `blocks` |
| **Canva / Figma** | Visual decks, flyers, posters, brand docs | Export PDF → **Open / Convert** (*Keep original design*) | Hand the exported PDF path to your AI to wrap via `aidf_convert_file` / `aidf convert` |
| **Google Docs / Word / Notion** | Everyday letters, memos, team docs | Save/Print as PDF → **Open / Convert** | Ask your AI to draft and send it straight in via `aidf_create_document` or convert the PDF |
| **LaTeX / HTML + CSS / Markdown** | Technical specs, print books, automated reports | Drop `.md`, `.html`, or compiled PDF into **Open / Convert** | Let your AI generate & pipe it straight through MCP or `aidf convert` |
| **Any App with “Save as PDF”** | Receipts, contracts, forms, custom tools | Export/Print as PDF → **Open / Convert** | Tell your AI to run `aidf convert file.pdf` or `aidf_convert_file` |

## Quick Typst Setup

```bash
# macOS (Homebrew)
brew install typst

# Compile a Typst document and seal it with AIDF (keeps exact Typst design!)
typst compile report.typ report.pdf
python3 -m aidf.cli convert report.pdf -o report.aidf.pdf

# Or pass the .typ file directly (auto-compiles if Typst is installed, otherwise parses source cleanly!)
python3 -m aidf.cli convert report.typ -o report.aidf.pdf
```
