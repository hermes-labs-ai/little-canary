# Preview Spec

- Dimensions: `1800` pixels wide at 2x scale
- Format: static terminal-style PNG
- Colors: canary yellow title bar `#ffd447`, terminal panel `#10181b`, page `#fffdf6`
- Font treatment: monospace only
- Command shown: `little-canary demo`
- Output shown: verbatim lines from `assets/preview-source.txt`. `⋯` marks omitted lines, and the long `RESPONSE` line wraps
- Regenerated: 2026-12-14 from `little-canary demo` in the published 0.5.2 package
- `tests/test_readme_first_use.py` fails if the demo stops printing these lines
- Do not use mock UI, gradients, stock art, or synthetic output
