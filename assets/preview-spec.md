# Recorded preview

The README uses the [0.5.2 screenshot](https://raw.githubusercontent.com/hermes-labs-ai/little-canary/e59fe0e64b8e8caf304422bbc476d3fbc88de576/assets/preview.png)
with SHA-256 `9cba760a2205012c28bbfcc5f550b3bd0202a058d80f2fed48b90ad24cc4a17f`.
The unversioned `assets/preview.png` file is a legacy mock referenced by old
package descriptions. Do not use it as evidence or in new documentation.

- Dimensions: `1800` pixels wide at 2x scale
- Format: static terminal-style PNG
- Colors: canary yellow title bar `#ffd447`, terminal panel `#10181b`, page `#fffdf6`
- Font treatment: monospace only
- Command shown: `little-canary demo`
- Output shown: verbatim lines from `assets/preview-source.txt`. `⋯` marks omitted lines, and the long `RESPONSE` line wraps
- Regenerated: 2026-12-14 from `little-canary demo` in the published 0.5.2 package
- `tests/test_readme_first_use.py` fails if the demo stops printing these lines
- Do not use mock UI, gradients, stock art, or synthetic output
