# Install the Little Canary skill

The canonical skill is [little-canary/SKILL.md](little-canary/SKILL.md).
The existing `.agents/skills/little-canary/SKILL.md` path remains a
byte-identical compatibility mirror for existing links and clients. Both
paths provide the same instructions; they are not separate skill versions.
Repository tests reject any difference between them. Maintainers update
the canonical file, then copy it to the compatibility path in the same change.

GitHub CLI 2.97.0 or later can install this skill for a supported agent without
enabling hidden-directory discovery. From a consumer Git repository:

```sh
gh skill preview hermes-labs-ai/little-canary little-canary@07cf44a9ac28858169c4026b8d835e4106fdf44e
gh skill install hermes-labs-ai/little-canary little-canary --pin 07cf44a9ac28858169c4026b8d835e4106fdf44e --agent codex
```

For Claude Code, replace `--agent codex` with `--agent claude-code`. Review the
preview before installing. The commit pin selects the reviewed skill files;
the skill's runner separately pins the Python package to `little-canary==0.5.1`.
Installing the skill copies instructions and its license. It does not install
the Python runner, start a service, or make a model call.

Keep the commit pin: an unpinned GitHub CLI install selects the latest GitHub
release, whose earlier snapshot does not contain this standard skill path.
The Python release and its existing tags remain unchanged.

Use the skill's offline replay to check the released analyzer. A replay result
does not establish current live-model coverage. See [the skill](little-canary/SKILL.md)
for coverage fields, setup requirements, and limits.
