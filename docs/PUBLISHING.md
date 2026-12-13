# Publishing to GitHub and LinkedIn

## GitHub repository setup

Recommended repository name: `sentinel-ai`.

Suggested description:

> Local-first Linux network behavior monitoring with reviewed-baseline anomaly detection. Python, SQLite and scikit-learn. Public alpha research prototype.

Suggested topics:

`cybersecurity`, `linux`, `kali-linux`, `network-monitoring`, `intrusion-detection`, `anomaly-detection`, `machine-learning`, `python`, `blue-team`, `defensive-security`

Create an empty public repository on GitHub. Do not pre-create a README, license or `.gitignore`, because this project already contains them.

From the extracted project directory:

```bash
git init
git add .
git status --short
# Inspect the staged file list. It must not contain databases, model files,
# logs, exported telemetry, .venv, or personal screenshots.
git commit -m "Release SENTINEL AI 0.3.1 alpha"
git branch -M main
git remote add origin https://github.com/YOUR_GITHUB_USERNAME/sentinel-ai.git
git push -u origin main
```

Replace `YOUR_GITHUB_USERNAME` with your GitHub username. Never paste a GitHub token into a source file or command saved in shell history. Use Git Credential Manager, GitHub CLI, or SSH authentication.

After pushing, create a GitHub release:

- Tag: `v0.3.1`
- Title: `SENTINEL AI 0.3.1 — Public Alpha`
- Notes: copy `GITHUB_RELEASE_NOTES.md`
- Attach the source ZIP only if desired; GitHub automatically creates source archives for tags.

## Before making the repository public

1. Review `git status` and `git diff --cached`.
2. Search for usernames, home paths, local IPs, tokens, keys and secrets.
3. Confirm `.gitignore` excludes SQLite databases, model artifacts, exports, logs and virtual environments.
4. Do not upload your personal `~/.local/share/sentinel-ai/` directory.
5. Run the test suite and inspect the GitHub Actions result.
6. State clearly that 0.3.1 is an alpha prototype and that host runtime monitoring is planned, not implemented.

## LinkedIn publishing

Use the draft in `LINKEDIN_POST.md`. Include the GitHub link only after the repository is public. Avoid screenshots from your real monitoring database; use a synthetic demonstration or redact all IPs, usernames, process paths and timestamps that may identify your activity.
