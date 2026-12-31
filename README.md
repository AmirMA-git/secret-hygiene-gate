# secret-hygiene-gate

<p align="left">
  <a href="https://github.com/AmirMA-git/secret-hygiene-gate/actions"><img src="https://img.shields.io/github/actions/workflow/status/AmirMA-git/secret-hygiene-gate/ci.yml?style=flat-square&label=CI" alt="CI" /></a>
  <img src="https://img.shields.io/badge/Python-3.9%2B-161314?style=flat-square&logo=python&logoColor=E0A3AB" alt="Python" />
  <img src="https://img.shields.io/badge/Category-AI_%26_Git_Leak_Prevention-2FA37C?style=flat-square" alt="Leak Prevention" />
  <img src="https://img.shields.io/badge/Output-SARIF_2.1.0-4E8CC9?style=flat-square" alt="SARIF" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-B66D77?style=flat-square" alt="MIT License" /></a>
</p>

Stdlib-only pre-commit and CI secret scanner for local Git repositories, `.env` files, and RAG knowledge bases using vendor token patterns and Shannon entropy checks.

---

## Background

Hardcoded API keys and database credentials slip into source trees and RAG document dumps easily when teams move fast. `secret-hygiene-gate` scans local directories before commit or dataset indexing, masks previews so leaked values are never printed into CI logs, returns exit code `2` on any match, and exports SARIF 2.1.0 reports for GitHub Code Scanning.

## CLI Scanner Preview

<p align="center">
  <img src="docs/cli-preview.svg" alt="Secret Hygiene Gate CLI Output" width="100%" />
</p>

## Quick Start

```bash
git clone https://github.com/AmirMA-git/secret-hygiene-gate.git
cd secret-hygiene-gate

# Scan a local project or RAG corpus directory
python3 secret_gate.py --path ./my-rag-corpus --sarif-out reports/secrets.sarif

# Run unit tests
python3 -m unittest discover -s tests -v
```

## License

MIT License. See [LICENSE](LICENSE). Maintained by [Amir M. Alimadadi](https://am-alimadadi.com).
