# secret-hygiene-gate

<p align="left">
  <a href="https://github.com/AmirMA-git/secret-hygiene-gate/actions"><img src="https://img.shields.io/github/actions/workflow/status/AmirMA-git/secret-hygiene-gate/ci.yml?style=flat-square&label=CI" alt="CI" /></a>
  <img src="https://img.shields.io/badge/Python-3.9%2B-161314?style=flat-square&logo=python&logoColor=E0A3AB" alt="Python" />
  <img src="https://img.shields.io/badge/Category-AI_%26_Git_Leak_Prevention-2FA37C?style=flat-square" alt="Leak Prevention" />
  <img src="https://img.shields.io/badge/Output-SARIF_2.1.0-4E8CC9?style=flat-square" alt="SARIF" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-B66D77?style=flat-square" alt="MIT License" /></a>
</p>

**Zero-dependency pre-commit and CI secret-leak prevention scanner protecting local Git repositories, `.env` configs, and RAG knowledge bases from accidental credential exposure using vendor rules + Shannon entropy scoring.**

---

## Overview & Motivation

Accidental credential leaks into source repositories or enterprise RAG vector corpora are among the fastest paths to production compromise. `secret-hygiene-gate` scans your own local directories before commits or dataset indexing, redacting previews in output so secrets are never echoed into CI logs, and exports **SARIF 2.1.0** for GitHub Code Scanning.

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

Released under the [MIT License](LICENSE). Maintained by [Amir M. Alimadadi](https://am-alimadadi.com).
