# GitHub deployment

1. Create an empty GitHub repository named `SINOSHOP-OPEN/oceanverify-engine`.
   This is a new implementation-layer repository; do not reuse or overwrite the
   existing `SINOSHOP-OPEN/oceanverify` policy/site repository.
2. Extract this package locally.
3. Review the standard owner, governance contacts, licensing and project scopes.
4. Run:
   ```bash
   python -m venv .venv
   source .venv/bin/activate
   pip install -e ".[dev]"
   pytest -q
   python -m oceanverify.cli validate examples/demo/verification.json --evidence-root examples/demo
   ```
5. Commit and push:
   ```bash
   git init
   git add .
   git commit -m "Executable verification framework reference implementation"
   git branch -M main
   git remote add origin https://github.com/SINOSHOP-OPEN/oceanverify-engine.git
   git push -u origin main
   ```
6. Enable branch protection: require pull requests, require the verification workflow,
   restrict force-pushes and deletion, and require review for changes under `standards/`.
7. Configure release signing and reviewer identity outside this starter package.

Do not replace an existing production repository without first reviewing its current
branch, history, license, secrets, and user changes. This package is a deployable
starter/scaffold, not an automatic migration of an existing OceanVerify repository.
