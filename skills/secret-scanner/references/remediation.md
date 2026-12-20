# Secret remediation checklist

1. **Rotate/revoke** the credential at the provider before anything else.
2. **Check usage logs** at the provider for abuse between commit and rotation.
3. **Purge git history** (`git filter-repo --replace-text` or BFG), force-push,
   expire cached views, ask collaborators to re-clone.
4. **Move to a secret manager**: GitHub Actions secrets for CI, cloud
   KMS/Secrets Manager / Vault for runtime, `.env` (gitignored) locally.
5. **Prevent**: CI gate (`--fail-on-findings`), pre-commit hook, GitHub
   secret scanning + push protection, least-privilege scoped tokens with
   short expiry so the next leak hurts less.
