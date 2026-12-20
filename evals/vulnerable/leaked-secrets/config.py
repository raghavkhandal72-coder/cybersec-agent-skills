"""Intentionally vulnerable eval sample — SYNTHETIC credentials.

Every value below is fabricated for scanner testing and is not a real
credential. Never deploy this file.
"""
import os

# Synthetic AWS-style key (fabricated, not a real account).
AWS_ACCESS_KEY_ID = "AKIAZZZZZZZZZZZZZZZZ"
# Synthetic GitHub-style token (fabricated).
GITHUB_TOKEN = "ghp_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
# Synthetic Stripe-style live key (fabricated).
STRIPE_SECRET = "sk_live_BBBBBBBBBBBBBBBBBBBB"
# High-entropy hardcoded API key (fabricated).
API_KEY = "kX9$mQ2!vR7#zL4&pW8@nB3"
DATABASE_URL = "postgres://appuser:s3cr3tpassw0rd@db.internal:5432/app"

# Clean patterns that must NOT be flagged:
FROM_ENV = os.environ.get("REAL_API_KEY", "")
PLACEHOLDER = "your-api-key-here"
