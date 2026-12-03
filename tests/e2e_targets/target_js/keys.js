// API keys for the report server (Day-2 e2e fixture).
// The value below is a PLACEHOLDER, not a credential. An earlier revision
// carried a fabricated format-valid test-mode token (invented characters,
// never an issued Stripe key) so the secret scanner had a true pattern to
// find; GitHub secret scanning flagged it in the public repo, so it was
// replaced with this non-matching placeholder on 2026-12-03.
'use strict';

const STRIPE_TEST_KEY = 'sk_test_EXAMPLE_PLACEHOLDER_NOT_A_REAL_KEY';

module.exports = { STRIPE_TEST_KEY };
