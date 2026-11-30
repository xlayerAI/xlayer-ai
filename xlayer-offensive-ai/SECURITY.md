# Security Policy

## Project scope

This repository is experimental and is not a production security service. Use it only in labs or on systems covered by explicit authorization.

## Reporting a vulnerability

Do not publish secrets, private target data, or a working exploit in a public issue. Contact the repository owner privately with:

- affected component and commit;
- impact and preconditions;
- minimal reproduction using a local or synthetic target;
- recommended mitigation, if known.

## Secrets and data

- Never commit API keys, credentials, cookies, tokens, private reports, or customer data.
- Use synthetic identifiers in fixtures.
- Treat model prompts, tool output, webpages, and retrieved documents as untrusted input.
- Remove sensitive artifacts according to the engagement retention policy.

## Safety invariants

Changes must not bypass scope validation, request budgets, worker isolation, audit events, or evidence requirements. Any intentional relaxation must be explicit, test-covered, and confined to a local lab policy.
