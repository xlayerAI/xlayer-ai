# XLayer Steerable Browser

The Steerable Browser is an AI-native Chromium runtime controlled through direct Chrome DevTools
Protocol (CDP). It is designed as an instrumented application runtime, not a screenshot-only
automation layer.

## Why it exists

Modern application state is distributed across DOM changes, API calls, cookies, storage,
service workers, authentication redirects, tenant selection, client-side routing, and background
network activity. Isolated HTTP requests cannot reconstruct the whole state machine.

## Target capabilities

- isolated browser contexts per identity and task;
- direct CDP lifecycle, network, runtime, DOM, storage, console, and tracing domains;
- authenticated multi-step browser and API workflow capture;
- route, parameter, schema, identity, tenant, and privilege mapping;
- request interception and controlled replay inside the authorized origin set;
- before-and-after DOM, storage, cookie, network, and application-state diffs;
- screenshots, traces, request bodies, and response artifacts with content hashes;
- deterministic replay packages for independent validation;
- parallel contexts without shared cookies, storage, cache, or credentials.

## Control boundary

Every navigation, redirect, DNS result, request, discovered origin, and replay target must be
re-authorized. Browser telemetry is evidence, not proof by itself. A candidate issue must still
pass independent replay and the Finding proof gate.

The current package implements typed context, capture, observation, state-delta, and replay-trace
contracts. The custom Chromium/CDP runtime remains a production integration target.
