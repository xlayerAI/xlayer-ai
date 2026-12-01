# Execution Gateway

The gateway is the fail-closed boundary before work can reach an Attack Machine. It verifies, in
order:

1. signature, activation, and expiry of the capability token;
2. exact mission, task, capability, and scope-policy binding;
3. target authorization through the deterministic Scope Engine;
4. active task lease and execution-owner identity;
5. optimistic graph revision supplied by the command; and
6. atomic reservation of every requested budget.

Any failed invariant returns a denial without reserving resources. Passing the gateway authorizes
dispatch; it does not itself execute the request.
