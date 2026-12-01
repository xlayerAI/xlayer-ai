# Reproducible Evaluation

The evaluation package registers explicitly authorized labs with named reset hooks. Each case resets
its lab before execution and again in a `finally` block, so failed runs do not contaminate later
measurements.

Reports aggregate precision, recall, independent reproduction rate, and action/time limit
compliance alongside request and artifact usage. Executors are injected behind a typed async
interface, allowing the same cases to compare Coordinator, model, browser, and worker versions.
