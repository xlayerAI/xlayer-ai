from xlayer_offensive_ai.domain import EventKind, Observation, ScopePolicy, Target
from xlayer_offensive_ai.orchestrator import Coordinator, ScopeDeniedError


class RecordingWorker:
    name = "recording-worker"

    def __init__(self) -> None:
        self.called = False

    async def execute(self, target: Target) -> Observation:
        self.called = True
        return Observation(
            worker=self.name,
            target=target.url,
            summary="safe observation",
            evidence={"ok": True},
            request_count=1,
        )


def local_policy(max_requests: int = 2) -> ScopePolicy:
    return ScopePolicy(
        name="local-test",
        allowed_hosts=("127.0.0.1",),
        allowed_ports=(8000,),
        allowed_schemes=("http",),
        allow_private_networks=True,
        max_requests=max_requests,
    )


async def test_coordinator_records_event_lifecycle() -> None:
    worker = RecordingWorker()
    coordinator = Coordinator(local_policy(), workers=(worker,))

    observations = await coordinator.run(Target("http://127.0.0.1:8000"))

    assert worker.called
    assert len(observations) == 1
    assert [event.kind for event in coordinator.event_bus.history] == [
        EventKind.TASK_CREATED,
        EventKind.SCOPE_AUTHORIZED,
        EventKind.WORKER_STARTED,
        EventKind.OBSERVATION_RECORDED,
        EventKind.TASK_COMPLETED,
    ]


async def test_coordinator_never_dispatches_out_of_scope_worker() -> None:
    worker = RecordingWorker()
    coordinator = Coordinator(local_policy(), workers=(worker,))

    try:
        await coordinator.run(Target("http://example.com:8000"))
    except ScopeDeniedError:
        pass
    else:
        raise AssertionError("expected scope denial")

    assert not worker.called
    assert coordinator.event_bus.history[-1].kind == EventKind.SCOPE_DENIED
