import sys

import pytest

from pentest.execution.cancellation import CancellationToken, Deadline
from pentest.execution.state import ExecutionState, InvalidTransition, StateMachine


def test_state_machine_happy_path():
    sm = StateMachine()
    assert sm.state == ExecutionState.QUEUED
    sm.transition(ExecutionState.VALIDATING)
    sm.transition(ExecutionState.PLANNING)
    sm.transition(ExecutionState.RUNNING)
    sm.transition(ExecutionState.COLLECTING)
    sm.transition(ExecutionState.NORMALIZING)
    sm.transition(ExecutionState.COMPLETED)
    assert sm.state == ExecutionState.COMPLETED


def test_state_machine_rejects_invalid_transition():
    sm = StateMachine()
    with pytest.raises(InvalidTransition):
        sm.transition(ExecutionState.RUNNING)  # skipping validating/planning


def test_force_terminal_state():
    sm = StateMachine()
    sm.force(ExecutionState.BLOCKED)
    assert sm.state == ExecutionState.BLOCKED
    with pytest.raises(InvalidTransition):
        sm.transition(ExecutionState.RUNNING)  # terminal is frozen


def test_force_rejects_non_terminal():
    sm = StateMachine()
    with pytest.raises(ValueError):
        sm.force(ExecutionState.RUNNING)


def test_cancellation_token():
    token = CancellationToken()
    assert not token.cancelled
    token.cancel()
    assert token.cancelled
    from pentest.contracts.errors import CancelledError

    with pytest.raises(CancelledError):
        token.check()


def test_deadline():
    deadline = Deadline(0.05)
    assert not deadline.expired
    import time

    time.sleep(0.1)
    assert deadline.expired
    assert deadline.remaining() == 0.0
