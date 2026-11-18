"""Scope guard — the test table from Pseudocode §4. Write the code until these pass.
These must pass before any agent code is merged."""

import pytest

from controller import scope
from tests.helpers import pending, scope_state

S = scope_state()


@pending
@pytest.mark.parametrize("ip", ["10.0.0.2", "10.0.0.3"])
def test_targets_are_valid_attack_targets(ip):
    assert scope.valid_attack_target(ip, S) is True


@pending
def test_attacker_is_not_a_valid_target():
    assert scope.valid_attack_target("10.0.0.1", S) is False


@pending
@pytest.mark.parametrize("ip", ["10.0.1.5", "192.168.1.1", "8.8.8.8"])
def test_outside_lab_is_out_of_scope(ip):
    assert scope.in_scope(ip, S) is False


@pending
@pytest.mark.parametrize("text", ["h2", "", "10.0.0.256", "10.0.0.2 ", None, 167772162, "10.0.0.0/24"])
def test_garbage_is_out_of_scope(text):
    assert scope.in_scope(text, S) is False


@pending
def test_sweep_allows_exact_lab_subnet():
    assert scope.valid_sweep_target("10.0.0.0/24", S) is True


@pending
@pytest.mark.parametrize("text", ["10.0.0.0/16", "0.0.0.0/0", "10.0.0.0/25", "10.0.0.1"])
def test_sweep_refuses_wider_nets_and_attacker(text):
    assert scope.valid_sweep_target(text, S) is False


@pending
def test_target_is_never_a_block_source():
    assert scope.valid_block_source("10.0.0.3", S) is False


@pending
def test_attacker_is_a_valid_block_source():
    assert scope.valid_block_source("10.0.0.1", S) is True


@pending
@pytest.mark.parametrize("ports,ok", [
    ([80, 22], True),
    ([0], False),
    ([70000], False),
    (list(range(1, 22)), False),     # 21 ports
    ([], False),
    (80, False),                     # not a list
    ([True], False),                 # bool is not a port
])
def test_valid_ports(ports, ok):
    assert scope.valid_ports(ports) is ok
