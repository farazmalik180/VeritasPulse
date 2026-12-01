"""Tests for per-sender WindowBufferMemory."""

from veritaspulse.memory import WindowBufferMemory


def test_window_memory_keeps_last_4_turns_per_sender() -> None:
    mem = WindowBufferMemory(window_length=4)
    for i in range(6):
        mem.add_turn("alice", f"user-{i}", f"assistant-{i}")
    mem.add_turn("bob", "bob-user-0", "bob-assistant-0")

    alice_msgs = mem.get_messages("alice")
    bob_msgs = mem.get_messages("bob")

    assert len(alice_msgs) == 8  # 4 turns * 2 messages
    assert alice_msgs[0]["content"] == "user-2"
    assert alice_msgs[-1]["content"] == "assistant-5"
    assert len(bob_msgs) == 2
    assert bob_msgs[0]["content"] == "bob-user-0"


def test_window_memory_zero_length_stores_nothing() -> None:
    mem = WindowBufferMemory(window_length=0)
    mem.add_turn("alice", "hello", "hi")
    assert mem.get_messages("alice") == []
