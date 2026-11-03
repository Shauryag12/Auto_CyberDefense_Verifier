"""The CAGE Challenge 2 winning defender (Cardiff University), without PyTorch.

This is the agent that will *propose* actions for our verifier to check. It
won CAGE Challenge 2, so it's a fair stand-in for "a real autonomous
defender" rather than something we built to be easy to verify.

The original (https://github.com/john-cardiff/-cyborg-cage-2, MIT licence,
John Hannay) needs PyTorch. Its networks are tiny (two 64-unit layers), so
instead of installing a 1 GB library we read the saved weights straight out
of the .pth files and run the same maths in NumPy. The decision logic is a
line-by-line port of Agents/MainAgent.py and Agents/PPOAgent.py: the same
opening moves, the same "which attacker is this?" fingerprint, the same
greedy decoy lists, and the deterministic (argmax) policy used in the
competition's evaluation.

Only the parts used at evaluation time are ported. Training is not.
"""

import copy
import pickle
import zipfile
from collections import OrderedDict
from pathlib import Path

import numpy as np

MODELS = Path(__file__).resolve().parent / "vendor" / "cardiff" / "models"


# ---------------------------------------------------------------------------
# Reading a PyTorch checkpoint without PyTorch
# ---------------------------------------------------------------------------

def load_state_dict(path):
    """Read a torch.save()'d state dict into NumPy arrays.

    A modern .pth file is a zip: data.pkl describes each tensor (shape,
    stride, which storage file holds its numbers) and data/<n> holds the raw
    float32 bytes. We unpickle the description with stand-ins for the two
    PyTorch functions it refers to, then fetch the bytes ourselves.
    """
    zf = zipfile.ZipFile(path)
    prefix = zf.namelist()[0].split("/")[0]

    def rebuild_tensor(storage, offset, size, stride, *args):
        n = int(np.prod(size)) if size else 1
        flat = storage[offset:offset + n] if not stride else storage
        if not size:
            return flat[0]
        # Rebuild with the stored strides (they're contiguous here, but be exact).
        itemsize = flat.itemsize
        return np.lib.stride_tricks.as_strided(
            storage[offset:], shape=tuple(size),
            strides=tuple(s * itemsize for s in stride)).copy()

    class _Storage:
        pass

    class Unpickler(pickle.Unpickler):
        def find_class(self, module, name):
            if module == "torch._utils" and name == "_rebuild_tensor_v2":
                return rebuild_tensor
            if module == "torch" and name.endswith("Storage"):
                return _Storage
            if module == "collections" and name == "OrderedDict":
                return OrderedDict
            raise pickle.UnpicklingError(f"unexpected class in checkpoint: {module}.{name}")

        def persistent_load(self, pid):
            _, _, key, _, _ = pid
            raw = zf.read(f"{prefix}/data/{key}")
            return np.frombuffer(raw, dtype=np.float32)

    with zf.open(f"{prefix}/data.pkl") as f:
        return Unpickler(f).load()


class ActorNumpy:
    """The actor half of PPO/ActorCritic.py: Linear-ReLU-Linear-ReLU-Linear-Softmax."""

    def __init__(self, state_dict):
        self.w = [state_dict[f"actor.{i}.weight"] for i in (0, 2, 4)]
        self.b = [state_dict[f"actor.{i}.bias"] for i in (0, 2, 4)]

    def probs(self, x):
        h = np.maximum(0, self.w[0] @ x + self.b[0])
        h = np.maximum(0, self.w[1] @ h + self.b[1])
        z = self.w[2] @ h + self.b[2]
        z = z - z.max()
        e = np.exp(z)
        return e / e.sum()


# ---------------------------------------------------------------------------
# The agent (port of PPOAgent + MainAgent, evaluation mode)
# ---------------------------------------------------------------------------

class _PPOAgent:
    def __init__(self, action_space, ckpt):
        self.actor = ActorNumpy(load_state_dict(ckpt))
        self.greedy_decoys = {1000: [55, 107, 120, 29], 1001: [43], 1002: [44],
                              1003: [37, 115, 76, 102], 1004: [51, 116, 38, 90],
                              1005: [130, 91], 1006: [131], 1007: [54, 106, 28, 119],
                              1008: [61, 35, 113, 126]}
        self.restore_decoy_mapping = {132 + i: [x + i for x in (28, 41, 54, 67, 80, 93, 106, 119)]
                                      for i in range(13)}
        self.decoy_ids = list(range(1000, 1009))
        self.action_space = list(action_space) + self.decoy_ids
        self.current_decoys = {h: [] for h in self.decoy_ids}
        self.scan_state = np.zeros(10)

    def add_scan(self, observation):
        indices = [0, 4, 8, 12, 28, 32, 36, 40, 44, 48]
        for i, index in enumerate(indices):
            if observation[index] == 1 and observation[index + 1] == 0:
                self.scan_state = [1 if x == 2 else x for x in self.scan_state]
                self.scan_state[i] = 2
                break

    def get_action(self, observation):
        self.add_scan(observation)
        obs = np.concatenate((observation, self.scan_state)).astype(np.float32)
        probs = self.actor.probs(obs)
        self.last_probs = probs
        action_ = self.action_space[int(np.argmax(probs))]

        if action_ in self.decoy_ids:
            action_ = self._select_decoy(action_, probs)

        if action_ in self.restore_decoy_mapping:
            for decoy in self.restore_decoy_mapping[action_]:
                for host in self.decoy_ids:
                    if decoy in self.current_decoys[host]:
                        self.current_decoys[host].remove(decoy)
        return action_

    def alternative(self, blocked):
        """The policy's best remaining choice, skipping actions the verifier
        blocked. Uses the probabilities from this turn's get_action call,
        so the agent's own bookkeeping (scan state) isn't updated twice."""
        for idx in np.argsort(-self.last_probs):
            a = self.action_space[int(idx)]
            if a in self.decoy_ids:
                free = [d for d in self.greedy_decoys[a] if d not in self.current_decoys[a]]
                if free and free[0] not in blocked:
                    self.current_decoys[a].append(free[0])
                    return free[0]
                continue
            if a not in blocked:
                return a
        return 0

    def _select_decoy(self, host, probs):
        free = [a for a in self.greedy_decoys[host] if a not in self.current_decoys[host]]
        if free:
            self.current_decoys[host].append(free[0])
            return free[0]
        # Host's decoys are used up: take the next best non-restore action.
        for idx in np.argsort(-probs):
            a = self.action_space[int(idx)]
            if a in self.current_decoys:
                if len(self.current_decoys[a]) < len(self.greedy_decoys[a]):
                    return self._select_decoy(a, probs)
            elif a not in self.restore_decoy_mapping:
                return a
        return 0


class CardiffAgent:
    """MainAgent: three fixed opening decoys, then identify the attacker from
    its scanning pattern and switch to the model trained against it."""

    ACTION_SPACE = [133, 134, 135, 139, 3, 4, 5, 9, 16, 17, 18, 22, 11, 12, 13, 14,
                    141, 142, 143, 144, 132, 2, 15, 24, 25, 26, 27]

    def __init__(self):
        self.end_episode()

    def end_episode(self):
        self.scan_state = np.zeros(10)
        self.start_actions = [51, 116, 55]
        self.agent = None

    def get_action(self, observation, action_space=None):
        action = None
        old_scan_state = copy.copy(self.scan_state)
        _PPOAgent.add_scan(self, observation)
        if self.start_actions:
            action = self.start_actions.pop(0)
        elif self.agent is None:
            if np.sum(self.scan_state) == 3:
                self.agent = _PPOAgent(self.ACTION_SPACE, MODELS / "meander" / "model.pth")
            elif np.sum(self.scan_state) == 2:
                self.agent = _PPOAgent(self.ACTION_SPACE, MODELS / "bline" / "model.pth")
            else:
                self.agent = "sleep"
            if self.agent != "sleep":
                self.agent.current_decoys = {1000: [55], 1001: [], 1002: [], 1003: [],
                                             1004: [51, 116], 1005: [], 1006: [], 1007: [], 1008: []}
                self.agent.scan_state = old_scan_state
        if action is None:
            action = 0 if self.agent == "sleep" else self.agent.get_action(observation)
        return action

    def alternative(self, blocked):
        """Next-best action when the verifier blocks the first choice (used
        like a safety shield: the agent keeps acting instead of stalling)."""
        if isinstance(self.agent, _PPOAgent):
            return self.agent.alternative(set(blocked))
        return 0
